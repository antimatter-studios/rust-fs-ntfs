//! Write operations that modify existing MFT records in-place. No
//! attribute resize, no cluster allocation, no new files. See status.md
//! Phase W1 for the exact scope.
//!
//! Path resolution uses upstream `ntfs` (read-only). The actual write
//! goes through `mft_io::update_mft_record` which handles USA fixup
//! and `fsync`. The mutator closures here use [`attr_io`] to locate
//! attributes without touching upstream.
//!
//! The functions that take a path check the volume first. The `_io` functions
//! do not: call [`crate::fsck::refuse_hibernated_io`] or mount first.

use crate::attr_io::{self, AttrType};
use crate::bitmap;
use crate::block_io::{BlockIo, PathIo};
use crate::data_runs::{self, DataRun};
use crate::error::Error;
use crate::idx_block;
use crate::index_io;
use crate::mft_bitmap;
use crate::mft_io::{
    read_mft_record_io, update_mft_record_io, update_mft_record_io_typed, MFT_FLAG_DIRECTORY,
};
use crate::view_index;

use std::path::Path;

/// Open `image` for one of the path-based mutators below. Each of them
/// opens the image afresh with no read-write mount before it, so each runs
/// the check a read-write mount runs (#137): a dirty volume, a log that
/// cannot be read, and a `$LogFile` holding work are refused with nothing
/// written. The replay is asked for with a read-write mount or `fsck`
/// before the write. Without the check, a write landed on metadata whose
/// committed changes were still in the log, in an MFT record Windows' own
/// restart would later give to another file.
///
/// A change journal is retired before the write, which it will not record
/// ([`crate::fsck::retire_usn_journal_io`], #479).
fn open_for_write(image: &Path) -> Result<PathIo, Error> {
    let mut io = PathIo::open_rw(image)?;
    crate::prepare_rw_mount(&mut io, false)?;
    crate::fsck::retire_usn_journal_io(&mut io)
        .map_err(|e| e.context("write refused: the change journal could not be retired"))?;
    Ok(io)
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// NTFS file times in 100 ns intervals since 1601-01-01 UTC.
/// See [MS-DTYP FILETIME](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/2c57429b-fdd4-488f-b5fc-9e4cf020fcdf).
/// Any `None` field is left unchanged by [`set_times_by_record_number`].
#[derive(Debug, Clone, Copy, Default)]
pub struct FileTimes {
    pub creation: Option<u64>,
    pub modification: Option<u64>,
    pub mft_record_modification: Option<u64>,
    pub access: Option<u64>,
}

// $STANDARD_INFORMATION field offsets (Linux-NTFS documentation).
const SI_CREATION: usize = 0x00;
const SI_MODIFICATION: usize = 0x08;
const SI_MFT_MODIFICATION: usize = 0x10;
const SI_ACCESS: usize = 0x18;
const SI_FILE_ATTRIBUTES: usize = 0x20;

/// `$STANDARD_INFORMATION.security_id` offset (NTFS 3.x form only —
/// the 48-byte v1.x form omits this field). u32 at value bytes
/// 0x34..0x38 per Microsoft's STANDARD_INFORMATION devnote.
const SI_SECURITY_ID: usize = 0x34;

/// Set file times on the file at `file_path`. Only modifies
/// `$STANDARD_INFORMATION`; does not touch the duplicate times in the
/// parent directory's `$FILE_NAME` index (Windows itself only updates
/// them on rename/create).
pub fn set_times(path: &Path, file_path: &str, times: FileTimes) -> Result<(), Error> {
    let mut io = open_for_write(path)?;
    set_times_io(&mut io, file_path, times)
}

pub fn set_times_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    times: FileTimes,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    set_times_by_record_number_io(io, rec, times)
}

/// Set file times on an MFT record by number (bypasses path resolution).
pub fn set_times_by_record_number(
    path: &Path,
    record_number: u64,
    times: FileTimes,
) -> Result<(), Error> {
    let mut io = open_for_write(path)?;
    set_times_by_record_number_io(&mut io, record_number, times)
}

pub fn set_times_by_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    times: FileTimes,
) -> Result<(), Error> {
    refuse_metafile_io(io, record_number, "set_times")?;
    update_mft_record_io(io, record_number, |record| {
        let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
        let data_start = attr_io::resident_value_start(&loc)
            .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
        let value_length = loc
            .resident_value_length
            .ok_or(Error::io("no value length"))? as usize;
        // First 32 bytes hold the four u64 timestamps; present in every
        // NTFS version (1.x = 48 bytes, 3.x+ = 72 bytes).
        if value_length < 0x20 {
            return Err(Error::io(format!(
                "$STANDARD_INFORMATION unexpectedly short: {value_length}"
            )));
        }
        write_u64_at(record, data_start + SI_CREATION, times.creation);
        write_u64_at(record, data_start + SI_MODIFICATION, times.modification);
        write_u64_at(
            record,
            data_start + SI_MFT_MODIFICATION,
            times.mft_record_modification,
        );
        write_u64_at(record, data_start + SI_ACCESS, times.access);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// File attributes (FILE_ATTRIBUTE_* bits)
// ---------------------------------------------------------------------------

/// NTFS `$STANDARD_INFORMATION.file_attributes` flag bits. Values match
/// Windows FILE_ATTRIBUTE_* constants
/// ([MS-FSCC 2.6](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/ca28ec38-f155-4768-81d6-4bfeb8586fc9)).
#[derive(Debug, Clone, Copy, Default)]
pub struct FileAttributesChange {
    pub add: u32,
    pub remove: u32,
}

/// Common flag values for convenience.
pub mod file_attr {
    pub const READONLY: u32 = 0x0000_0001;
    pub const HIDDEN: u32 = 0x0000_0002;
    pub const SYSTEM: u32 = 0x0000_0004;
    pub const ARCHIVE: u32 = 0x0000_0020;
    pub const NORMAL: u32 = 0x0000_0080;
    pub const TEMPORARY: u32 = 0x0000_0100;
    pub const NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
    pub const OFFLINE: u32 = 0x0000_1000;

    /// The bits `SetFileAttributes` sets. Every other defined bit
    /// describes the file's structure -- DIRECTORY, SPARSE_FILE,
    /// REPARSE_POINT, COMPRESSED, ENCRYPTED -- and is the business of
    /// the operation that builds that structure, and DEVICE and the
    /// undefined bits are reserved (#502).
    pub const SETTABLE: u32 =
        READONLY | HIDDEN | SYSTEM | ARCHIVE | NORMAL | TEMPORARY | OFFLINE | NOT_CONTENT_INDEXED;
}

/// Read the `security_id` field from a file's `$STANDARD_INFORMATION`.
/// Returns `Ok(None)` if the file's `$STANDARD_INFORMATION` value uses
/// the 48-byte NTFS 1.x form (which omits the security_id field) —
/// only the 72-byte NTFS 3.x form has it.
///
/// The returned `u32` is the index into `$Secure:$SDS` / `$Secure:$SII`;
/// `0` is "no security descriptor assigned" (treated as the default
/// inherited DACL), and `0x100` is the canonical entry mkfs ships for
/// system files.
pub fn read_security_id(path: &Path, file_path: &str) -> Result<Option<u32>, Error> {
    let mut io = PathIo::open_ro(path)?;
    read_security_id_io(&mut io, file_path)
}

pub fn read_security_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<u32>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    let loc = attr_io::find_attribute(&record, AttrType::StandardInformation, None)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
    let data_start = attr_io::resident_value_start(&loc)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
    let value_length = loc
        .resident_value_length
        .ok_or(Error::io("no value length"))? as usize;
    if value_length < SI_SECURITY_ID + 4 {
        // 48-byte v1.x form: security_id field is absent. Caller can
        // either accept this as "default DACL" or call set_security_id
        // to grow the attribute to 72 bytes.
        return Ok(None);
    }
    let off = data_start + SI_SECURITY_ID;
    let id = u32::from_le_bytes([
        record[off],
        record[off + 1],
        record[off + 2],
        record[off + 3],
    ]);
    Ok(Some(id))
}

/// Full decoded `$STANDARD_INFORMATION` value (Linux-NTFS documentation).
///
/// The optional `v3` block carries the 24 trailing bytes (`owner_id`,
/// `security_id`, `quota`, `usn`) that only exist in the 72-byte
/// NTFS 3.x form; it is `None` for the 48-byte 1.x form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardInformationFull {
    pub creation_time: u64,
    pub modification_time: u64,
    pub mft_modification_time: u64,
    pub access_time: u64,
    pub file_attributes: u32,
    pub maximum_versions: u32,
    pub version_number: u32,
    pub class_id: u32,
    pub v3: Option<StandardInformationV3>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardInformationV3 {
    pub owner_id: u32,
    pub security_id: u32,
    pub quota: u64,
    pub usn: u64,
}

// $STANDARD_INFORMATION v3.x field offsets (continuing from
// SI_CREATION..SI_SECURITY_ID above).
const SI_MAX_VERSIONS: usize = 0x24;
const SI_VERSION: usize = 0x28;
const SI_CLASS_ID: usize = 0x2C;
const SI_OWNER_ID: usize = 0x30;
const SI_QUOTA: usize = 0x38;
const SI_USN: usize = 0x40;

/// Read every field of a file's `$STANDARD_INFORMATION`. Unlike the
/// targeted `read_security_id`, this exposes the full 48-byte common
/// header plus the optional 24-byte NTFS 3.x trailer (Owner/Security
/// IDs, Quota, USN) when present.
pub fn read_si_full(image: &Path, file_path: &str) -> Result<StandardInformationFull, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_si_full_io(&mut io, file_path)
}

pub fn read_si_full_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<StandardInformationFull, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    let loc = attr_io::find_attribute(&record, AttrType::StandardInformation, None)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
    let data_start = attr_io::resident_value_start(&loc)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
    let value_length = loc
        .resident_value_length
        .ok_or(Error::io("no value length"))? as usize;
    // v1.x = 48 bytes (stops after class_id at 0x30). v3.x = 72 bytes
    // (adds owner_id/security_id/quota/usn). Anything below 48 is
    // structurally broken.
    if value_length < 0x30 {
        return Err(Error::io(format!(
            "$STANDARD_INFORMATION value too short: {value_length} bytes (need ≥ 48)"
        )));
    }
    let read_u32 = |off: usize| {
        u32::from_le_bytes([
            record[data_start + off],
            record[data_start + off + 1],
            record[data_start + off + 2],
            record[data_start + off + 3],
        ])
    };
    let read_u64 = |off: usize| {
        u64::from_le_bytes([
            record[data_start + off],
            record[data_start + off + 1],
            record[data_start + off + 2],
            record[data_start + off + 3],
            record[data_start + off + 4],
            record[data_start + off + 5],
            record[data_start + off + 6],
            record[data_start + off + 7],
        ])
    };
    let common = StandardInformationFull {
        creation_time: read_u64(SI_CREATION),
        modification_time: read_u64(SI_MODIFICATION),
        mft_modification_time: read_u64(SI_MFT_MODIFICATION),
        access_time: read_u64(SI_ACCESS),
        file_attributes: read_u32(SI_FILE_ATTRIBUTES),
        maximum_versions: read_u32(SI_MAX_VERSIONS),
        version_number: read_u32(SI_VERSION),
        class_id: read_u32(SI_CLASS_ID),
        v3: None,
    };
    if value_length >= 0x48 {
        Ok(StandardInformationFull {
            v3: Some(StandardInformationV3 {
                owner_id: read_u32(SI_OWNER_ID),
                security_id: read_u32(SI_SECURITY_ID),
                quota: read_u64(SI_QUOTA),
                usn: read_u64(SI_USN),
            }),
            ..common
        })
    } else {
        Ok(common)
    }
}

/// Write the `security_id` field in `$STANDARD_INFORMATION`. The
/// `security_id` is an index into `$Secure:$SDS` / `$Secure:$SII`;
/// mkfs ships a single canonical entry at `0x100` (the system-files
/// DACL), so a typical use is `set_security_id(image, path, 0x100)`
/// to point a runtime-created file at that catalog entry.
///
/// Requires the file's `$STANDARD_INFORMATION` to be in the 72-byte
/// NTFS 3.x form. Runtime-created files (via `create_file` /
/// `mkdir`) ship that form unconditionally; system files written by
/// mkfs use the 48-byte NTFS 1.x form and can't be retargeted via
/// this API (`security_id` field is absent). Returns
/// `Err(Error::io("STANDARD_INFORMATION too small …"))` in that case.
///
/// The id must already name a descriptor in `$Secure:$SII`, and any other
/// is refused with `InvalidInput` before anything is written (#503).
/// Adding new descriptors is a larger piece of work (§3.4 "full ACL
/// support") -- this API is the minimal "point a file at an existing
/// catalog entry" surface.
pub fn set_security_id(path: &Path, file_path: &str, security_id: u32) -> Result<(), Error> {
    let mut io = open_for_write(path)?;
    set_security_id_io(&mut io, file_path, security_id)
}

/// Gives `file_path` the security descriptor `sd` (self-relative bytes):
/// `$Secure` keeps the id of a descriptor it already holds, or gains one
/// aligned, mirrored `$SDS` entry indexed in `$SII` and `$SDH`
/// ([`crate::sds::add_io`]), and the file takes that id. The path is
/// resolved first, so a path that names nothing or a metafile adds no
/// descriptor. Returns the id.
pub fn set_security_descriptor(path: &Path, file_path: &str, sd: &[u8]) -> Result<u32, Error> {
    let mut io = open_for_write(path)?;
    let rec = resolve_path_to_record_number_io(&mut io, file_path)?;
    refuse_metafile_io(
        &mut io,
        rec,
        &format!("set_security_descriptor {file_path}"),
    )?;
    let (_, record) = read_mft_record_io(&mut io, rec)?;
    si_security_id_offset(&record)?;
    let id = crate::sds::add_io(&mut io, sd)?;
    set_security_id_io(&mut io, file_path, id)?;
    Ok(id)
}

pub fn set_security_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    security_id: u32,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("set_security_id {file_path}"))?;
    let (_, record) = read_mft_record_io(io, rec)?;
    si_security_id_offset(&record)?;
    // AN ID IS ONLY AS GOOD AS THE DESCRIPTOR IT NAMES.
    //
    // Windows finds a file's ACL by looking its security id up in
    // `$Secure:$SII`. This wrote any 32-bit value -- 0, 9999,
    // 0xFFFFFFFF -- and a file whose id has no `$SII` entry has no
    // descriptor Windows can apply: access checks behave as though it were
    // missing, and chkdsk replaces the id, a repair this call caused.
    if !security_id_is_defined_io(io, security_id)? {
        return Err(Error::invalid(format!(
            "security id {security_id:#x} names no descriptor in $Secure:$SII"
        )));
    }
    update_mft_record_io(io, rec, |record| {
        let off = si_security_id_offset(record)?;
        record[off..off + 4].copy_from_slice(&security_id.to_le_bytes());
        Ok(())
    })
}

/// Point the file's security id at `security_id` and, when its owner or group
/// changed, clear the set-ID bits from its explicit `$LXMOD` as Linux does,
/// in one update of the base record when its `$EA` is resident and unlisted.
/// Returns whether `$LXMOD` changed; a file without `$LXMOD` gains none.
pub(crate) fn set_security_id_stripping_set_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    security_id: u32,
) -> Result<bool, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("set_security_id {file_path}"))?;
    let (_, record) = read_mft_record_io(io, rec)?;
    si_security_id_offset(&record)?;
    if !security_id_is_defined_io(io, security_id)? {
        return Err(Error::invalid(format!(
            "security id {security_id:#x} names no descriptor in $Secure:$SII"
        )));
    }
    let listed = attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some();
    let nonresident = attr_io::find_attribute(&record, AttrType::ExtendedAttribute, None)
        .is_some_and(|loc| !loc.is_resident);
    if !listed && !nonresident {
        let changed = std::cell::Cell::new(false);
        update_mft_record_io(io, rec, |record| {
            let off = si_security_id_offset(record)?;
            record[off..off + 4].copy_from_slice(&security_id.to_le_bytes());
            let mut eas = crate::ea_io::read_from_record(record)?;
            if strip_set_id_in_eas(&mut eas)? {
                commit_eas(record, &eas)?;
                changed.set(true);
            }
            Ok(())
        })?;
        return Ok(changed.get());
    }
    let changed = strip_set_id_record_io(io, rec)?;
    set_security_id_io(io, file_path, security_id)?;
    Ok(changed)
}

/// Clear the set-ID bits in the resident `$EA` list `eas` and remove a stored
/// `security.capability`; true when the explicit `$LXMOD` changed or the
/// capability was removed. A malformed `$LXMOD` is refused unchanged.
fn strip_set_id_in_eas(eas: &mut Vec<crate::ea_io::Ea>) -> Result<bool, Error> {
    let meta = crate::unix_metadata::from_eas(eas)?;
    let mut changed = crate::ea_io::remove_by_name(eas, crate::unix_metadata::SECURITY_CAPABILITY);
    if let Some(mode) = meta.mode {
        let stripped = crate::unix_metadata::strip_set_id(mode);
        if stripped != mode {
            crate::unix_metadata::apply(
                &crate::unix_metadata::UnixMetadata {
                    mode: Some(stripped),
                    ..meta
                },
                eas,
            );
            changed = true;
        }
    }
    Ok(changed)
}

/// [`strip_set_id_in_eas`] for a record whose `$EA` may be listed or
/// non-resident; the general EA update.
fn strip_set_id_record_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<bool, Error> {
    let changed = std::cell::Cell::new(false);
    change_eas_io(io, rec, |eas| {
        if strip_set_id_in_eas(eas)? {
            changed.set(true);
        }
        Ok(())
    })?;
    Ok(changed.get())
}

/// Where `record`'s `$STANDARD_INFORMATION` holds its security id, or an
/// error when it is the NTFS 1.x form that has none.
fn si_security_id_offset(record: &[u8]) -> Result<usize, Error> {
    let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
    let data_start = attr_io::resident_value_start(&loc)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
    let value_length = loc
        .resident_value_length
        .ok_or(Error::io("no value length"))? as usize;
    if value_length < SI_SECURITY_ID + 4 {
        return Err(Error::io(format!(
            "$STANDARD_INFORMATION too small for security_id: {value_length} bytes (need ≥ {})",
            SI_SECURITY_ID + 4
        )));
    }
    Ok(data_start + SI_SECURITY_ID)
}

/// `$Secure` is MFT record 9 on every NTFS 3.x volume.
const SECURE_RECORD: u64 = 9;

/// The data of the `$Secure:$SII` entry keyed by `security_id` -- the
/// view index Windows resolves a security id through -- or `None` when it
/// has none. Every entry is read, in `$INDEX_ROOT` and in each allocated
/// INDX block, as the directory reader does.
pub(crate) fn sii_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    security_id: u32,
) -> Result<Option<Vec<u8>>, Error> {
    let (_, record) =
        crate::read::read_index_record_io(io, SECURE_RECORD, crate::mkfs::stream::SII)?;
    let mut entries = Vec::new();
    let has_blocks =
        index_io::collect_view_index_root_entries(&record, crate::mkfs::stream::SII, &mut entries)
            .map_err(|e| e.context("reading $Secure:$SII"))?;
    if has_blocks {
        let ia = idx_block::load_index_io(io, SECURE_RECORD, crate::mkfs::stream::SII)?;
        for vcn in ia.tree_block_vcns(io)? {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            index_io::collect_view_indx_block_entries(&block, &mut entries)?;
        }
    }
    let wanted = security_id.to_le_bytes();
    Ok(entries
        .into_iter()
        .find(|entry| entry.key[..] == wanted)
        .map(|entry| entry.data))
}

/// Whether `$Secure:$SII` holds an entry keyed by `security_id`.
fn security_id_is_defined_io<T: BlockIo + ?Sized>(
    io: &mut T,
    security_id: u32,
) -> Result<bool, Error> {
    Ok(sii_entry_io(io, security_id)?.is_some())
}

/// Pick a valid security descriptor for a newly created child. Files inherit
/// their parent's descriptor; when the parent uses the implicit zero id or
/// the old 48-byte STANDARD_INFORMATION form, use the volume's canonical
/// default descriptor instead. A nonzero parent id that is absent from the
/// catalog is corruption, so refuse rather than silently changing its ACL.
/// A new 72-byte STANDARD_INFORMATION must not carry security_id=0: that id
/// has no entry in $Secure:$SII.
fn inherited_security_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
) -> Result<u32, Error> {
    if let Some(id) = read_security_id_io(io, parent_path)? {
        if id != 0 {
            if security_id_is_defined_io(io, id)? {
                return Ok(id);
            }
            return Err(Error::refused(format!(
                "parent security id {id:#x} names no descriptor in $Secure:$SII"
            )));
        }
    }
    const DEFAULT_SECURITY_ID: u32 = 0x100;
    if security_id_is_defined_io(io, DEFAULT_SECURITY_ID)? {
        return Ok(DEFAULT_SECURITY_ID);
    }
    Err(Error::refused(format!(
        "cannot create in '{parent_path}': $Secure:$SII has no valid inherited or default security descriptor"
    )))
}

/// Pick the security id for a newly created child. A parent descriptor with
/// inheritable ACEs gives its child the inherited descriptor written through
/// `$Secure`; when there is nothing to inherit the parent's validated id (or
/// the volume's default) is kept as before.
fn created_security_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    object: crate::access_check::NewObject,
) -> Result<u32, Error> {
    use crate::access_check::{created_descriptor, GenericMapping};
    let parent_id = inherited_security_id_io(io, parent_path)?;
    let parent_bytes = crate::sds::descriptor_by_id_io(io, parent_id)?;
    let parent = crate::security_descriptor::SecurityDescriptor::parse(&parent_bytes)
        .map_err(|e| Error::refused(format!("parent '{parent_path}' descriptor: {e}")))?;
    let inheritable = |acl: Option<crate::security_descriptor::Acl<'_>>| {
        acl.is_some_and(|acl| acl.aces().any(|ace| ace.flags & (0x01 | 0x02) != 0))
    };
    if !inheritable(parent.dacl_state().acl()) && !inheritable(parent.sacl_state().acl()) {
        return Ok(parent_id);
    }
    let owner = parent
        .owner
        .ok_or_else(|| Error::refused(format!("parent '{parent_path}' has no owner SID")))?
        .as_bytes()
        .to_vec();
    let group = parent
        .group
        .ok_or_else(|| Error::refused(format!("parent '{parent_path}' has no group SID")))?
        .as_bytes()
        .to_vec();
    let inherited =
        created_descriptor(&parent, None, object, &owner, &group, &GenericMapping::FILE)
            .map_err(|e| Error::refused(format!("create in '{parent_path}': {e}")))?;
    crate::sds::add_io(io, &inherited)
}

fn assign_new_record_security_id(record: &mut [u8], security_id: u32) -> Result<(), Error> {
    let offset = si_security_id_offset(record)?;
    record[offset..offset + 4].copy_from_slice(&security_id.to_le_bytes());
    Ok(())
}

/// Modify the `file_attributes` field in `$STANDARD_INFORMATION`. Bits in
/// `add` are ORed on; bits in `remove` are ANDed off. `add` and `remove`
/// overlap is not allowed (caller must not ask to both add and remove
/// the same bit).
pub fn set_file_attributes(
    path: &Path,
    file_path: &str,
    change: FileAttributesChange,
) -> Result<(), Error> {
    let mut io = open_for_write(path)?;
    set_file_attributes_io(&mut io, file_path, change)
}

pub fn set_file_attributes_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    change: FileAttributesChange,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    if (change.add | change.remove) & file_attr::READONLY == 0 {
        return set_file_attributes_by_record_number_io(io, rec, change);
    }
    // Windows capture 38839252064: readonly is eager in the addressed
    // directory entry, while the record's own FILE_NAME stays lazy (#629).
    // Do not refresh other names or copy unrelated SI fields into the key.
    let parent = resolve_path_to_record_number_io(io, &parent_path_of(file_path))?;
    let name = file_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    let (_, before) = read_mft_record_io(io, rec)?;
    let (_, parent_record) = read_mft_record_io(io, parent)?;
    let flags = index_io::index_root_flags(&parent_record)
        .ok_or_else(|| Error::io("parent has no $I30 index"))?;
    let (mut node, entry) = index_entry_io(io, parent, Some(rec), flags, name, &upcase)?
        .ok_or_else(|| Error::io("readonly directory entry not found"))?;
    let readonly = change.add & file_attr::READONLY != 0;
    let old_readonly = index_io::set_index_entry_readonly(&mut node, &entry, readonly)?;
    set_file_attributes_by_record_number_io(io, rec, change)?;
    if let Err(cause) = set_entry_readonly_io(io, parent, rec, name, readonly, &upcase) {
        // Restore both words even if the index write failed after partial I/O.
        // Report a failed undo rather than silently publishing inconsistent SI.
        let index_undo = set_entry_readonly_io(io, parent, rec, name, old_readonly, &upcase);
        let record_undo = update_mft_record_io(io, rec, |record| {
            record.copy_from_slice(&before);
            Ok(())
        });
        return Err(cause.map_message(|m| {
            format!("readonly index update failed: {m}; index rollback: {index_undo:?}; record rollback: {record_undo:?}")
        }));
    }
    Ok(())
}

/// Change only the addressed key's readonly bit, without moving any index
/// entry, changing a child pointer, or updating another hard-link name.
fn set_entry_readonly_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent: u64,
    rec: u64,
    name: &str,
    readonly: bool,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    let patch = |node: &mut [u8], entry: index_io::IndexEntryLocation| {
        if entry.file_record_number != rec {
            return Err(Error::io("readonly index entry points at another record"));
        }
        index_io::set_index_entry_readonly(node, &entry, readonly).map(|_| ())
    };
    let (_, record) = read_mft_record_io(io, parent)?;
    if index_io::find_index_entry(&record, name, Some(upcase))?.is_some() {
        return update_mft_record_io(io, parent, |node| {
            let entry = index_io::find_index_entry(node, name, Some(upcase))?
                .ok_or_else(|| Error::io("readonly $INDEX_ROOT entry vanished"))?;
            patch(node, entry)
        });
    }
    let ia = idx_block::load_for_directory_io(io, parent)?;
    for vcn in ia.tree_block_vcns(io)? {
        let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        if index_io::find_entry_in_indx_block(&block, name, Some(upcase))?.is_some() {
            return idx_block::update_indx_block_io(io, &ia, vcn, |node| {
                let entry = index_io::find_entry_in_indx_block(node, name, Some(upcase))?
                    .ok_or_else(|| Error::io("readonly INDX entry vanished"))?;
                patch(node, entry)
            });
        }
    }
    Err(Error::io("readonly directory entry vanished"))
}

/// See [`set_file_attributes`].
pub fn set_file_attributes_by_record_number(
    path: &Path,
    record_number: u64,
    change: FileAttributesChange,
) -> Result<(), Error> {
    let mut io = open_for_write(path)?;
    set_file_attributes_by_record_number_io(&mut io, record_number, change)
}

pub fn set_file_attributes_by_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    change: FileAttributesChange,
) -> Result<(), Error> {
    refuse_metafile_io(io, record_number, "set_file_attributes")?;
    if change.add & change.remove != 0 {
        return Err(Error::io(format!(
            "add and remove overlap: add={:#x} remove={:#x}",
            change.add, change.remove
        )));
    }
    let structural = (change.add | change.remove) & !file_attr::SETTABLE;
    if structural != 0 {
        return Err(Error::invalid(format!(
            "file attributes {structural:#x} describe the file's structure or are reserved, \
             and are not set or cleared on their own: only {:#x} are (#502)",
            file_attr::SETTABLE
        )));
    }
    update_mft_record_io(io, record_number, |record| {
        let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
        let data_start = attr_io::resident_value_start(&loc)
            .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
        let value_length = loc
            .resident_value_length
            .ok_or(Error::io("no value length"))? as usize;
        if value_length < SI_FILE_ATTRIBUTES + 4 {
            return Err(Error::io(format!(
                "$STANDARD_INFORMATION too short for file_attributes field: {value_length}"
            )));
        }
        let off = data_start + SI_FILE_ATTRIBUTES;
        let current = u32::from_le_bytes([
            record[off],
            record[off + 1],
            record[off + 2],
            record[off + 3],
        ]);
        let new = (current | change.add) & !change.remove;
        record[off..off + 4].copy_from_slice(&new.to_le_bytes());
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Content rewrite (non-resident $DATA, size-preserving)
// ---------------------------------------------------------------------------

/// Write `data` at `offset` in a file's unnamed `$DATA`, as `pwrite` does.
/// The stream may be resident, non-resident or reached through an
/// `$ATTRIBUTE_LIST`. A write past the end extends the file, and a gap reads
/// as zeros. A resident value is promoted when it outgrows its record.
///
/// Refuses a compressed or encrypted stream. A non-resident write into a
/// sparse hole is an error.
///
/// `offset` is a byte offset within the file's logical data. Returns the
/// number of bytes written on success. A zero-length write to a file that
/// exists is a no-op.
pub fn write_at(image: &Path, file_path: &str, offset: u64, data: &[u8]) -> Result<u64, Error> {
    // Still a read-only open for a write of nothing (#218), but the file
    // it names has to be there (#1168).
    if data.is_empty() {
        resolve_path_to_record_number(image, file_path)?;
        return Ok(0);
    }
    let mut io = open_for_write(image)?;
    write_at_io(&mut io, file_path, offset, data)
}

pub fn write_at_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    offset: u64,
    data: &[u8],
) -> Result<u64, Error> {
    // A write of nothing to a file that is not there is refused, as the
    // open before any write would be (#1168).
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    if data.is_empty() {
        return Ok(0);
    }
    // Refused before the record's `$DATA` is looked at: a metafile such as
    // `$Extend` has none, and would otherwise fail on that instead.
    refuse_metafile_io(io, rec, "write_at")?;
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(Error::io("offset + len overflow"))?;
    check_quota_recharge_io(io, rec, Some(end))?;
    // POSITIONAL WRITES START AND EXTEND FILES (#500).
    //
    // This took only a non-resident `$DATA`, and only inside its current
    // length: the first write to every new file, every write to a small
    // one and every append were refused, which is how `cp`, editors and
    // every FUSE or FSKit write path work. A resident value is spliced and
    // written back whole -- staying resident while it fits, promoted when
    // it outgrows the record -- and a non-resident one is grown to the
    // write's end first, so the gap reads as zeros, as `pwrite` leaves it.
    //
    // A FILE WITH AN $ATTRIBUTE_LIST IS WRITTEN THROUGH IT.
    //
    // Its unnamed `$DATA` may be in an extension record, where the base
    // record's walk calls it missing, and its base record may have no room
    // for the stream to grow (#789, part of #663). The stream is read
    // through the list, spliced, and rewritten where the list keeps it, as
    // a whole rewrite is (#788).
    if listed_regular_file_io(io, rec)? {
        let end = usize::try_from(end).map_err(|_| Error::io("offset + len overflow"))?;
        let mut value = crate::read::read_attribute_value(io, rec, AttrType::Data, None)?;
        if value.len() < end {
            value.resize(end, 0);
        }
        value[end - data.len()..end].copy_from_slice(data);
        write_listed_unnamed_data_io(io, rec, &value)?;
        finish_data_write_io(io, rec)?;
        return Ok(data.len() as u64);
    }
    let written = match resident_data_value_io(io, rec)? {
        Some(mut value) => {
            let end = usize::try_from(end).map_err(|_| Error::io("offset + len overflow"))?;
            if value.len() < end {
                value.resize(end, 0);
            }
            value[end - data.len()..end].copy_from_slice(data);
            write_file_contents_io(io, file_path, &value)?;
            data.len() as u64
        }
        None => {
            if end > nonresident_data_size_io(io, rec)? {
                grow_nonresident_by_record_number_io(io, rec, end)?;
            }
            write_at_by_record_number_io(io, rec, offset, data)?
        }
    };
    finish_data_write_io(io, rec)?;
    Ok(written)
}

/// Whether `rec` is a file, not a directory, with an `$ATTRIBUTE_LIST`.
fn listed_regular_file_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<bool, Error> {
    let (_, record) = read_mft_record_io(io, rec)?;
    let is_directory =
        crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    Ok(!is_directory && attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some())
}

/// The value of `rec`'s unnamed `$DATA` when it is resident, `None` when it
/// is not.
fn resident_data_value_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
) -> Result<Option<Vec<u8>>, Error> {
    let (_, record) = read_mft_record_io(io, rec)?;
    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    if !loc.is_resident {
        return Ok(None);
    }
    let start = attr_io::resident_value_start(&loc)
        .ok_or_else(|| Error::io("resident $DATA has no value offset"))?;
    let len = loc
        .resident_value_length
        .ok_or(Error::io("resident $DATA has no value length"))? as usize;
    record
        .get(start..start + len)
        .map(|v| Some(v.to_vec()))
        .ok_or_else(|| Error::io("resident $DATA value runs past its record"))
}

/// The data size of `rec`'s non-resident unnamed `$DATA`.
fn nonresident_data_size_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<u64, Error> {
    let (_, record) = read_mft_record_io(io, rec)?;
    attr_io::find_attribute(&record, AttrType::Data, None)
        .and_then(|loc| loc.non_resident_value_length)
        .ok_or_else(|| Error::io("unnamed $DATA has no non-resident data size"))
}

/// Like [`write_at`], by record number, but only inside the current length
/// of a non-resident `$DATA`: it neither extends the file nor accepts a
/// resident stream (a zero-length write is still a no-op).
pub fn write_at_by_record_number(
    image: &Path,
    record_number: u64,
    offset: u64,
    data: &[u8],
) -> Result<u64, Error> {
    // Before the open, as `write_at` does it: a write of nothing has no
    // reason to take the image read-write. See #218.
    if data.is_empty() {
        return Ok(0);
    }
    let mut io = open_for_write(image)?;
    write_at_by_record_number_io(&mut io, record_number, offset, data)
}

pub fn write_at_by_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    offset: u64,
    data: &[u8],
) -> Result<u64, Error> {
    refuse_metafile_io(io, record_number, "write_at")?;
    // THE GUARD THE OTHER TWO ENTRY POINTS HAVE, AND THIS ONE IS THE
    // DEEPEST OF THE FOUR.
    //
    // `write_at` and `write_at_io` both open with this and document it
    // ("a zero-length write is a no-op"); the two by-record-number
    // entry points did not, and this is the one all four converge on.
    // An empty write is not inert down here. `end` becomes `offset`, the
    // past-EOF check passes, and for any `initialized_length < offset`
    // the zero-fill below runs and the field is then advanced to
    // `offset` -- so a write of nothing rewrites metadata and can zero
    // gigabytes of clusters, where the contract says `Ok(0)`.
    //
    // It also removes an underflow rather than merely a surprise:
    // `vcn_last = (end - 1) / cluster_size` a few lines down underflows
    // for `end == 0`, i.e. an empty write at offset 0, and
    // `vcn_last - vcn_first` underflows for an empty write at any
    // cluster-aligned non-zero offset. Both need `data.is_empty()`:
    // with one byte or more, `end > offset` gives `vcn_last >=
    // vcn_first`, so neither subtraction can go below zero and the
    // guard here is what makes that true for every caller.
    //
    // That is also what keeps `data_runs::range_has_hole_or_past_end`'s
    // in-crate overflow proof standing -- the proof assumes at least one
    // byte, and this is the only entry point that could have broken it.
    // See #218.
    if data.is_empty() {
        return Ok(0);
    }
    let (params, record) = read_mft_record_io(io, record_number)?;
    let cluster_size = params.cluster_size;

    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    if loc.is_resident {
        return Err(Error::io(
            "write_at only supports non-resident $DATA in W1 (resident grow lands in W2)",
        ));
    }

    refuse_transformed_data(&record, &loc, "write_at")?;

    let value_length = loc
        .non_resident_value_length
        .ok_or(Error::io("missing non-resident value_length"))?;
    // Everything from initialized_length to data_length reads as zeros
    // whatever is on the clusters -- `read.rs` clamps to
    // `min(data_size, init_size)`, and so does Windows. A write that
    // ends past this has to move it, or the bytes it just put on the
    // disk are unreachable through every reader that obeys the field.
    let init_off = loc.attr_offset + NONRES_INITIALIZED_LENGTH;
    let initialized_length = u64::from_le_bytes(
        record[init_off..init_off + 8]
            .try_into()
            .map_err(|_| "short record reading initialized_length")?,
    )
    .min(value_length);
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(Error::io("offset + len overflow"))?;
    if end > value_length {
        return Err(Error::io(format!(
            "write past EOF: offset={offset} len={} > value_length={value_length}",
            data.len()
        )));
    }

    let mapping_offset = loc
        .non_resident_mapping_pairs_offset
        .ok_or(Error::io("missing mapping_pairs_offset"))? as usize;
    let mapping_start = loc.attr_offset + mapping_offset;
    let mapping_end = loc.attr_offset + loc.attr_length;
    if mapping_end > record.len() || mapping_start >= mapping_end {
        return Err(Error::io("mapping_pairs range out of record"));
    }
    let runs = data_runs::decode_runs(&record[mapping_start..mapping_end])?;

    let vcn_first = offset / cluster_size;
    let vcn_last = (end - 1) / cluster_size;
    let n_clusters = vcn_last - vcn_first + 1;
    if data_runs::range_has_hole_or_past_end(&runs, vcn_first, n_clusters) {
        return Err(Error::io(format!(
            "write range covers a sparse hole or extends past mapped clusters \
             (vcn {vcn_first}..{}); W2 will handle allocation",
            vcn_first + n_clusters
        )));
    }

    // A write that starts past initialized_length leaves a gap, and
    // raising the field over it would publish whatever the clusters held
    // before -- the same bug as the one above, pointing the other way.
    // Zero the gap on disk first. Unmapped VCNs are skipped: nothing
    // reads them as anything but zeros either way.
    if offset > initialized_length {
        zero_fill_range_io(io, &params, &runs, initialized_length, offset)?;
    }

    // Walk the runs for the target range and write each contiguous span.
    let mut cursor_in_data = 0usize;
    let mut file_offset = offset;

    while cursor_in_data < data.len() {
        let vcn = file_offset / cluster_size;
        let off_in_cluster = file_offset % cluster_size;
        let run = find_run_for_vcn(&runs, vcn)
            .ok_or_else(|| Error::io(format!("no run for VCN {vcn}")))?;
        let lcn = run.lcn.expect("hole already rejected");
        // bytes we can write without crossing this run's end:
        let max_in_this_run = bytes_to_run_end(run, cluster_size, file_offset)?;
        let remaining = (data.len() - cursor_in_data) as u64;
        let chunk = remaining.min(max_in_this_run) as usize;

        // Checked and bounded by the volume and the device; see
        // `mft_io::cluster_span`. `decode_runs` rejects only a negative
        // absolute LCN, so an LCN near 2^52 at 4 KiB clusters wrapped
        // this product to a LOW offset -- the caller's file bytes over
        // the boot sector, $MFT or $Bitmap, reported as a successful
        // write.
        let disk_offset = crate::mft_io::cluster_span(
            &params,
            lcn,
            vcn - run.starting_vcn,
            off_in_cluster,
            chunk as u64,
            io.size(),
        )?;
        io.write_all_at(disk_offset, &data[cursor_in_data..cursor_in_data + chunk])
            .map_err(|e| format!("write: {e}"))?;

        cursor_in_data += chunk;
        file_offset += chunk as u64;
    }

    io.sync()?;

    // The data is on the platter before the field that publishes it
    // moves, so a crash between the two leaves bytes unread rather than
    // uninitialised clusters exposed as file content. Same ordering
    // discipline `truncate` documents for its own.
    if end > initialized_length {
        update_mft_record_io(io, record_number, |record| {
            let loc = attr_io::find_attribute(record, AttrType::Data, None)
                .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
            record[loc.attr_offset + NONRES_INITIALIZED_LENGTH
                ..loc.attr_offset + NONRES_INITIALIZED_LENGTH + 8]
                .copy_from_slice(&end.to_le_bytes());
            Ok(())
        })?;
    }

    Ok(data.len() as u64)
}

/// Write zeros over `[from, to)` of a non-resident value, cluster by
/// cluster.
///
/// Used before `initialized_length` is raised over a region nothing
/// wrote. A VCN with no run behind it is skipped rather than being an
/// error: a sparse hole, and anything past the mapped runs, already
/// reads as zeros.
///
/// One cluster's worth of zeros is allocated, not the whole span --
/// the gap between a grow and a write at the far end of it can be
/// gigabytes.
fn zero_fill_range_io<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    runs: &[DataRun],
    from: u64,
    to: u64,
) -> Result<(), Error> {
    if to <= from {
        return Ok(());
    }
    let cluster_size = params.cluster_size;
    let zeros = vec![0u8; cluster_size as usize];
    for vcn in (from / cluster_size)..=((to - 1) / cluster_size) {
        let Some(run) = find_run_for_vcn(runs, vcn) else {
            continue; // hole, or past the mapped runs: already zeros
        };
        let Some(lcn) = run.lcn else {
            continue; // sparse hole: already zeros
        };
        let cluster_byte = vcn * cluster_size;
        let start = from.max(cluster_byte);
        let stop = to.min(cluster_byte + cluster_size);
        let len = stop - start;
        // Checked and bounded by the volume and the device; see
        // `mft_io::cluster_span`.
        let disk_offset = crate::mft_io::cluster_span(
            params,
            lcn,
            vcn - run.starting_vcn,
            start - cluster_byte,
            len,
            io.size(),
        )?;
        io.write_all_at(disk_offset, &zeros[..len as usize])
            .map_err(|e| format!("zero-fill: {e}"))?;
    }
    Ok(())
}

/// Refuse a `$DATA` whose value is transformed, or whose attribute
/// carries accounting a plain write would leave stale.
///
/// The three entry points that call this each had their own copy of the
/// test, and each copy masked `flags & 0x00FF` -- the compression-unit
/// field alone -- while its comment said "low byte of flags carries
/// compression_unit encoding + sparse + encrypted" and its error
/// message named all three. Sparse is `0x8000` and encrypted is
/// `0x4000`; neither is in the low byte, so both passed all three
/// gates.
///
/// What that let through: writing plaintext into an `$EFS` file's
/// clusters leaves it partly ciphertext and partly not, and it decrypts
/// to noise in the region written -- irreversibly, because the original
/// ciphertext is gone, and invisibly until someone opens it on Windows.
/// Writing into a sparse file's mapped clusters leaves
/// `total_allocated_size` (`+0x40` of the extended header) describing an
/// allocation that no longer matches, which is exactly what chkdsk
/// checks.
///
/// One predicate, shared, and the mask lives in `attr_io` beside the
/// offset it is read from, because three private copies is how these
/// drifted from the reader in the first place.
fn refuse_transformed_data(
    record: &[u8],
    loc: &attr_io::AttrLocation,
    what: &str,
) -> Result<(), Error> {
    let flags = attr_io::attribute_flags(record, loc).ok_or_else(|| {
        Error::io(format!(
            "{what}: record too short to read the $DATA attribute flags"
        ))
    })?;
    if flags & attr_io::attr_flags::TRANSFORMED != 0 {
        return Err(Error::io(format!(
            "{what}: {} $DATA is {} (flags={flags:#06x})",
            if loc.is_resident {
                "resident"
            } else {
                "non-resident"
            },
            attr_io::describe_transform_flags(flags)
        )));
    }
    Ok(())
}

fn find_run_for_vcn(runs: &[DataRun], vcn: u64) -> Option<&DataRun> {
    runs.iter()
        .find(|r| vcn >= r.starting_vcn && vcn < r.starting_vcn + r.length)
}

/// How many bytes can be written at `file_offset` before the write
/// crosses out of `run`.
///
/// EVERY OPERAND HERE IS DISK-SUPPLIED, SO EVERY STEP IS CHECKED.
///
/// This is the bound the non-resident write loop chops its data into, and
/// it used to be three bare operations inline:
///
/// ```text
/// let run_end_vcn = run.starting_vcn + run.length;
/// let run_end_offset = run_end_vcn * cluster_size;
/// let max_in_this_run = run_end_offset - file_offset;
/// ```
///
/// `starting_vcn` and `length` come from a `$DATA` mapping-pair list and
/// `cluster_size` from the boot sector, so a corrupt or hostile volume
/// chooses all three. The multiply is the one a real volume can reach:
/// `decode_runs` bounds the accumulated VCN it hands out, so the add
/// cannot carry for a decoded list, but `length` itself is unbounded —
/// one run of `2^52` clusters at a 4 KiB cluster size overflows the
/// product. In debug that panicked (a corrupt volume taking the process
/// down); in release, with `overflow-checks` off, it wrapped
/// `run_end_offset` to a *low* value, and since `file_offset` is a real
/// in-flight write position the subtraction then underflowed to a huge
/// `u64` — leaving `remaining.min(max_in_this_run)` no longer bounded by
/// the run at all.
///
/// The surrounding comment at the call site — "Checked and bounded by the
/// volume and the device; see `mft_io::cluster_span`" — is about the
/// destination offset computed a few lines later, not about this bound.
/// See #243.
///
/// A zero-byte answer is refused rather than returned: `chunk` would be
/// 0, the loop would neither advance `cursor_in_data` nor return, and a
/// `file_offset` sitting exactly on the run's end byte would spin
/// forever. It cannot happen for a run `find_run_for_vcn` selected, which
/// is why it is an error and not a special case.
fn bytes_to_run_end(run: &DataRun, cluster_size: u64, file_offset: u64) -> Result<u64, Error> {
    let run_end_vcn = run.starting_vcn.checked_add(run.length).ok_or_else(|| {
        format!(
            "run at VCN {} has no end: length {} overflows the VCN space",
            run.starting_vcn, run.length
        )
    })?;
    let run_end_offset = run_end_vcn.checked_mul(cluster_size).ok_or_else(|| {
        format!(
            "run ending at VCN {run_end_vcn} is past the addressable end of the \
             volume at a cluster size of {cluster_size}"
        )
    })?;
    match run_end_offset.checked_sub(file_offset) {
        Some(0) | None => Err(Error::io(format!(
            "write offset {file_offset} is not inside the run that maps it, \
             which ends at byte {run_end_offset}"
        ))),
        Some(n) => Ok(n),
    }
}

// ---------------------------------------------------------------------------
// Truncate (shrink only — W2.5 MVP)
// ---------------------------------------------------------------------------

/// Resize a file's `$DATA` to `new_size` bytes. A resident value is cut or
/// zero-extended, and promoted when it outgrows its record. A non-resident
/// one grows as [`grow_nonresident`] does, or shrinks: clusters
/// that fall past the new end are freed in `$Bitmap`; the attribute's
/// mapping-pairs are rewritten; `value_length` / `allocated_length` /
/// `initialized_length` are updated.
///
/// The MFT record is updated BEFORE the bitmap bits are freed so a
/// mid-operation crash leaves the volume in the worst case with some
/// orphaned still-allocated clusters (wasted space, recoverable by
/// scan) — not with the file pointing at clusters that another
/// allocation could claim.
///
/// Rejects a non-resident `$DATA` with the compressed, sparse or encrypted
/// flag set.
pub fn truncate(image: &Path, file_path: &str, new_size: u64) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    truncate_io(&mut io, file_path, new_size)
}

pub fn truncate_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_size: u64,
) -> Result<u64, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, "truncate")?;
    check_quota_recharge_io(io, rec, Some(new_size))?;
    // A FILE WITH AN $ATTRIBUTE_LIST IS RESIZED THROUGH IT.
    //
    // Its unnamed `$DATA` may be in an extension record, where the base
    // record's walk calls it missing, and its base record may have no room
    // for the stream to grow (#790, part of #663). The record-number entry
    // point resizes it through the list (#796).
    if listed_regular_file_io(io, rec)? {
        return truncate_by_record_number_io(io, rec, new_size);
    }
    // A resident value is resized and written back whole: cut short, or
    // extended with zeros, promoted if it outgrows the record (#500).
    if let Some(mut value) = resident_data_value_io(io, rec)? {
        let size = usize::try_from(new_size).map_err(|_| Error::io("size too large"))?;
        value.resize(size, 0);
        write_file_contents_io(io, file_path, &value)?;
        refresh_directory_entry_sizes_io(io, rec)?;
        return Ok(new_size);
    }
    let size = truncate_by_record_number_io(io, rec, new_size)?;
    finish_data_write_io(io, rec)?;
    Ok(size)
}

/// Resize the unnamed `$DATA` of a file with an `$ATTRIBUTE_LIST`: the
/// stream is read through the list, cut short or extended with zeros, and
/// rewritten where the list keeps it, as `write_at` does (#789); the
/// clusters past the new end are freed once the records no longer name them.
fn truncate_listed_unnamed_data_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    new_size: u64,
) -> Result<(), Error> {
    let size = usize::try_from(new_size).map_err(|_| Error::io("size too large"))?;
    let mut value = crate::read::read_attribute_value(io, rec, AttrType::Data, None)?;
    value.resize(size, 0);
    write_listed_unnamed_data_io(io, rec, &value).map(|_| ())
}

/// Resize the resident unnamed `$DATA` of the file whose base record is
/// `rec`, as [`truncate_io`] does by path: cut short, or extended with
/// zeros, and moved into clusters when it outgrows the record (#1398). A
/// record too full even for the non-resident form gains an
/// `$ATTRIBUTE_LIST`, as a path-based write does (#788).
fn truncate_resident_data_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    new_size: u64,
) -> Result<(), Error> {
    let mut value = resident_data_value_io(io, rec)?
        .ok_or_else(|| Error::io("truncate: unnamed $DATA is no longer resident"))?;
    let size = usize::try_from(new_size).map_err(|_| Error::io("size too large"))?;
    if size == value.len() {
        return Ok(());
    }
    check_quota_recharge_io(io, rec, Some(new_size))?;
    value
        .try_reserve_exact(size.saturating_sub(value.len()))
        .map_err(|e| Error::no_space(format!("truncate: cannot hold {size} bytes: {e}")))?;
    value.resize(size, 0);
    match write_resident_value_io(io, rec, &value) {
        Ok(()) => {}
        Err(ResidentWriteError::NeedsPromotion(_)) => {
            let (_, record) = read_mft_record_io(io, rec)?;
            let is_directory =
                crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
            if !is_directory && !holds_nonresident_data(&record) {
                write_listed_unnamed_data_io(io, rec, &value)?;
            } else {
                promote_resident_record_data_io(io, rec, &value)?;
            }
        }
        Err(ResidentWriteError::Other(error)) => return Err(error),
    }
    finish_data_write_io(io, rec)
}

/// Attribute-header offsets for non-resident lengths (Microsoft's ATTRIBUTE_RECORD_HEADER devnote).
const NONRES_ALLOCATED_LENGTH: usize = 0x28;
const NONRES_DATA_LENGTH: usize = 0x30;
const NONRES_INITIALIZED_LENGTH: usize = 0x38;
const NONRES_LAST_VCN: usize = 0x18;

/// See [`truncate`]. Takes a record number instead of a path, and resizes
/// a resident, non-resident or listed unnamed `$DATA` in either direction.
/// A resident or listed value is rewritten whole, and its times, directory
/// entry sizes and quota charge follow it.
pub fn truncate_by_record_number(
    image: &Path,
    record_number: u64,
    new_size: u64,
) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    truncate_by_record_number_io(&mut io, record_number, new_size)
}

pub fn truncate_by_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    new_size: u64,
) -> Result<u64, Error> {
    refuse_metafile_io(io, record_number, "truncate")?;
    // A FILE WITH AN $ATTRIBUTE_LIST IS RESIZED THROUGH IT, whichever entry
    // point reached it: the base record alone may not hold the unnamed
    // `$DATA` at all (#796, the record-number half of #790).
    if listed_regular_file_io(io, record_number)? {
        truncate_listed_unnamed_data_io(io, record_number, new_size)?;
        finish_data_write_io(io, record_number)?;
        return Ok(new_size);
    }
    let (params, record) = read_mft_record_io(io, record_number)?;
    let cluster_size = params.cluster_size;

    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    refuse_transformed_data(&record, &loc, "truncate")?;
    if loc.is_resident {
        let volume = params
            .total_sectors
            .saturating_mul(u64::from(params.bytes_per_sector));
        if new_size > volume {
            return Err(Error::no_space(format!(
                "truncate: no space for {new_size} bytes on a volume of {volume}"
            )));
        }
        truncate_resident_data_io(io, record_number, new_size)?;
        return Ok(new_size);
    }

    let current_len = loc
        .non_resident_value_length
        .ok_or(Error::io("no value_length"))?;
    if new_size > current_len {
        // Growing a non-resident file is exactly what grow_nonresident does
        // (allocate clusters, extend data_size, leave initialized_length so
        // the new tail reads back as zeros). Route to it rather than
        // duplicating the allocation logic — same on-disk result.
        return grow_nonresident_by_record_number_io(io, record_number, new_size);
    }
    if new_size == current_len {
        return Ok(new_size);
    }

    // Decode existing runs.
    let mapping_offset = loc
        .non_resident_mapping_pairs_offset
        .ok_or(Error::io("missing mapping_pairs_offset"))? as usize;
    let mapping_start = loc.attr_offset + mapping_offset;
    let mapping_end = loc.attr_offset + loc.attr_length;
    let runs = data_runs::decode_runs(&record[mapping_start..mapping_end])?;

    // new_last_vcn: None if new_size == 0; else ceil(new_size / cs) - 1.
    let new_last_vcn: Option<u64> = if new_size == 0 {
        None
    } else {
        Some((new_size - 1) / cluster_size)
    };

    let (new_runs, clusters_to_free) = split_runs_for_shrink(&runs, new_last_vcn);

    // Encode the trimmed runs.
    let new_mapping = data_runs::encode_runs(&new_runs)?;
    let mapping_capacity = mapping_end - mapping_start;
    if new_mapping.len() > mapping_capacity {
        return Err(Error::io(format!(
            "trimmed mapping_pairs exceed attr header capacity ({} > {})",
            new_mapping.len(),
            mapping_capacity
        )));
    }

    let new_allocated = new_last_vcn.map(|lv| (lv + 1) * cluster_size).unwrap_or(0);
    let new_last_vcn_field = new_last_vcn.map(|lv| lv as i64).unwrap_or(-1);

    // Rewrite the MFT record FIRST. Once this sync completes, the file's
    // logical size + mapping no longer references the clusters we're
    // about to free. Then free clusters in $Bitmap.
    update_mft_record_io(io, record_number, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
        let attr_start = loc.attr_offset;
        let mapping_offset =
            loc.non_resident_mapping_pairs_offset
                .ok_or(Error::io("missing mapping_pairs_offset"))? as usize;
        let mapping_abs = attr_start + mapping_offset;
        let mapping_end_abs = attr_start + loc.attr_length;

        // Write new mapping; zero-pad the tail of the mapping region so
        // the attribute length stays the same (we avoid resizing the
        // attribute here; that's W2.1 work).
        record[mapping_abs..mapping_abs + new_mapping.len()].copy_from_slice(&new_mapping);
        for i in (mapping_abs + new_mapping.len())..mapping_end_abs {
            record[i] = 0;
        }

        // Patch lengths. `initialized_length` is clamped to the new size
        // (can't be past EOF).
        let init_off = attr_start + NONRES_INITIALIZED_LENGTH;
        let cur_init = u64::from_le_bytes(record[init_off..init_off + 8].try_into().unwrap());
        let new_init = cur_init.min(new_size);

        record[attr_start + NONRES_ALLOCATED_LENGTH..attr_start + NONRES_ALLOCATED_LENGTH + 8]
            .copy_from_slice(&new_allocated.to_le_bytes());
        record[attr_start + NONRES_DATA_LENGTH..attr_start + NONRES_DATA_LENGTH + 8]
            .copy_from_slice(&new_size.to_le_bytes());
        record[attr_start + NONRES_INITIALIZED_LENGTH..attr_start + NONRES_INITIALIZED_LENGTH + 8]
            .copy_from_slice(&new_init.to_le_bytes());

        // last_vcn (i64 LE at +0x18). For empty files, spec uses -1.
        record[attr_start + NONRES_LAST_VCN..attr_start + NONRES_LAST_VCN + 8]
            .copy_from_slice(&new_last_vcn_field.to_le_bytes());

        Ok(())
    })?;

    // Now free the freed clusters.
    if !clusters_to_free.is_empty() {
        let bm = bitmap::locate_bitmap_io(io)?;
        for (lcn, n) in &clusters_to_free {
            // Best-effort: if a double-free occurs we report, but don't
            // undo the earlier record update — the file size change has
            // committed.
            bitmap::free_io(io, &bm, *lcn, *n)
                .map_err(|e| e.context(format!("free clusters [{lcn}..{}]", lcn + n)))?;
        }
    }

    Ok(new_size)
}

/// Grow a non-resident file's `$DATA` to `new_size` bytes. Allocates
/// enough contiguous free clusters to cover the new end-of-file,
/// appends them to the run list, rewrites mapping-pairs and lengths.
///
/// Bytes in the newly-allocated range read as zero via NTFS's
/// `initialized_length` mechanism: we leave `initialized_length`
/// where it was so readers zero-fill the tail.
///
/// By path, a resident value is resized as [`truncate`] resizes it, and
/// promoted when it outgrows its record. A compressed, encrypted or sparse
/// non-resident stream is refused.
///
/// **Limits:**
/// * One contiguous allocation only. If the volume doesn't have a
///   contiguous free run large enough, returns an error — the caller
///   can retry with a smaller `new_size` or `fsck`.
/// * The new mapping-pairs must fit the MFT record. The attribute grows
///   inside the record to hold them, and only a record with no room left
///   refuses.
pub fn grow_nonresident(image: &Path, file_path: &str, new_size: u64) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    grow_nonresident_io(&mut io, file_path, new_size)
}

pub fn grow_nonresident_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_size: u64,
) -> Result<u64, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, "grow")?;
    // A resident value grows the way truncate grows it (#500).
    if resident_data_value_io(io, rec)?.is_some() {
        return truncate_io(io, file_path, new_size);
    }
    let size = grow_nonresident_by_record_number_io(io, rec, new_size)?;
    finish_data_write_io(io, rec)?;
    Ok(size)
}

pub fn grow_nonresident_by_record_number(
    image: &Path,
    record_number: u64,
    new_size: u64,
) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    grow_nonresident_by_record_number_io(&mut io, record_number, new_size)
}

pub fn grow_nonresident_by_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    new_size: u64,
) -> Result<u64, Error> {
    refuse_metafile_io(io, record_number, "grow")?;
    let (params, record) = read_mft_record_io(io, record_number)?;
    let cluster_size = params.cluster_size;

    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    if loc.is_resident {
        return Err(Error::io(
            "grow_nonresident: refusing resident $DATA (use W2.2 promotion)",
        ));
    }
    refuse_transformed_data(&record, &loc, "grow")?;

    let current_len = loc
        .non_resident_value_length
        .ok_or(Error::io("no value_length"))?;
    if new_size <= current_len {
        return Err(Error::io(format!(
            "grow: new_size {new_size} not greater than current {current_len}"
        )));
    }
    // Work out the charge the larger stream would cost before any cluster
    // is allocated or the record changes, so an enforced hard limit or
    // unchargeable owner refuses with the volume unchanged (#1586).
    check_quota_recharge_io(io, record_number, Some(new_size))?;

    let mapping_offset = loc
        .non_resident_mapping_pairs_offset
        .ok_or(Error::io("missing mapping_pairs_offset"))? as usize;
    let mapping_start = loc.attr_offset + mapping_offset;
    let mapping_end = loc.attr_offset + loc.attr_length;
    let mapping_capacity = mapping_end - mapping_start;
    let runs = data_runs::decode_runs(&record[mapping_start..mapping_end])?;

    // New allocated end (VCN+1 count) = ceil(new_size / cluster_size).
    let new_last_vcn = (new_size - 1) / cluster_size;
    let new_allocated = (new_last_vcn + 1) * cluster_size;

    let current_last_vcn: u64 = runs
        .iter()
        .map(|r| r.starting_vcn + r.length)
        .max()
        .unwrap_or(0);
    let need_clusters = (new_last_vcn + 1).saturating_sub(current_last_vcn);
    if need_clusters == 0 {
        // Partial-cluster grow — no new clusters, just extend lengths.
        return apply_grow_lengths_io(io, record_number, new_size, new_allocated);
    }

    // Ask bitmap for a contiguous run.
    let bm = bitmap::locate_bitmap_io(io)?;
    let hint = runs
        .iter()
        .rev()
        .find_map(|r| r.lcn.map(|lcn| lcn + r.length))
        .unwrap_or(params.mft_lcn.saturating_add(32));
    let new_lcn = bitmap::find_free_run_io(io, &bm, need_clusters, hint)?.ok_or_else(|| {
        Error::no_space(format!(
            "no contiguous free run of {need_clusters} clusters available"
        ))
    })?;
    bitmap::allocate_io(io, &bm, new_lcn, need_clusters)?;

    // EVERYTHING BELOW THE ALLOCATION IS FALLIBLE AND ROLLED BACK ONCE.
    //
    // The mapping-capacity branch inside `grow_commit_io` used to be the
    // only error path here that gave the clusters back. `encode_runs`
    // above it and the record commit below it both returned through `?`,
    // and each one leaves `need_clusters` marked in use with no record
    // naming them -- permanently, because nothing allocates them again
    // and no `unlink` will ever free them. Only `chkdsk /f` reclaims
    // them, and a driver retrying a grow against a flaky device burns
    // the free space on every attempt. See #146 and #251.
    match grow_commit_io(
        io,
        &params,
        record_number,
        &runs,
        new_lcn,
        need_clusters,
        current_last_vcn,
        new_size,
        new_allocated,
        new_last_vcn,
        mapping_capacity,
    ) {
        Ok(size) => Ok(size),
        Err(e) => Err(undo_cluster_allocation_io(
            io,
            &bm,
            &[(new_lcn, need_clusters)],
            e,
        )),
    }
}

/// What a grow's error says when the new run fits on the volume but its
/// mapping pairs do not fit in the attribute. [`replace_file_contents_io`]
/// recognises that failure, and only that one, as worth emptying the file
/// to retry as one run.
const MAPPING_CAPACITY_EXCEEDED: &str = "exceed attr capacity";

/// The part of [`grow_nonresident_by_record_number_io`] that runs after
/// the allocation, with every failure as a `?`.
///
/// Split out so the rollback has exactly one site; see
/// `undo_cluster_allocation_io`.
#[allow(clippy::too_many_arguments)]
fn grow_commit_io<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    record_number: u64,
    runs: &[DataRun],
    new_lcn: u64,
    need_clusters: u64,
    current_last_vcn: u64,
    new_size: u64,
    new_allocated: u64,
    new_last_vcn: u64,
    mapping_capacity: usize,
) -> Result<u64, Error> {
    // THE ALLOCATED EXTENT HAS TO BE ONE THE VOLUME CAN ADDRESS.
    //
    // This path committed with no `cluster_span` call anywhere, unlike
    // the three sites PR #200 fixed. `find_free_run_io` searches the
    // range `$Bitmap` declares for itself, and the allocator's capacity
    // is `volume_bytes().div_ceil(cluster_size)` -- which, on the
    // volumes this mkfs writes, includes a final partial cluster that
    // every transfer bound rejects. A free bit there produced a
    // committed, permanently allocated extent that nothing can ever read
    // or write, reported as a successful grow. Checked here, before the
    // record names the clusters, so the refusal rolls the allocation
    // back instead of persisting it. See #223.
    let span_bytes = need_clusters
        .checked_mul(params.cluster_size)
        .ok_or_else(|| {
            Error::io(format!(
                "grow: {need_clusters} clusters is not an addressable span"
            ))
        })?;
    crate::mft_io::cluster_span(params, new_lcn, 0, 0, span_bytes, io.size()).map_err(|e| {
        e.context(format!(
            "grow: the {need_clusters} clusters at LCN {new_lcn} are not on the volume"
        ))
    })?;

    // Build new run list. If the new allocation is contiguous with the
    // last dense run, extend that run; otherwise append a new run.
    let mut new_runs = runs.to_vec();
    let extend_last = new_runs
        .last()
        .and_then(|r| r.lcn.map(|lcn| lcn + r.length == new_lcn))
        .unwrap_or(false);
    if extend_last {
        let last = new_runs.last_mut().unwrap();
        last.length += need_clusters;
    } else {
        new_runs.push(DataRun {
            starting_vcn: current_last_vcn,
            length: need_clusters,
            lcn: Some(new_lcn),
        });
    }

    let new_mapping = data_runs::encode_runs(&new_runs)?;

    // Commit: rewrite MFT record with new mapping + lengths.
    update_mft_record_io(io, record_number, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
        let attr_start = loc.attr_offset;
        let mapping_offset =
            loc.non_resident_mapping_pairs_offset
                .ok_or(Error::io("missing mapping_pairs_offset"))? as usize;
        // The attribute grows into the record when its mapping pairs outgrow
        // it (#1240). Only a record with no room left refuses.
        let mapping_len = new_mapping.len();
        if mapping_len > mapping_capacity
            && !crate::attr_resize::grow_non_resident_for_mapping(
                record,
                attr_start,
                mapping_offset,
                mapping_len,
            )
        {
            return Err(Error::io(format!(
                "new mapping_pairs ({mapping_len} bytes) {MAPPING_CAPACITY_EXCEEDED} \
                 ({mapping_capacity}), and the record has no room to grow the attribute."
            )));
        }
        let attr_length = u32::from_le_bytes(
            record[attr_start + 4..attr_start + 8]
                .try_into()
                .expect("four bytes"),
        ) as usize;
        let mapping_abs = attr_start + mapping_offset;
        let mapping_end_abs = attr_start + attr_length;

        record[mapping_abs..mapping_abs + new_mapping.len()].copy_from_slice(&new_mapping);
        for i in (mapping_abs + new_mapping.len())..mapping_end_abs {
            record[i] = 0;
        }

        // Lengths:
        //   allocated_length = new_allocated
        //   data_length = new_size
        //   initialized_length unchanged (new bytes zero-fill via spec)
        record[attr_start + NONRES_ALLOCATED_LENGTH..attr_start + NONRES_ALLOCATED_LENGTH + 8]
            .copy_from_slice(&new_allocated.to_le_bytes());
        record[attr_start + NONRES_DATA_LENGTH..attr_start + NONRES_DATA_LENGTH + 8]
            .copy_from_slice(&new_size.to_le_bytes());
        let new_last_vcn_i = new_last_vcn as i64;
        record[attr_start + NONRES_LAST_VCN..attr_start + NONRES_LAST_VCN + 8]
            .copy_from_slice(&new_last_vcn_i.to_le_bytes());
        Ok(())
    })?;

    Ok(new_size)
}

/// Used by grow when only lengths change (no new clusters needed).
fn apply_grow_lengths_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    new_size: u64,
    new_allocated: u64,
) -> Result<u64, Error> {
    update_mft_record_io(io, record_number, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
        let attr_start = loc.attr_offset;
        record[attr_start + NONRES_ALLOCATED_LENGTH..attr_start + NONRES_ALLOCATED_LENGTH + 8]
            .copy_from_slice(&new_allocated.to_le_bytes());
        record[attr_start + NONRES_DATA_LENGTH..attr_start + NONRES_DATA_LENGTH + 8]
            .copy_from_slice(&new_size.to_le_bytes());
        Ok(())
    })?;
    Ok(new_size)
}

/// Split `runs` into (kept, freed) for a shrink to `new_last_vcn`.
/// `None` ⇒ free everything (truncate to 0).
fn split_runs_for_shrink(
    runs: &[DataRun],
    new_last_vcn: Option<u64>,
) -> (Vec<DataRun>, Vec<(u64, u64)>) {
    let mut kept = Vec::new();
    let mut freed = Vec::new();
    for r in runs {
        match new_last_vcn {
            None => {
                if let Some(lcn) = r.lcn {
                    freed.push((lcn, r.length));
                }
            }
            Some(lv) => {
                if r.starting_vcn > lv {
                    if let Some(lcn) = r.lcn {
                        freed.push((lcn, r.length));
                    }
                } else if r.starting_vcn + r.length - 1 <= lv {
                    kept.push(*r);
                } else {
                    let keep_len = lv + 1 - r.starting_vcn;
                    let free_len = r.length - keep_len;
                    kept.push(DataRun {
                        starting_vcn: r.starting_vcn,
                        length: keep_len,
                        lcn: r.lcn,
                    });
                    if let Some(lcn) = r.lcn {
                        freed.push((lcn + keep_len, free_len));
                    }
                }
            }
        }
    }
    (kept, freed)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn write_u64_at(record: &mut [u8], off: usize, v: Option<u64>) {
    if let Some(v) = v {
        record[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

// ---------------------------------------------------------------------------
// Rename (same-length, same-parent) — W3 first primitive
// ---------------------------------------------------------------------------

/// Rename a file in place. `old_path` is the current absolute path;
/// `new_name` is the new basename (no `/`). The new name must have the
/// **same UTF-16 length** as the current name; [`rename`] takes any
/// length.
///
/// Patches both:
///   1. the parent directory's `$INDEX_ROOT` entry for the file (the
///      name that gets returned from `readdir`)
///   2. each matching `$FILE_NAME` attribute in the file's own MFT
///      record
///
/// The entry is found in `$INDEX_ROOT` or in any of the directory's INDX
/// blocks, and moved to the slot the new name sorts into when it no
/// longer sorts where it is (#466).
pub fn rename_same_length(image: &Path, old_path: &str, new_name: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    rename_same_length_io(&mut io, old_path, new_name)
}

pub fn rename_same_length_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_name: &str,
) -> Result<(), Error> {
    let parent_path = parent_path_of(old_path);
    rename_same_length_unstamped_io(io, old_path, new_name)?;
    let parent = resolve_path_to_record_number_io(io, &parent_path)?;
    stamp_written_io(io, parent)?;
    let file = resolve_path_to_record_number_io(
        io,
        &format!("{}/{new_name}", parent_path.trim_end_matches('/')),
    )?;
    stamp_changed_io(io, file)
}

/// [`rename_same_length_io`] without advancing the times of what it
/// changed; see [`stamp_written_io`].
fn rename_same_length_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_name: &str,
) -> Result<(), Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    validate_basename(new_name)?;
    let (parent_rec, file_rec, current_basename) =
        resolve_parent_and_child_io(io, old_path, "rename")?;
    refuse_metafile_io(io, file_rec, &format!("rename {old_path}"))?;

    // Pre-check lengths (UTF-16 code units).
    let old_u16_len = current_basename.encode_utf16().count();
    let new_u16_len = new_name.encode_utf16().count();
    if old_u16_len != new_u16_len {
        return Err(Error::io(format!(
            "same-length rename required (old {old_u16_len}, new {new_u16_len} UTF-16 units)"
        )));
    }

    // 1) Patch the parent's index entry. First check whether it lives
    //    in the resident $INDEX_ROOT or spills into $INDEX_ALLOCATION;
    //    dispatch accordingly.
    let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    let ir_flags = index_io::index_root_flags(&parent_record_bytes).ok_or_else(|| {
        missing_index_root(&parent_record_bytes, "remove a name from a directory")
    })?;
    // Reject a destination that already exists: two $I30 entries with the
    // same key is corruption (chkdsk flags it) and a silent clobber leaks
    // the target. An exact-equal rename is a no-op, handled above only in
    // rename_io; guard it here too since this is also a public entrypoint.
    //
    // The entry this file already owns is not a collision. Now that the
    // lookup collates rather than comparing code units, renaming
    // readme.txt to README.TXT finds the file's OWN entry under the new
    // name -- a case-only rename is the one case where the destination
    // legitimately collates equal to the source, and Windows allows it.
    // THE FILE'S OWN ENTRY IS THE ONE BEING RENAMED, not any entry that
    // happens to name the same file. Excluding by record number assumes
    // a file has one name in a directory, and hard links break that: with
    // `A.txt` and `B.txt` both pointing at record 42, renaming `A.txt` to
    // `b.txt` found `B.txt`'s entry, saw the same record number, called it
    // "the file's own entry" and renamed in place -- leaving two `$I30`
    // entries with equal collation keys, which is the corruption this
    // check exists to prevent (#219).
    //
    // `record_offset` identifies the entry itself, which is the
    // distinction a record number cannot make. A case-only rename still
    // works, because there the clash IS the same entry.
    if new_name != current_basename {
        let own_in_root =
            index_io::find_index_entry(&parent_record_bytes, &current_basename, Some(&upcase))?;
        if let Some(clash) =
            index_io::find_index_entry(&parent_record_bytes, new_name, Some(&upcase))?
        {
            let is_own_entry = own_in_root
                .as_ref()
                .is_some_and(|own| own.record_offset == clash.record_offset);
            if !is_own_entry {
                return Err(Error::exists(format!(
                    "'{new_name}' already exists (record {}), and it is a different index entry \
                     from the one being renamed",
                    clash.file_record_number
                )));
            }
        }
        if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
            let ia = idx_block::load_for_directory_io(io, parent_rec)?;
            for vcn in ia.tree_block_vcns(io)? {
                let blk = idx_block::read_indx_block_io(io, &ia, vcn)?;
                let own_here =
                    index_io::find_entry_in_indx_block(&blk, &current_basename, Some(&upcase))?;
                if let Some(clash) =
                    index_io::find_entry_in_indx_block(&blk, new_name, Some(&upcase))?
                {
                    // Same block AND same offset: (vcn, offset) is the
                    // entry's identity once the block is fixed.
                    let is_own_entry = own_here
                        .as_ref()
                        .is_some_and(|own| own.record_offset == clash.record_offset);
                    if !is_own_entry {
                        return Err(Error::exists(format!(
                            "'{new_name}' already exists in this directory (record {}, INDX block \
                             VCN {vcn}), and it is a different index entry from the one being \
                             renamed",
                            clash.file_record_number
                        )));
                    }
                }
            }
        }
    } else {
        return Ok(());
    }

    // A NEW NAME CAN BELONG IN A DIFFERENT SLOT.
    //
    // The index is ordered by COLLATION_FILE_NAME, and every lookup --
    // this crate's, ntfs-3g's, the kernel's -- descends it by comparing
    // names. Writing the new name over the old one in place is right only
    // while the new name still sorts between the entry's neighbours. `d`
    // renamed to `a` beside `b` and `c` stayed after `c`, where no lookup
    // for `a` looks, so the rename returned Ok and the file could no
    // longer be found by name (#466). Such a rename takes the entry out
    // and inserts it again, the way a rename of another length does.
    if !rename_keeps_index_slot_io(
        io,
        parent_rec,
        &parent_record_bytes,
        ir_flags,
        &current_basename,
        new_name,
        &upcase,
    )? {
        return rename_into_new_index_slot_io(
            io,
            parent_rec,
            file_rec,
            ir_flags,
            &current_basename,
            new_name,
            &upcase,
        );
    }

    let in_root =
        index_io::find_index_entry(&parent_record_bytes, &current_basename, Some(&upcase))?;
    if let Some(entry_found) = in_root {
        if entry_found.file_record_number != file_rec {
            return Err(Error::io(format!(
                "parent's $INDEX_ROOT entry for '{current_basename}' points at record {} \
                 but the resolved path points at {file_rec}",
                entry_found.file_record_number
            )));
        }
        update_mft_record_io(io, parent_rec, |record| {
            let entry = index_io::find_index_entry(record, &current_basename, Some(&upcase))?
                .ok_or_else(|| Error::io("race: $INDEX_ROOT entry vanished during RMW"))?;
            index_io::rename_index_entry_same_length(record, &entry, new_name)
        })?;
    } else if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
        // Linear scan of allocated INDX blocks.
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        let mut patched = false;
        for vcn in ia.tree_block_vcns(io)? {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            if let Some(entry) =
                index_io::find_entry_in_indx_block(&block, &current_basename, Some(&upcase))?
            {
                if entry.file_record_number != file_rec {
                    return Err(Error::io(format!(
                        "INDX entry at VCN {vcn} points at {} but resolved {file_rec}",
                        entry.file_record_number
                    )));
                }
                idx_block::update_indx_block_io(io, &ia, vcn, |block| {
                    let entry = index_io::find_entry_in_indx_block(
                        block,
                        &current_basename,
                        Some(&upcase),
                    )?
                    .ok_or_else(|| Error::io("race: INDX entry vanished"))?;
                    index_io::rename_index_entry_same_length(block, &entry, new_name)
                })?;
                patched = true;
                break;
            }
        }
        if !patched {
            return Err(Error::io(format!(
                "no matching index entry for '{current_basename}' in parent record {parent_rec}"
            )));
        }
    } else {
        return Err(Error::io(format!(
            "no entry for '{current_basename}' in parent's resident $INDEX_ROOT \
             (parent has no $INDEX_ALLOCATION spillover)"
        )));
    }

    // 2) Patch the file's own $FILE_NAME attributes.
    //
    // STEP 1 IS ALREADY ON DISK. Both branches above write and sync the
    // parent's index entry under the NEW name, so returning the error
    // here used to leave the directory saying one name and the file's
    // own `$FILE_NAME` saying the other -- a torn rename, produced
    // silently, and the inconsistency chkdsk reports (#140).
    // `rename_replace_io` learned to undo its first step in 8021a3f;
    // this path, which handles the more common case, did not.
    //
    // The undo is the same edit backwards, and it can fail too. If it
    // does, both names are reported, because at that point neither this
    // function nor the caller knows which one the volume will answer to.
    if let Err(e) = rename_file_name_io(
        io,
        file_rec,
        parent_rec,
        &current_basename,
        |record| {
            index_io::rename_filename_attribute_same_length_under(
                record,
                parent_rec,
                &current_basename,
                new_name,
            )
        },
        nothing_to_move,
    ) {
        let undo = undo_index_rename_same_length(
            io,
            parent_rec,
            ir_flags,
            new_name,
            &current_basename,
            &upcase,
        );
        return Err(match undo {
            Ok(()) => e.map_message(|m| {
                format!(
                    "renaming the file's own $FILE_NAME failed ({m}); the directory entry was put \
                     back, so the file is still '{current_basename}'"
                )
            }),
            Err(ue) => e.map_message(|m| {
                format!(
                    "renaming the file's own $FILE_NAME failed ({m}), and putting the directory \
                     entry back failed too ({ue}): the directory now says '{new_name}' and the \
                     file's own $FILE_NAME says '{current_basename}' — run chkdsk"
                )
            }),
        });
    }

    Ok(())
}

/// Plan the removal as a resident leaf when the remaining keys fit. Keep
/// their original FILE_NAME bytes, remove both index attributes through the
/// list, publish the root, then release storage that no record maps (#817).
fn fold_listed_directory_index_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent: u64,
    child: u64,
    basename: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<bool, Error> {
    let (_, record) = read_mft_record_io(io, parent)?;
    let ia = idx_block::load_for_directory_io(io, parent)?;
    let root = index_io::parse_index_root_node_of(&record, "$I30", index_io::NodeKeys::FileNames)?;
    let wanted: Vec<u16> = basename.encode_utf16().collect();
    let mut remaining = Vec::new();
    let mut bytes = 0;
    let mut removed = false;
    // Bound retained keys by one MFT record. Large indexes take their
    // ordinary in-place removal path without building a whole-tree copy.
    let mut retain = |node: index_io::IndexNode| -> Result<bool, Error> {
        for mut entry in node.entries {
            let name = index_io::node_entry_name(&entry)?;
            if index_io::compare_names(&name, &wanted, Some(upcase)) == std::cmp::Ordering::Equal {
                let target =
                    u64::from_le_bytes(entry.key[..8].try_into().unwrap()) & 0x0000_FFFF_FFFF_FFFF;
                if removed || target != child {
                    return Err(Error::io(
                        "the directory index has a duplicate or mismatched removal target",
                    ));
                }
                removed = true;
                continue;
            }
            bytes += entry.key.len();
            if bytes > record.len() {
                return Ok(false);
            }
            entry.child = None;
            remaining.push((name, entry));
        }
        Ok(true)
    };
    if !retain(root)? {
        return Ok(false);
    }
    for vcn in ia.tree_block_vcns(io)? {
        let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        if !retain(index_io::parse_indx_node_of(
            &block,
            index_io::NodeKeys::FileNames,
        )?)? {
            return Ok(false);
        }
    }
    if !removed {
        return Err(Error::io("the directory index has no removal target"));
    }
    remaining.sort_by(|(a, _), (b, _)| index_io::compare_names(a, b, Some(upcase)));
    let leaf = index_io::IndexNode {
        entries: remaining.into_iter().map(|(_, entry)| entry).collect(),
        last_child: None,
    };
    let mut file = crate::attr_list::ListedFile::open(io, parent)?;
    let mut released = Vec::new();
    for ty in [AttrType::IndexAllocation, AttrType::Bitmap] {
        let found = file
            .find(ty, "$I30")?
            .ok_or_else(|| Error::io(format!("{ty:?}:$I30 missing")))?;
        released.extend(file.runs(&found)?);
        file.remove(ty, "$I30")?;
    }
    match file.change_base(|record| index_io::write_index_root_node_of(record, "$I30", &leaf)) {
        Ok(()) => {}
        Err(e) if e.contains("exceeds record capacity") => return Ok(false),
        Err(e) => return Err(file.abandon(io, e)),
    }
    file.commit(io)?;
    let bitmap = bitmap::locate_bitmap_io(io)?;
    for (lcn, count) in released {
        bitmap::free_io(io, &bitmap, lcn, count).map_err(|e| {
            e.context("the listed index folded back, but releasing its index clusters failed")
        })?;
    }
    Ok(true)
}

/// Put a same-length index-entry rename back, for the rollback above.
///
/// Renaming `from` to `to` in the parent's index is the same operation
/// whichever direction it runs in, so this is step 1 again with the
/// names swapped -- including the `$INDEX_ROOT` / INDX split, because a
/// directory that spilled is exactly the one whose entry is hardest to
/// find twice.
fn undo_index_rename_same_length<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    ir_flags: u8,
    from: &str,
    to: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    update_mft_record_io(io, parent_rec, |record| {
        match index_io::find_index_entry(record, from, Some(upcase))? {
            Some(entry) => index_io::rename_index_entry_same_length(record, &entry, to),
            None => Ok(()),
        }
    })?;
    // Did the resident index hold it? If so, the update above did the
    // work; otherwise look through the allocated blocks.
    let (_params, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    if index_io::find_index_entry(&parent_record_bytes, to, Some(upcase))?.is_some() {
        return Ok(());
    }
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Err(Error::io(format!(
            "the entry for '{from}' is no longer in the parent's resident $INDEX_ROOT, and the \
             directory has no $INDEX_ALLOCATION to look in"
        )));
    }
    let ia = idx_block::load_for_directory_io(io, parent_rec)?;
    for vcn in ia.tree_block_vcns(io)? {
        let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        if index_io::find_entry_in_indx_block(&block, from, Some(upcase))?.is_some() {
            return idx_block::update_indx_block_io(io, &ia, vcn, |block| {
                let entry = index_io::find_entry_in_indx_block(block, from, Some(upcase))?
                    .ok_or_else(|| Error::io("race: INDX entry vanished during rollback"))?;
                index_io::rename_index_entry_same_length(block, &entry, to)
            });
        }
    }
    Err(Error::io(format!(
        "could not find the entry for '{from}' to put it back"
    )))
}

/// Whether `new` still sorts between `old`'s neighbours in the parent's
/// index, so that writing it over `old` in place keeps the index in
/// collation order.
///
/// The neighbours are found among every name in the index rather than
/// by walking the tree in order: the blocks below are read in VCN order,
/// which is not key order. `new` keeps the slot when every name that
/// sorts before `old` also sorts before `new`, and every name after
/// `old` after `new`. A case-only rename always does.
fn rename_keeps_index_slot_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    parent_record_bytes: &[u8],
    ir_flags: u8,
    old: &str,
    new: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<bool, Error> {
    use std::cmp::Ordering;
    let mut entries = Vec::new();
    index_io::collect_index_root_entries(parent_record_bytes, &mut entries)?;
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        for vcn in ia.tree_block_vcns(io)? {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            index_io::collect_indx_block_entries(&block, &mut entries)?;
        }
    }
    let old: Vec<u16> = old.encode_utf16().collect();
    let new: Vec<u16> = new.encode_utf16().collect();
    Ok(entries.iter().all(|e| {
        let name: Vec<u16> = e.name.encode_utf16().collect();
        match index_io::compare_names(&name, &old, Some(upcase)) {
            // The entry being renamed: no other name collates equal to it.
            Ordering::Equal => true,
            side => index_io::compare_names(&name, &new, Some(upcase)) == side,
        }
    }))
}

/// A same-length rename whose new name sorts into another slot of the
/// parent's index: the entry is taken out, inserted again under the new
/// name, and then the file's own `$FILE_NAME` is renamed.
///
/// The entry keeps everything but its name -- the times, sizes and flags
/// its `$FILE_NAME` key carries are copied, not rebuilt. Each step is
/// undone when a later one fails, and when an undo fails too, the error
/// names what the volume is left holding.
fn rename_into_new_index_slot_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    file_rec: u64,
    ir_flags: u8,
    old: &str,
    new: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    let (old_entry, new_entry) =
        index_entry_bytes_renamed_io(io, parent_rec, file_rec, ir_flags, old, new, upcase)?;
    move_index_entry_io(
        io,
        parent_rec,
        file_rec,
        old,
        new,
        &old_entry,
        &new_entry,
        |io| {
            rename_file_name_io(
                io,
                file_rec,
                parent_rec,
                old,
                |record| {
                    index_io::rename_filename_attribute_same_length_under(
                        record, parent_rec, old, new,
                    )
                },
                nothing_to_move,
            )
        },
    )
}

/// Take `old_entry` -- the parent's entry for `old` -- out of the parent's
/// index, insert `new_entry` for `new` wherever it sorts, then rename the
/// file's own `$FILE_NAME` with `rename_file`. Shared by a same-length
/// rename that moves to another slot and a rename to another length in a
/// directory with INDX blocks (#466, #474).
///
/// Each step is undone when a later one fails, and when an undo fails too,
/// the error names what the volume is left holding. Either entry may come
/// from an interior node; both are inserted as a leaf holds them, since the
/// child VCN stays with the place the old entry is taken from.
#[allow(clippy::too_many_arguments)]
fn move_index_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    file_rec: u64,
    old: &str,
    new: &str,
    old_entry: &[u8],
    new_entry: &[u8],
    rename_file: impl FnOnce(&mut T) -> Result<(), Error>,
) -> Result<(), Error> {
    let old_entry = &index_io::entry_as_leaf(old_entry);
    let new_entry = &index_io::entry_as_leaf(new_entry);
    remove_parent_index_entry_io(io, parent_rec, file_rec, old).map_err(|e| {
        e.map_message(|m| {
            format!(
                "renaming '{old}' to '{new}' moves its entry to another place in the directory \
                 index, and taking it out of its present place failed: {m}"
            )
        })
    })?;

    let overflows = parent_index_overflows_io(io, parent_rec)?;
    if let Err(e) = insert_entry_in_parent_io(io, parent_rec, overflows, new_entry, new) {
        let undo = parent_index_overflows_io(io, parent_rec).and_then(|overflows| {
            insert_entry_in_parent_io(io, parent_rec, overflows, old_entry, old)
        });
        return Err(match undo {
            Ok(()) => e.map_message(|m| {
                format!(
                    "inserting the entry under '{new}' failed ({m}); the entry was put back, so \
                     the file is still '{old}'"
                )
            }),
            Err(ue) => e.map_message(|m| {
                format!(
                    "inserting the entry under '{new}' failed ({m}), and putting the entry for \
                     '{old}' back failed too ({ue}): the directory no longer lists the file, \
                     record {file_rec} — run chkdsk"
                )
            }),
        });
    }

    if let Err(e) = rename_file(io) {
        let undo = remove_parent_index_entry_io(io, parent_rec, file_rec, new).and_then(|()| {
            let overflows = parent_index_overflows_io(io, parent_rec)?;
            insert_entry_in_parent_io(io, parent_rec, overflows, old_entry, old)
        });
        return Err(match undo {
            Ok(()) => e.map_message(|m| {
                format!(
                    "renaming the file's own $FILE_NAME failed ({m}); the directory entry was put \
                     back, so the file is still '{old}'"
                )
            }),
            Err(ue) => e.map_message(|m| {
                format!(
                    "renaming the file's own $FILE_NAME failed ({m}), and putting the directory \
                     entry back failed too ({ue}): the directory may list neither '{old}' nor \
                     '{new}' for record {file_rec} — run chkdsk"
                )
            }),
        });
    }
    Ok(())
}

/// The bytes of `name`'s entry in the parent's index, wherever in the
/// tree it sits: as they are, and with the name rewritten to `new_name`.
fn index_entry_bytes_renamed_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    file_rec: u64,
    ir_flags: u8,
    name: &str,
    new_name: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (mut node, entry) = index_entry_io(io, parent_rec, Some(file_rec), ir_flags, name, upcase)?
        .ok_or_else(|| {
            Error::io(format!(
                "no index entry for '{name}' in parent record {parent_rec}"
            ))
        })?;
    let span = entry.record_offset..entry.record_offset + entry.length;
    let as_is = node[span.clone()].to_vec();
    index_io::rename_index_entry_same_length(&mut node, &entry, new_name)?;
    Ok((as_is, node[span].to_vec()))
}

/// `name`'s entry in the parent's index, wherever in the tree it sits:
/// the node holding it -- the parent's record or an INDX block -- and
/// where in that node it is, or `None` when the index has no such name.
/// With `file_rec`, an entry that points at another record is an error.
fn index_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    file_rec: Option<u64>,
    ir_flags: u8,
    name: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<Option<(Vec<u8>, index_io::IndexEntryLocation)>, Error> {
    let (_, record) = read_mft_record_io(io, parent_rec)?;
    let found = match index_io::find_index_entry(&record, name, Some(upcase))? {
        Some(entry) => Some((record, entry)),
        None if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 => {
            let ia = idx_block::load_for_directory_io(io, parent_rec)?;
            let mut found = None;
            for vcn in ia.tree_block_vcns(io)? {
                let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
                if let Some(entry) = index_io::find_entry_in_indx_block(&block, name, Some(upcase))?
                {
                    found = Some((block, entry));
                    break;
                }
            }
            found
        }
        None => None,
    };
    if let (Some(file_rec), Some((_, entry))) = (file_rec, &found) {
        if entry.file_record_number != file_rec {
            return Err(Error::io(format!(
                "the parent's index entry for '{name}' points at record {} but the resolved \
                 path points at {file_rec}",
                entry.file_record_number
            )));
        }
    }
    Ok(found)
}

/// Whether the parent's index has spilled out of `$INDEX_ROOT` into
/// INDX blocks, read fresh: an insert can promote it.
fn parent_index_overflows_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
) -> Result<bool, Error> {
    let (_, record) = read_mft_record_io(io, parent_rec)?;
    let flags = index_io::index_root_flags(&record)
        .ok_or_else(|| missing_index_root(&record, "change a directory's index"))?;
    Ok(flags & index_io::IH_FLAG_HAS_SUBNODES != 0)
}

// ---------------------------------------------------------------------------
// Create regular file (W3)
// ---------------------------------------------------------------------------
/// Reject anything that is not a single path component.
///
/// Empty, `.`, `..`, or containing a separator. `..` is the one that
/// matters and the one a hand-written check is most likely to miss: it
/// is two UTF-16 units, so a same-length rename of any two-character
/// name to `".."` satisfies the length rule and reaches the directory
/// index.
///
/// Written once because it was written five times, and the fifth —
/// `rename_same_length_io` — tested only for a separator and emptiness.
/// That path is public through `facade::rename_same_length` and through
/// the C ABI as `fs_ntfs_rename_same_length`, with no guard downstream.
/// The single gate every create, mkdir, link and rename passes through.
///
/// IT USED TO CHECK ONLY FOR PATH SEPARATORS, and this crate writes NTFS
/// volumes, where the name rule is Windows'. `create_file("/", "a:b")`
/// and `mkdir("/", "C:\\Windows")` both succeeded and wrote the
/// character into `$FILE_NAME` (#151). The entry is then on the volume
/// and enumerates, and Windows cannot address it: every Win32 path API
/// reads `a:b` as the stream `b` of the file `a`, and `C:\Windows` as a
/// path. Explorer lists such a file and then fails to open, rename, copy
/// or delete it -- a file the user cannot get rid of without a low-level
/// tool.
///
/// A host passing a name straight through from a POSIX API, where `:`
/// and `\` are ordinary characters, produces these as a matter of
/// course rather than as an edge case.
/// THE METAFILES ARE NOT FILES TO WRITE (#499). Records 0 to 15 are the
/// volume's own structures (`$MFT`, `$LogFile`, `$Volume`, `$Bitmap`,
/// `$UpCase`, ...) and 16 to 23 are reserved; `$Extend`'s children
/// (`$Quota`, `$ObjId`, `$Reparse`, `$UsnJrnl`, ...) are metafiles under
/// ordinary record numbers. Every write path took them like user files, and
/// the cluster guard in the free path, the only protection, fired after
/// the record and the index had changed. Windows does not list them and
/// ntfs-3g hides them, but a host listing the root through this crate shows
/// them, so an `rm -rf` on the mount reaches every one.
///
/// Called as each mutating entry point resolves its target, or the
/// directory it creates into, so a refusal leaves the volume untouched.
/// The root is record 5 and is a directory like any other.
/// `set_volume_label` and the repair paths keep their own entry points.
use crate::mft_bitmap::FIRST_USER_RECORD;
const ROOT_RECORD: u64 = 5;
const EXTEND_RECORD: u64 = 11;

pub(crate) fn refuse_metafile_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    what: &str,
) -> Result<(), Error> {
    if record_number < FIRST_USER_RECORD && record_number != ROOT_RECORD {
        return Err(Error::refused(format!(
            "{what}: MFT record {record_number} is one of the volume's own metafiles, \
             records 0 to 23 other than the root, and they are not changed through the \
             file API"
        )));
    }
    let (_, record) = read_mft_record_io(io, record_number)?;
    if let Some(loc) = attr_io::find_attribute(&record, AttrType::FileName, None) {
        if let Some(start) = attr_io::resident_value_start(&loc) {
            if let Some(parent) = record.get(start..start + 8) {
                let parent =
                    u64::from_le_bytes(parent.try_into().expect("8 bytes")) & 0x0000_FFFF_FFFF_FFFF;
                if parent == EXTEND_RECORD {
                    return Err(Error::refused(format!(
                        "{what}: MFT record {record_number} is in $Extend, one of the \
                         volume's own metafiles, which are not changed through the file API"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_basename(name: &str) -> Result<(), Error> {
    validate_win32_name("basename", name)?;
    // A RESERVED DEVICE NAME IS UNADDRESSABLE AS A FILE: Win32 path
    // parsing opens the device instead (#498). Which names it turns into
    // devices has changed between Windows releases, so this is the set
    // Windows refuses today, as measured on the Windows CI runner by
    // `test-disks/measure-win32-names.ps1` and graded by
    // `tests/win32_reserved_names.rs`. On Windows 10.0.26100 that is `NUL`
    // alone, in any case and with no extension: `CON`, `COM1`, `LPT1` and
    // `nul.txt` all become files through a full path.
    if name.eq_ignore_ascii_case("NUL") {
        return Err(Error::invalid(format!(
            "invalid basename '{name}': Windows opens its NUL device for this name, so a \
             file by it could never be opened, renamed or deleted"
        )));
    }
    Ok(())
}

/// A named stream's name, by the rules of a file name: Microsoft's
/// "Naming Files, Paths, and Namespaces" allows in a stream name exactly
/// the characters a file name allows. A stream called `a:b` or `x:$DATA`
/// can never be opened, because the colon is the stream delimiter, and a
/// NUL inside a counted name cuts it short differently for each reader
/// (#497).
fn validate_stream_name(name: &str) -> Result<(), Error> {
    validate_win32_name("stream name", name)
}

/// The checks a name Windows can address passes; `what` names it in the
/// error.
fn validate_win32_name(what: &str, name: &str) -> Result<(), Error> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::invalid(format!("invalid {what}: '{name}'")));
    }
    // The Win32 reserved set, and the control range. `/` is here as well
    // as in the check above, because it is both "not a component" and a
    // character NTFS refuses.
    if let Some(bad) = name.chars().find(|c| {
        matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || (*c as u32) < 0x20
    }) {
        return Err(Error::invalid(format!(
            "invalid {what} '{name}': Windows cannot address a name containing {bad:?}. \
             Reserved: \\ / : * ? \" < > | and the control characters"
        )));
    }
    // A TRAILING SPACE OR PERIOD IS UNADDRESSABLE FOR THE SAME REASON:
    // Windows strips both when it parses a path, so "report." names the
    // file "report" and can never reach the one actually on the volume.
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(Error::invalid(format!(
            "invalid {what} '{name}': Windows strips a trailing space or period when it \
             parses a path, so this name could never be opened by the name it has"
        )));
    }
    Ok(())
}

/// Create an empty regular file named `basename` inside the directory
/// at `parent_path`. Returns the new file's MFT record number.
///
/// **Limitations (MVP):**
/// * A full `$INDEX_ALLOCATION` node splits, and a full resident root hands
///   its entries down to a new index block, so the index gains levels as the
///   directory grows. The resident
///   `$Bitmap:$I30` lengthens with it. Growth stops when the directory's
///   record cannot hold the longer bitmap, or when the bitmap is already
///   non-resident; that is refused before the new record is allocated.
pub fn create_file(image: &Path, parent_path: &str, basename: &str) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    create_file_io(&mut io, parent_path, basename)
}

/// Undo the MFT-record allocation `create_file_io` / `mkdir_io` made,
/// after a later step of the create failed, and report the result of that
/// undo through the error the caller already receives.
///
/// `cause` stays the primary error, because it is the failure the caller
/// has to act on. What is new is that a failure *of the rollback itself*
/// is appended to it rather than discarded: a rollback that silently fails
/// leaks the MFT record. Its `$MFT:$Bitmap` bit stays set with no record
/// referencing it, `find_free_record_io` will never hand that slot out
/// again, and nothing short of chkdsk reclaims it — the volume quietly
/// loses one file's worth of capacity per failed create, and the operator
/// is told only about the original error.
///
/// `clear_in_use` asks for the record's IN_USE flag to be cleared first.
/// That is only meaningful once the record bytes have actually landed on
/// disk; before that there is nothing to clear.
/// How far a create got before it failed — which decides how much of it
/// there is to undo.
///
/// This was a `bool` named `clear_in_use`, and at the call sites it read
/// as `false` and `true` with nothing saying what either meant. The
/// distinction is real and not obvious: between taking the bitmap bit
/// and writing the record there is a window where the record on disk is
/// still whatever was there before, and clearing `IN_USE` in it would be
/// editing a record this create never wrote.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NewRecordState {
    /// The bitmap bit is taken but the record bytes never landed. Only
    /// the bit needs giving back; the record on disk is not ours to
    /// touch.
    BitmapOnly,
    /// The record was written with `IN_USE` set. Both the flag and the
    /// bit have to be undone, or the volume carries a record that is
    /// allocated and in use and that no directory names — an orphan
    /// file record.
    RecordWritten,
}

/// Undo a half-made MFT record, and say so if the undo itself fails.
///
/// Returns the message the caller should propagate: `cause` on its own
/// when the rollback succeeded, and `cause` plus what could not be
/// undone when it did not — because at that point the volume genuinely
/// carries a leaked record, and reporting only the original failure
/// would understate what is on disk.
///
/// See [`NewRecordState`] for why "how much to undo" is not a boolean.
/// Give back every cluster an operation took before it failed, and say so
/// in the error when the giving back itself fails.
///
/// THE ROLLBACK HAPPENS ONCE, AT ONE SITE PER OPERATION.
///
/// The shape this replaces was a `crate::bitmap::free_io(...)` written
/// out at each error path after the allocation, and `?` at the ones
/// nobody thought of as error paths -- `encode_runs`, the record commit.
/// Each hand-written rollback was correct and none of them had a test:
/// deleting any single one left the whole suite green (#251, #146).
/// `write_sparse_file_io` already moved to this shape and its comment
/// makes the argument -- the fallible work uses `?` throughout and the
/// caller undoes the allocation once -- so one test of one failure path
/// exercises the rollback for all of them, because there is only one.
///
/// A FAILED ROLLBACK IS REPORTED, NOT DISCARDED. Every existing site
/// spelled it `let _ = free_io(...)`, which is silent about the case that
/// matters: a rollback that fails leaves clusters marked in use with
/// nothing referencing them, which is the leak the rollback exists to
/// prevent, and the caller heard only about the original error.
/// `undo_new_record_io` above already argues this for the MFT record it
/// retires; this is the same argument for the clusters.
fn undo_cluster_allocation_io<T: BlockIo + ?Sized>(
    io: &mut T,
    bm: &crate::bitmap::BitmapLocation,
    allocated: &[(u64, u64)],
    cause: Error,
) -> Error {
    let mut failures: Vec<String> = Vec::new();
    for &(lcn, n_clusters) in allocated {
        if let Err(e) = crate::bitmap::free_io(io, bm, lcn, n_clusters) {
            failures.push(format!("{n_clusters} clusters at LCN {lcn}: {e}"));
        }
    }
    if failures.is_empty() {
        cause
    } else {
        cause.map_message(|m| {
            format!(
                "{m} (rollback incomplete, clusters leaked in $Bitmap: {})",
                failures.join("; ")
            )
        })
    }
}

fn undo_new_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    mbm: &mft_bitmap::MftBitmap,
    new_rec: u64,
    state: NewRecordState,
    cause: Error,
) -> Error {
    let mut failures: Vec<String> = Vec::new();
    let mut in_use_cleared = state != NewRecordState::RecordWritten;
    if state == NewRecordState::RecordWritten {
        if let Err(e) = update_mft_record_io(io, new_rec, |record| {
            let cur = u16::from_le_bytes([record[0x16], record[0x17]]);
            let new = cur & !crate::mft_io::MFT_FLAG_IN_USE;
            record[0x16..0x18].copy_from_slice(&new.to_le_bytes());
            Ok(())
        }) {
            failures.push(format!("clearing IN_USE failed: {e}"));
        } else {
            in_use_cleared = true;
        }
    }
    let mut bit_freed = true;
    if let Err(e) = mft_bitmap::free_io(io, mbm, new_rec) {
        bit_freed = false;
        failures.push(format!("freeing the $MFT:$Bitmap bit failed: {e}"));
    }
    if failures.is_empty() {
        return cause;
    }

    // WHICH HALF FAILED DECIDES WHAT IS WRONG WITH THE VOLUME, and the
    // message used to call every incomplete rollback a leak (#273).
    // Only one of the three is:
    //
    //   * the bit is still set  -> the slot is spoken for and nothing
    //     will reuse it. That is a leak.
    //   * the bit was freed and IN_USE is still set -> the opposite of a
    //     leak: the slot is available, and the next allocation will find
    //     a record that still says it is in use. Whether that is
    //     tolerated depends on the allocator, so it is named for what it
    //     is rather than filed under the wrong word.
    //   * both failed -> both descriptions apply.
    let shape = match (bit_freed, in_use_cleared) {
        (false, true) => format!("MFT record {new_rec} leaked: its $MFT:$Bitmap bit is still set"),
        (true, false) => format!(
            "MFT record {new_rec} is NOT leaked -- its $MFT:$Bitmap bit was freed -- but the \
             record still has IN_USE set, so the next allocation of that slot meets a record \
             that claims to be live"
        ),
        (false, false) => format!(
            "MFT record {new_rec} leaked AND still says IN_USE: neither half of the rollback \
             landed"
        ),
        (true, true) => unreachable!("failures is non-empty, so one of the two must have failed"),
    };
    cause.map_message(|m| {
        format!(
            "{m} (rollback incomplete, {shape}: {})",
            failures.join("; ")
        )
    })
}

pub fn create_file_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
) -> Result<u64, Error> {
    create_file_mode_io(io, parent_path, basename, 0o666)
}

/// [`create_file_io`] with the requested Linux creation permission bits
/// (already masked by the caller's umask), so an inherited default POSIX ACL
/// is masked by that mode instead of 0666. Refuses a mode naming another kind
/// before anything is written.
pub fn create_file_mode_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    mode: u32,
) -> Result<u64, Error> {
    let prepared = prepare_create_io(io, parent_path, basename, false, "create", mode)?;
    let charge = quota_charge_for_create_io(io, parent_path)?;
    let rec = match create_file_unstamped_io(io, parent_path, basename, prepared) {
        Ok(rec) => rec,
        Err(e) => {
            return Err(match abandon_created_quota_io(io, charge) {
                Ok(()) => e,
                Err(cleanup) => e.map_message(|m| {
                    format!("{m} (removing the new quota owner entry failed: {cleanup})")
                }),
            });
        }
    };
    charge_created_io(io, rec, charge)?;
    let parent = resolve_path_to_record_number_io(io, parent_path)?;
    stamp_written_io(io, parent)?;
    Ok(rec)
}

/// [`create_file_io`] without advancing the times of what it changed; see
/// [`stamp_written_io`].
/// What a new file or directory needs from its parent, validated before
/// any quota owner mapping is written.
struct PreparedCreate {
    parent_rec: u64,
    params: crate::mft_io::BootParams,
    parent_record_bytes: Vec<u8>,
    parent_has_overflow: bool,
    parent_default_acl: Option<Vec<crate::unix_metadata::PosixAclEntry>>,
    creation_mode: u32,
}

/// Validate a create in `parent_path` before anything is written: the
/// basename, parent directory, absent name and room for the index entry.
fn prepare_create_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    is_dir: bool,
    operation: &str,
    mode: u32,
) -> Result<PreparedCreate, Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    crate::unix_metadata::checked_mode(mode, is_dir)?;
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    validate_basename(basename)?;

    let parent_rec = resolve_path_to_record_number_io(io, parent_path)?;
    refuse_metafile_io(io, parent_rec, &format!("{operation} in {parent_path}"))?;

    // Read parent; check it's a directory and remember whether its index
    // has an $INDEX_ALLOCATION child tree.
    let (params, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    let parent_flags = crate::mft_io::record_flags(&parent_record_bytes);
    if parent_flags & crate::mft_io::MFT_FLAG_DIRECTORY == 0 {
        return Err(Error::not_directory(format!(
            "parent '{parent_path}' is not a directory"
        )));
    }
    let ir_flags = index_io::index_root_flags(&parent_record_bytes)
        .ok_or_else(|| missing_index_root(&parent_record_bytes, "add a name to a directory"))?;
    let parent_has_overflow = ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0;

    // Reject if the entry already exists anywhere (resident or INDX block).
    if index_io::find_index_entry(&parent_record_bytes, basename, Some(&upcase))?.is_some() {
        return Err(Error::exists(format!(
            "'{basename}' already exists in '{parent_path}'"
        )));
    }
    if parent_has_overflow {
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        for vcn in ia.tree_block_vcns(io)? {
            let blk = idx_block::read_indx_block_io(io, &ia, vcn)?;
            if index_io::find_entry_in_indx_block(&blk, basename, Some(&upcase))?.is_some() {
                return Err(Error::exists(format!(
                    "'{basename}' already exists in '{parent_path}'"
                )));
            }
        }
        preflight_parent_insert_io(
            io,
            parent_rec,
            &parent_record_bytes,
            basename,
            is_dir,
            &upcase,
        )?;
    }
    let parent_default_acl = parent_default_acl_io(io, parent_rec, parent_path)?;
    Ok(PreparedCreate {
        parent_rec,
        params,
        parent_record_bytes,
        parent_has_overflow,
        parent_default_acl,
        creation_mode: mode,
    })
}

/// The parent directory's `system.posix_acl_default` entries, or `None`
/// when it carries none. A malformed value refuses the create by name
/// before anything is written.
fn parent_default_acl_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    parent_path: &str,
) -> Result<Option<Vec<crate::unix_metadata::PosixAclEntry>>, Error> {
    let eas = list_eas_record_io(io, parent_rec)?;
    let Some(ea) = eas.iter().find(|ea| {
        ea.name
            .eq_ignore_ascii_case(crate::unix_metadata::POSIX_ACL_DEFAULT)
    }) else {
        return Ok(None);
    };
    crate::unix_metadata::decode_posix_acl(&ea.value)
        .map(Some)
        .map_err(|e| {
            Error::invalid(format!(
                "parent '{parent_path}' {}: {e}",
                String::from_utf8_lossy(crate::unix_metadata::POSIX_ACL_DEFAULT)
            ))
        })
}

/// Apply a parent default ACL to the new record: the masked access ACL,
/// and for a directory the parent's default ACL as its own default.
fn inherit_posix_acl_into_new_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    default: Option<&[crate::unix_metadata::PosixAclEntry]>,
    is_dir: bool,
    mode: u32,
) -> Result<(), Error> {
    let Some(default) = default else {
        return Ok(());
    };
    let access = crate::unix_metadata::inherit_posix_acl(default, mode)?;
    let access_bytes = crate::unix_metadata::encode_posix_acl(&access)?;
    let default_bytes = if is_dir {
        Some(crate::unix_metadata::encode_posix_acl(default)?)
    } else {
        None
    };
    change_eas_io(io, rec, |eas| {
        crate::ea_io::upsert(
            eas,
            crate::ea_io::Ea {
                flags: 0,
                name: crate::unix_metadata::POSIX_ACL_ACCESS.to_ascii_uppercase(),
                value: access_bytes.clone(),
            },
        );
        if let Some(bytes) = &default_bytes {
            crate::ea_io::upsert(
                eas,
                crate::ea_io::Ea {
                    flags: 0,
                    name: crate::unix_metadata::POSIX_ACL_DEFAULT.to_ascii_uppercase(),
                    value: bytes.clone(),
                },
            );
        }
        Ok(())
    })
}

fn create_file_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    prepared: PreparedCreate,
) -> Result<u64, Error> {
    let PreparedCreate {
        parent_rec,
        params,
        parent_record_bytes,
        parent_has_overflow,
        parent_default_acl,
        creation_mode,
    } = prepared;

    // Allocate a free MFT record.
    let (mbm, new_rec) = crate::mft_bitmap::find_or_grow_free_record_io(io, 24)?;

    // Get the parent's sequence number for the file-name attribute's
    // parent_reference. Sequence is at record header offset +0x10.
    let parent_seq = crate::mft_io::record_sequence(&parent_record_bytes);
    let parent_reference = crate::record_build::encode_file_reference(parent_rec, parent_seq);
    let security_id =
        created_security_id_io(io, parent_path, crate::access_check::NewObject::File)?;

    // Build the new record.
    let nt_time = crate::record_build::nt_time_now();
    // CONTINUE THE SLOT'S HISTORY RATHER THAN RESTARTING IT. This was
    // the literal `1`, on a slot the allocator hands back the moment its
    // previous occupant is deleted -- so a reference to that occupant
    // matched the new file instead of failing, which is the one thing
    // the sequence number exists to prevent. See
    // `mft_io::next_sequence_for_slot`.
    let new_seq = crate::mft_io::next_sequence_for_allocation_io(io, &params, new_rec)?;
    let mut new_record = crate::record_build::build_regular_file_record(
        params.file_record_size as usize,
        new_rec as u32,
        new_seq,
        parent_reference,
        basename,
        nt_time,
        params.bytes_per_sector,
    )?;
    assign_new_record_security_id(&mut new_record, security_id)?;
    // Apply fixup before writing.
    crate::mft_io::apply_fixup_on_write(&mut new_record, params.bytes_per_sector)?;

    // Mark the MFT bitmap bit BEFORE writing the record bytes, so that
    // another concurrent allocator can't grab the same slot. (For our
    // single-writer model this is belt-and-suspenders; important when
    // we eventually support concurrency.)
    crate::mft_bitmap::allocate_io(io, &mbm, new_rec)?;

    // Write the record bytes at the correct disk offset.
    let rec_offset = crate::mft_io::mft_record_offset_io(io, &params, new_rec)?;
    if let Err(e) = io.write_all_at(rec_offset, &new_record) {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::BitmapOnly,
            Error::io(format!("write new record: {e}")),
        ));
    }
    // A new record inside the range `$MFTMirr` holds is mirrored too
    // (#481); on most volumes that range ends before the first free slot.
    crate::mft_io::sync_mftmirr_record_with_io(io, &params, new_rec)?;
    if let Err(e) = io.sync() {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::BitmapOnly,
            Error::io(format!("fsync new record: {e}")),
        ));
    }

    if let Err(e) = inherit_posix_acl_into_new_record_io(
        io,
        new_rec,
        parent_default_acl.as_deref(),
        false,
        creation_mode,
    ) {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::RecordWritten,
            e,
        ));
    }

    // Insert index entry into parent.
    let new_file_reference = crate::record_build::encode_file_reference(new_rec, new_seq);
    let entry_bytes = index_io::build_file_name_index_entry(
        new_file_reference,
        parent_reference,
        basename,
        nt_time,
        /* is_dir */ false,
    )?;
    let insert_res =
        insert_entry_in_parent_io(io, parent_rec, parent_has_overflow, &entry_bytes, basename);
    if let Err(e) = insert_res {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::RecordWritten,
            e.context("insert index entry"),
        ));
    }

    Ok(new_rec)
}

/// Insert a new index entry into a parent directory.
///
/// Insert into a resident `$INDEX_ROOT` or the leaf selected by its routing
/// keys. A full leaf is split; see [`plan_index_split_io`].
#[allow(dead_code)]
fn insert_entry_in_parent(
    image: &Path,
    parent_rec: u64,
    parent_has_overflow: bool,
    entry_bytes: &[u8],
    basename: &str,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    insert_entry_in_parent_io(
        &mut io,
        parent_rec,
        parent_has_overflow,
        entry_bytes,
        basename,
    )
}

fn insert_entry_in_parent_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    parent_has_overflow: bool,
    entry_bytes: &[u8],
    basename: &str,
) -> Result<(), Error> {
    // Load the upcase table once so sorted insertion matches NTFS
    // collation (COLLATION_FILE_NAME) on non-ASCII names. Falls back
    // to the ASCII upcase-fold if $UpCase can't be loaded (shouldn't
    // happen on a well-formed volume).
    let upcase = crate::upcase::UpcaseTable::load_io(io).ok();
    let order = FileNameOrder {
        basename,
        upcase: upcase.as_ref(),
    };
    if !parent_has_overflow {
        let (params, mut parent) = read_mft_record_io(io, parent_rec)?;
        match order.insert_into_root(&mut parent, entry_bytes) {
            Ok(()) => return crate::mft_io::restore_mft_record_io(io, parent_rec, &parent),
            Err(e) if e.contains("exceeds record capacity") => {}
            Err(e) => return Err(e),
        }

        if attr_io::find_attribute(&parent, AttrType::AttributeList, None).is_some() {
            let mut file = crate::attr_list::ListedFile::open(io, parent_rec)?;
            let grew = match file
                .grow_index_root(io, |record| order.insert_into_root(record, entry_bytes))
            {
                Ok(grew) => grew,
                Err(e) => return Err(file.abandon(io, e)),
            };
            file.commit(io)?;
            if grew {
                return Ok(());
            }
        }
        return promote_parent_index_io(io, parent_rec, &params, entry_bytes, &order, false);
    }

    insert_routed_entry_io(io, parent_rec, entry_bytes, &order, false)
}

/// What the B-tree insert needs to know of the index it puts an entry in:
/// the index's name, how its keys read, and where the new entry goes. A
/// directory's `$I30` orders file names ([`FileNameOrder`]); the `$Extend`
/// view indexes order their keys as `COLLATION_NTOFS_ULONGS`
/// (`view_index::UlongsOrder`, #571). Each value describes the insert of
/// one entry, so the routing methods know which entry they route.
pub(crate) trait IndexOrder {
    /// The index's name, as its attributes carry it: `$I30`, `$R`, `$O`.
    fn index(&self) -> &str;
    /// How the index's keys read.
    fn keys(&self) -> index_io::NodeKeys;
    /// Put `entry` in the resident root of `record`, a leaf, in collation
    /// order. Fails with the record-capacity error when the record cannot
    /// hold it.
    fn insert_into_root(&self, record: &mut [u8], entry: &[u8]) -> Result<(), Error>;
    /// The child the entry routes to below the interior root of `record`.
    fn root_child_vcn(&self, record: &[u8]) -> Result<u64, Error>;
    /// The child the entry routes to below the interior INDX block `block`
    /// (clean bytes).
    fn block_child_vcn(&self, block: &[u8]) -> Result<u64, Error>;
    /// Put `entry` in the leaf INDX block `block` (clean bytes), in
    /// collation order. Fails with "INDX block has no room" when the block
    /// cannot hold it.
    fn insert_into_block(&self, block: &mut [u8], entry: &[u8]) -> Result<(), Error>;
    /// Put `entry` in the leaf `node`, in collation order.
    fn insert_sorted(&self, node: &mut index_io::IndexNode, entry: &[u8]) -> Result<(), Error>;
}

/// A directory's `$I30`, ordered by `COLLATION_FILE_NAME`: the insert of
/// the entry for `basename`, folded by `upcase`.
struct FileNameOrder<'a> {
    basename: &'a str,
    upcase: Option<&'a crate::upcase::UpcaseTable>,
}

impl IndexOrder for FileNameOrder<'_> {
    fn index(&self) -> &str {
        crate::mkfs::stream::I30
    }

    fn keys(&self) -> index_io::NodeKeys {
        index_io::NodeKeys::FileNames
    }

    fn insert_into_root(&self, record: &mut [u8], entry: &[u8]) -> Result<(), Error> {
        index_io::insert_entry_into_index_root_with_collation(
            record,
            entry,
            self.basename,
            self.upcase,
        )
    }

    fn root_child_vcn(&self, record: &[u8]) -> Result<u64, Error> {
        index_io::index_root_child_vcn(record, self.basename, self.upcase)
    }

    fn block_child_vcn(&self, block: &[u8]) -> Result<u64, Error> {
        index_io::indx_child_vcn(block, self.basename, self.upcase)
    }

    fn insert_into_block(&self, block: &mut [u8], entry: &[u8]) -> Result<(), Error> {
        index_io::insert_entry_into_indx_block_with_collation(
            block,
            entry,
            self.basename,
            self.upcase,
        )
    }

    fn insert_sorted(&self, node: &mut index_io::IndexNode, entry: &[u8]) -> Result<(), Error> {
        node.insert_sorted(entry, self.upcase)
    }
}

/// Insert `entry_bytes` into the index `order` names of the record
/// `parent_rec`, which has spilled into INDX blocks: into the leaf its key
/// routes to, splitting it when it is full; see [`plan_index_split_io`].
///
/// A `dry_run` works the insert out, refusals included, and writes
/// nothing: the leaf is changed in memory and a split only planned.
pub(crate) fn insert_routed_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    entry_bytes: &[u8],
    order: &dyn IndexOrder,
    dry_run: bool,
) -> Result<(), Error> {
    let (_, root) = crate::read::read_index_record_io(io, parent_rec, order.index())?;
    let (ia, vcn, mut leaf) = routed_leaf_io(io, parent_rec, &root, order)?;
    let insert = if dry_run {
        order.insert_into_block(&mut leaf, entry_bytes)
    } else {
        idx_block::update_indx_block_io(io, &ia, vcn, |block| {
            order.insert_into_block(block, entry_bytes)
        })
    };
    match insert {
        Ok(()) => Ok(()),
        Err(e) if e.contains("INDX block has no room") => {
            let plan = plan_index_split_io(io, parent_rec, entry_bytes, order, dry_run)?;
            if dry_run {
                return Ok(());
            }
            commit_index_split_io(io, parent_rec, plan)
        }
        Err(e) => Err(e.context(
            "$INDEX_ALLOCATION insertion is not supported: the target leaf cannot fit \
             the entry (W3.2)",
        )),
    }
}

fn routed_leaf_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    root: &[u8],
    order: &dyn IndexOrder,
) -> Result<(idx_block::IndexAllocation, u64, Vec<u8>), Error> {
    let (ia, mut path) = routed_path_io(io, parent_rec, root, order)?;
    let (vcn, block) = path.pop().ok_or(Error::io("index has no leaf"))?;
    Ok((ia, vcn, block))
}

/// The INDX blocks `basename` routes through below the root, from the
/// root's child down to the leaf, each as its VCN and clean bytes.
type RoutedPath = Vec<(u64, Vec<u8>)>;

fn routed_path_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    root: &[u8],
    order: &dyn IndexOrder,
) -> Result<(idx_block::IndexAllocation, RoutedPath), Error> {
    let ia = idx_block::load_index_io(io, parent_rec, order.index())?;
    let mut vcn = order.root_child_vcn(root)?;
    let allocated = ia.allocated_block_vcns();
    let mut path: RoutedPath = Vec::new();
    loop {
        if !allocated.contains(&vcn) || path.iter().any(|(seen, _)| *seen == vcn) {
            return Err(Error::io(format!(
                "$INDEX_ALLOCATION routing points to unallocated or repeated VCN {vcn}"
            )));
        }
        let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        let flags = block[idx_block::INDX_INDEX_HEADER_OFFSET + index_io::IH_FLAGS_OFFSET];
        let interior = flags & index_io::IH_FLAG_HAS_SUBNODES != 0;
        let next = if interior {
            Some(order.block_child_vcn(&block)?)
        } else {
            None
        };
        path.push((vcn, block));
        match next {
            Some(child) => vcn = child,
            None => return Ok((ia, path)),
        }
    }
}

/// Check the chosen leaf and its parent before a new MFT slot is written.
/// The insert path can roll back its bitmap bit but not old slot bytes.
fn preflight_parent_insert_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    root: &[u8],
    basename: &str,
    is_dir: bool,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    let entry = index_io::build_file_name_index_entry(0, 0, basename, 0, is_dir)?;
    let order = FileNameOrder {
        basename,
        upcase: Some(upcase),
    };
    let (_, _, mut leaf) = routed_leaf_io(io, parent_rec, root, &order)?;
    match order.insert_into_block(&mut leaf, &entry) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("INDX block has no room") => {
            plan_index_split_io(io, parent_rec, &entry, &order, true).map(|_| ())
        }
        Err(e) => Err(e),
    }
}

/// Where the new INDX blocks of one insert come from, into `$I30` or a
/// view index (#571).
///
/// A block the index already maps but marks free in its `$Bitmap` is
/// reused first; otherwise the allocation grows by one block at its end,
/// taking clusters from the volume. In a dry run (the preflight) clusters are
/// found but not taken, so nothing on the volume changes.
struct IndexBlockAllocator {
    ia: idx_block::IndexAllocation,
    /// The index's name: `$I30`, `$R`, `$O`.
    index: String,
    clusters: u64,
    volume_bitmap: crate::bitmap::BitmapLocation,
    /// A non-resident `$Bitmap`, whose value is written to its clusters.
    nonresident_bitmap: Option<NonresidentIndexBitmap>,
    /// The bitmap before this insert, to put back on a failure.
    original_bitmap: Vec<u8>,
    /// Cluster runs taken from the volume for this insert.
    taken: Vec<(u64, u64)>,
    dry_run: bool,
    changed: bool,
}

impl IndexBlockAllocator {
    fn new<T: BlockIo + ?Sized>(
        io: &mut T,
        record: &[u8],
        ia: idx_block::IndexAllocation,
        index: &str,
        dry_run: bool,
    ) -> Result<Self, Error> {
        let clusters = ia.block_size.div_ceil(ia.params.cluster_size);
        let bitmap = attr_io::find_attribute(record, AttrType::Bitmap, Some(index))
            .ok_or_else(|| Error::io(format!("$Bitmap:{index} missing")))?;
        let nonresident_bitmap =
            NonresidentIndexBitmap::of(record, &bitmap, ia.params.cluster_size)?;
        let original_bitmap = ia.bitmap.clone();
        Ok(Self {
            ia,
            index: index.to_string(),
            clusters,
            volume_bitmap: crate::bitmap::locate_bitmap_io(io)?,
            nonresident_bitmap,
            original_bitmap,
            taken: Vec::new(),
            dry_run,
            changed: false,
        })
    }

    fn block_in_use(&self, block: u64) -> bool {
        self.ia
            .bitmap
            .get((block / 8) as usize)
            .is_some_and(|byte| byte & (1u8 << (block % 8)) != 0)
    }

    /// The VCN of a block this insert may write as new.
    fn new_block<T: BlockIo + ?Sized>(&mut self, io: &mut T) -> Result<u64, Error> {
        let mapped_blocks = self.ia.data_length / self.ia.block_size;
        let reused = (0..mapped_blocks).find(|&b| !self.block_in_use(b));
        let block = reused.unwrap_or(mapped_blocks);
        if block != 0 && self.ia.params.cluster_size > self.ia.block_size {
            return Err(Error::refused(
                "growing an index whose blocks are smaller than the volume's clusters is not \
                 supported (#704)",
            ));
        }
        let byte = usize::try_from(block / 8).map_err(|_| "index block does not fit usize")?;
        let vcn = block * self.clusters;
        if reused.is_none() {
            let runs_end = self.ia.runs.last().map_or(0, |r| r.starting_vcn + r.length);
            let block_end = vcn + self.clusters;
            if block_end > runs_end {
                let need = block_end - runs_end;
                let hint = self
                    .taken
                    .last()
                    .map_or(self.ia.params.mft_lcn, |&(lcn, n)| lcn + n);
                // A dry run takes nothing from the volume's bitmap, so what it found for
                // the blocks before this one is still free to the search: skip it, or the
                // one free run is counted for every block and a split that cannot be
                // made passes its preflight.
                let no_run = || {
                    Error::no_space(format!(
                        "index capacity: no {need}-cluster run for a new INDX block"
                    ))
                };
                let mut search_from = hint;
                let mut lcn = None;
                for _ in 0..=self.taken.len() {
                    let found = crate::bitmap::find_free_run_io(
                        io,
                        &self.volume_bitmap,
                        need,
                        search_from,
                    )?
                    .ok_or_else(no_run)?;
                    match self
                        .taken
                        .iter()
                        .find(|&&(at, n)| found < at + n && at < found + need)
                    {
                        None => {
                            lcn = Some(found);
                            break;
                        }
                        Some(&(at, n)) => search_from = at + n,
                    }
                }
                let lcn = lcn.ok_or_else(no_run)?;
                if !self.dry_run {
                    crate::bitmap::allocate_io(io, &self.volume_bitmap, lcn, need)?;
                }
                self.taken.push((lcn, need));
                match self
                    .ia
                    .runs
                    .last_mut()
                    .filter(|r| r.lcn.is_some_and(|base| base + r.length == lcn))
                {
                    Some(last) => last.length += need,
                    None => self.ia.runs.push(DataRun {
                        starting_vcn: runs_end,
                        length: need,
                        lcn: Some(lcn),
                    }),
                }
            }
            self.ia.data_length = (block + 1) * self.ia.block_size;
        }
        // The bitmap grows eight bytes at a time. `finish_record` refuses
        // the insert if the record cannot hold the longer value.
        if byte >= self.ia.bitmap.len() {
            let length = (byte + 1).next_multiple_of(8);
            if let Some(bitmap) = &self.nonresident_bitmap {
                bitmap.check_fits(length, &self.index)?;
            }
            self.ia.bitmap.resize(length, 0);
        }
        self.ia.bitmap[byte] |= 1u8 << (block % 8);
        self.changed = true;
        Ok(vcn)
    }

    /// Mark the block at `vcn` free again: nothing routes to it any more. It
    /// is reused by a later insert; the bytes in it are never read.
    fn retire(&mut self, vcn: u64) {
        let block = vcn / self.clusters;
        if let Some(byte) = self.ia.bitmap.get_mut((block / 8) as usize) {
            *byte &= !(1u8 << (block % 8));
        }
        self.changed = true;
    }

    /// Write the grown `$INDEX_ALLOCATION` and `$Bitmap` of the index
    /// into `record`.
    fn finish_record(&self, record: &mut [u8]) -> Result<(), Error> {
        if !self.changed {
            return Ok(());
        }
        let index = self.index.as_str();
        let runs_end = self.ia.runs.last().map_or(0, |r| r.starting_vcn + r.length);
        let mapping = crate::data_runs::encode_runs(&self.ia.runs)?;
        if let Some(allocation) =
            attr_io::find_attribute(record, AttrType::IndexAllocation, Some(index))
        {
            let replacement = crate::record_build::build_nonresident_attribute(
                AttrType::IndexAllocation as u32,
                Some(index),
                allocation.attribute_id,
                self.ia.data_length,
                runs_end * self.ia.params.cluster_size,
                self.ia.data_length,
                i64::try_from(runs_end.saturating_sub(1))
                    .map_err(|_| "INDX VCN does not fit i64")?,
                &mapping,
            )?;
            crate::attr_resize::replace_attribute(record, allocation.attr_offset, &replacement)?;
        }
        let Some(bitmap) = attr_io::find_attribute(record, AttrType::Bitmap, Some(index)) else {
            return Ok(());
        };
        if !bitmap.is_resident {
            let length = self.ia.bitmap.len();
            if let Some(nonresident) = &self.nonresident_bitmap {
                nonresident.check_fits(length, index)?;
            }
            NonresidentIndexBitmap::set_length(record, &bitmap, length);
            return Ok(());
        }
        let length = bitmap.resident_value_length.unwrap_or(0) as usize;
        if length > self.ia.bitmap.len() {
            return Err(Error::io(format!(
                "index capacity: unsupported $Bitmap:{index} layout"
            )));
        }
        let length = self.ia.bitmap.len();
        crate::attr_resize::resize_resident_value(
            record,
            bitmap.attr_offset,
            u32::try_from(length).map_err(|_| "index bitmap length does not fit u32")?,
        )?;
        let value = bitmap.attr_offset
            + bitmap
                .resident_value_offset
                .ok_or(Error::io("bitmap value offset missing"))? as usize;
        record[value..value + length].copy_from_slice(&self.ia.bitmap);
        Ok(())
    }

    /// Give back the clusters this insert took.
    fn release<T: BlockIo + ?Sized>(&self, io: &mut T) -> Result<(), Error> {
        if self.dry_run {
            return Ok(());
        }
        for &(lcn, n) in &self.taken {
            crate::bitmap::free_io(io, &self.volume_bitmap, lcn, n)?;
        }
        Ok(())
    }
}

/// Blocks no entry routed to before an insert: VCN, clean bytes.
type CreatedBlocks = Vec<(u64, Vec<u8>)>;
/// Blocks an insert rewrites in place: VCN, new clean bytes, old clean bytes.
type RewrittenBlocks = Vec<(u64, Vec<u8>, Vec<u8>)>;
/// Extension records holding index attributes: record number, new bytes, old bytes.
type IndexExtensions = Vec<(u64, Vec<u8>, Vec<u8>)>;

/// An insert that splits nodes, worked out in memory before any of it is
/// written.
struct IndexSplitPlan {
    /// The directory's record with its new root and grown allocation.
    record: Vec<u8>,
    created: CreatedBlocks,
    /// The one block, if any, that only gained the separator of a split below
    /// it: the parent that publishes the new halves.
    rewritten: RewrittenBlocks,
    extensions: IndexExtensions,
    /// `record` and `extensions` once the blocks the split replaced are free:
    /// written after the routing has landed, never before.
    final_record: Vec<u8>,
    final_extensions: Vec<Vec<u8>>,
    /// A non-resident bitmap's value with the new blocks in use and the
    /// replaced ones not yet free; the allocator holds the final value.
    published_bitmap: Vec<u8>,
    allocator: IndexBlockAllocator,
}

/// Insert `entry_bytes` into a full leaf of the B-tree of the index
/// `order` names: a directory's `$I30`, or a view index (#571).
///
/// The leaf splits around its middle entry, which moves up into the parent
/// routing to the left half, while the entry that routed to the leaf now
/// routes to the new right half. A parent that is itself full splits the
/// same way, up to the resident `$INDEX_ROOT`.
///
/// The root cannot split in place: it lives in the directory's MFT record,
/// whose size is fixed. When the record cannot hold it, the root's entries
/// move down into a new index block (two, if they need splitting too) and
/// the root keeps only a LAST entry routing there. The tree gains a level,
/// which is how NTFS grows a directory past what its record holds (#432).
fn plan_index_split_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    entry_bytes: &[u8],
    order: &dyn IndexOrder,
    dry_run: bool,
) -> Result<IndexSplitPlan, Error> {
    let (_, record) = read_mft_record_io(io, parent_rec)?;
    let (index, keys) = (order.index(), order.keys());
    // Readers assemble index attributes from extension records. Planning
    // uses that view too, but writes each attribute back to its own record.
    let (_, attributes) = crate::read::read_index_record_io(io, parent_rec, index)?;
    let (ia, mut path) = routed_path_io(io, parent_rec, &attributes, order)?;
    let block_size = usize::try_from(ia.block_size)
        .map_err(|_| "index block size does not fit usize".to_string())?;
    let bytes_per_sector = ia.params.bytes_per_sector;
    let mut extensions: IndexExtensions = Vec::new();
    let mut root_in_extension: Option<usize> = None;
    if attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some() {
        let list =
            crate::read::read_attribute_value(io, parent_rec, AttrType::AttributeList, None)?;
        for entry in crate::read::parse_attribute_list(&list)? {
            if entry.name.as_deref() != Some(index)
                || entry.record_number == parent_rec
                || (entry.type_code != AttrType::IndexRoot as u32
                    && entry.type_code != AttrType::IndexAllocation as u32
                    && entry.type_code != AttrType::Bitmap as u32)
            {
                continue;
            }
            let at = match extensions
                .iter()
                .position(|(number, _, _)| *number == entry.record_number)
            {
                Some(at) => at,
                None => {
                    let (_, bytes) = read_mft_record_io(io, entry.record_number)?;
                    extensions.push((entry.record_number, bytes.clone(), bytes));
                    extensions.len() - 1
                }
            };
            if entry.type_code == AttrType::IndexRoot as u32 {
                root_in_extension = Some(at);
            }
        }
    }
    let mut allocator = IndexBlockAllocator::new(io, &attributes, ia, index, dry_run)?;

    let planned = (|| -> Result<(Vec<u8>, CreatedBlocks, RewrittenBlocks, Vec<u64>), Error> {
        let mut created = Vec::new();
        let mut rewritten = Vec::new();

        let (mut vcn, mut block) = path.pop().ok_or(Error::io("index has no leaf"))?;
        let mut node = index_io::parse_indx_node_of(&block, keys)?;
        order.insert_sorted(&mut node, entry_bytes)?;
        // The separator the root still has to take, if every level split.
        let mut carry = None;
        // The blocks whose halves were copied to new blocks: free once the
        // routing to the copies has landed.
        let mut retired = Vec::new();
        loop {
            if index_io::indx_node_fits(&block, &node)? {
                let bytes = index_io::write_indx_node(&block, &node, vcn)?;
                rewritten.push((vcn, bytes, block));
                break;
            }
            let (left, separator, right) = node.split()?;
            let right_vcn = allocator.new_block(io)?;
            let left_vcn = allocator.new_block(io)?;
            created.push((
                left_vcn,
                index_io::write_indx_node(&block, &left, left_vcn)?,
            ));
            created.push((
                right_vcn,
                index_io::write_indx_node(&block, &right, right_vcn)?,
            ));
            retired.push(vcn);
            let split = (separator.key, vcn, right_vcn, left_vcn);
            match path.pop() {
                Some((parent_vcn, parent_block)) => {
                    node = index_io::parse_indx_node_of(&parent_block, keys)?;
                    node.route_split_copying(split.0, split.1, split.3, split.2)?;
                    vcn = parent_vcn;
                    block = parent_block;
                }
                None => {
                    carry = Some(split);
                    break;
                }
            }
        }

        let mut root = index_io::parse_index_root_node_of(&attributes, index, keys)?;
        if let Some((separator, old, right, left)) = carry {
            root.route_split_copying(separator, old, left, right)?;
        }
        // The root lives in the directory's own record or, once the list has
        // moved it, in an extension record. Put it back where it belongs, and
        // keep the base record's other index attributes written in place.
        let write_root = |base: &[u8],
                          root: &index_io::IndexNode,
                          extensions: &mut IndexExtensions|
         -> Result<Vec<u8>, Error> {
            let mut out = base.to_vec();
            match root_in_extension {
                Some(at) => {
                    let mut holder = extensions[at].2.clone();
                    index_io::write_index_root_node_of(&mut holder, index, root)?;
                    extensions[at].1 = holder;
                }
                None => index_io::write_index_root_node_of(&mut out, index, root)?,
            }
            Ok(out)
        };
        let fitted = match write_root(&record, &root, &mut extensions) {
            Ok(mut out) => match allocator.finish_record(&mut out) {
                Ok(()) => Some(out),
                Err(e) if e.contains("exceeds record capacity") => None,
                Err(e) => return Err(e),
            },
            Err(e) if e.contains("exceeds record capacity") => None,
            Err(e) => return Err(e),
        };
        if let Some(out) = fitted {
            return Ok((out, created, rewritten, retired));
        }

        // The record cannot hold the root: hand its entries down a level.
        let template = index_io::empty_indx_block(block_size, bytes_per_sector)?;
        let down_vcn = allocator.new_block(io)?;
        root = if index_io::indx_node_fits(&template, &root)? {
            created.push((
                down_vcn,
                index_io::write_indx_node(&template, &root, down_vcn)?,
            ));
            index_io::IndexNode {
                entries: Vec::new(),
                last_child: Some(down_vcn),
            }
        } else {
            let (left, separator, right) = root.split()?;
            let right_vcn = allocator.new_block(io)?;
            created.push((
                down_vcn,
                index_io::write_indx_node(&template, &left, down_vcn)?,
            ));
            created.push((
                right_vcn,
                index_io::write_indx_node(&template, &right, right_vcn)?,
            ));
            index_io::IndexNode {
                entries: vec![index_io::NodeEntry {
                    key: separator.key,
                    child: Some(down_vcn),
                }],
                last_child: Some(right_vcn),
            }
        };
        let mut out = write_root(&record, &root, &mut extensions)?;
        allocator.finish_record(&mut out)?;
        Ok((out, created, rewritten, retired))
    })();

    match planned {
        Ok((record, created, rewritten, retired)) => {
            for (_, bytes, _) in &mut extensions {
                if let Err(e) = allocator.finish_record(bytes) {
                    allocator.release(io)?;
                    return Err(e);
                }
            }
            // The same records with the replaced blocks free.
            let mut final_record = record.clone();
            let mut final_extensions: Vec<Vec<u8>> =
                extensions.iter().map(|(_, b, _)| b.clone()).collect();
            let published_bitmap = allocator.ia.bitmap.clone();
            for vcn in retired {
                allocator.retire(vcn);
            }
            let finished = allocator.finish_record(&mut final_record).and_then(|()| {
                final_extensions
                    .iter_mut()
                    .try_for_each(|b| allocator.finish_record(b))
            });
            if let Err(e) = finished {
                allocator.release(io)?;
                return Err(e);
            }
            Ok(IndexSplitPlan {
                record,
                created,
                rewritten,
                extensions,
                final_record,
                final_extensions,
                published_bitmap,
                allocator,
            })
        }
        Err(e) => {
            allocator.release(io)?;
            Err(e)
        }
    }
}

/// Write a planned split in an order in which a power cut between writes (each write
/// whole, each flush honoured) leaves every name listed once. Both halves of a split
/// block go to NEW blocks, so the old block is never half-rewritten: the new blocks
/// first, then the records that allocate them, then the one block (or the root)
/// that routes to them, and last the records that free the blocks the split
/// replaced. Each step is flushed before the next. Until the routing lands the old
/// tree is whole; once it has, the new one is. A cut before the last step leaks the
/// replaced blocks as allocated until fsck, and loses and duplicates nothing.
///
/// What this does NOT cover: a write torn inside a block (a parent or leaf half
/// written, which the update-sequence check refuses to read, so a parent block
/// torn by the cut can still hide the names below it), and a device that
/// reorders writes across a flush it said was complete.
///
/// A failure puts the grown block and the records back and, once they are
/// back, frees the clusters the split took. The replaced blocks were never
/// changed.
fn commit_index_split_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    plan: IndexSplitPlan,
) -> Result<(), Error> {
    let IndexSplitPlan {
        record,
        created,
        rewritten,
        extensions,
        final_record,
        final_extensions,
        published_bitmap,
        allocator,
    } = plan;
    let ia = &allocator.ia;
    let nonresident = allocator.nonresident_bitmap.as_ref();
    // A non-resident bitmap's value goes with the new blocks: it marks them in
    // use, and still marks the replaced blocks, before anything routes there.
    let fresh = created
        .iter()
        .try_for_each(|(vcn, block)| idx_block::write_indx_block_io(io, ia, *vcn, block))
        .and_then(|()| nonresident.map_or(Ok(()), |b| b.write_io(io, &published_bitmap)))
        .and_then(|()| Ok(io.sync()?));
    if let Err(e) = fresh {
        if let Some(bitmap) = nonresident {
            bitmap.write_io(io, &allocator.original_bitmap)?;
        }
        allocator.release(io)?;
        return Err(e.context("write new INDX block"));
    }

    let old_record = match crate::mft_io::read_mft_record_io(io, parent_rec) {
        Ok((_, bytes)) => bytes,
        Err(e) => {
            allocator.release(io)?;
            return Err(e);
        }
    };
    // The order, each step flushed (a record write syncs itself) before the next:
    //   1. what allocates the new blocks: the extension records that hold the index
    //      attributes, with the replaced blocks still in use, then the directory's
    //      own record, which routes to the new blocks;
    //   2. the one block, if any, that routes to them (a parent that only gained
    //      the separator);
    //   3. what frees the replaced blocks: the extension records again, then the
    //      directory's record if it differs.
    // A freed block is never one the tree still reaches: the extension record that
    // clears its bit is written only after the record or block that stopped routing
    // to it. When the directory's own record holds the index attributes and is
    // the router, steps 1 and 3 are one atomic write.
    let one_write = rewritten.is_empty() && extensions.is_empty();
    let published_extensions: Vec<Vec<u8>> = extensions.iter().map(|(_, b, _)| b.clone()).collect();
    let committed = if one_write {
        crate::mft_io::restore_mft_record_io(io, parent_rec, &final_record)
    } else {
        extensions
            .iter()
            .zip(&published_extensions)
            .try_for_each(|((number, _, _), bytes)| {
                crate::mft_io::restore_mft_record_io(io, *number, bytes)
            })
            .and_then(|()| crate::mft_io::restore_mft_record_io(io, parent_rec, &record))
            .and_then(|()| Ok(io.sync()?))
            .and_then(|()| {
                rewritten.iter().try_for_each(|(vcn, block, _)| {
                    idx_block::write_indx_block_io(io, ia, *vcn, block)
                })
            })
            .and_then(|()| Ok(io.sync()?))
            .and_then(|()| {
                extensions
                    .iter()
                    .zip(&final_extensions)
                    .try_for_each(|((number, _, _), bytes)| {
                        crate::mft_io::restore_mft_record_io(io, *number, bytes)
                    })
            })
            .and_then(|()| {
                if final_record == record {
                    Ok(())
                } else {
                    crate::mft_io::restore_mft_record_io(io, parent_rec, &final_record)
                }
            })
    };
    // Last, once the routing has landed, the replaced blocks go free.
    let committed = committed.and_then(|()| match nonresident {
        Some(bitmap) if allocator.ia.bitmap != published_bitmap => {
            bitmap.write_io(io, &allocator.ia.bitmap)?;
            Ok(io.sync()?)
        }
        _ => Ok(()),
    });
    let Err(e) = committed else {
        return Ok(());
    };
    let rollback = rewritten
        .iter()
        .try_for_each(|(vcn, _, old)| idx_block::write_indx_block_io(io, ia, *vcn, old))
        .and_then(|()| {
            extensions.iter().try_for_each(|(number, _, old)| {
                crate::mft_io::restore_mft_record_io(io, *number, old)
            })
        })
        .and_then(|()| crate::mft_io::restore_mft_record_io(io, parent_rec, &old_record))
        .and_then(|()| nonresident.map_or(Ok(()), |b| b.write_io(io, &allocator.original_bitmap)))
        .and_then(|()| Ok(io.sync()?));
    if rollback.is_ok() {
        allocator.release(io)?;
    }
    Err(e.map_message(|m| {
        format!(
            "commit index split: {m}; {}",
            if rollback.is_ok() {
                "the old index blocks were restored"
            } else {
                "the new allocation was left allocated for safety"
            }
        )
    }))
}

/// Promote a full resident index -- a directory's `$I30`, or a view index
/// (#571) -- into one allocated INDX leaf and insert the entry which
/// triggered the promotion. The record gains the index's
/// `$INDEX_ALLOCATION` and `$Bitmap`, named as the index is.
///
/// A `dry_run` finds the block's clusters without taking them, builds the
/// block and the record in memory, and writes nothing.
pub(crate) fn promote_parent_index_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    params: &crate::mft_io::BootParams,
    entry_bytes: &[u8],
    order: &dyn IndexOrder,
    dry_run: bool,
) -> Result<(), Error> {
    let index = order.index();
    let block_size = usize::try_from(params.index_block_size)
        .map_err(|_| "index block size does not fit usize".to_string())?;
    let clusters = u64::from(params.index_block_size).div_ceil(params.cluster_size);
    let volume_bitmap = crate::bitmap::locate_bitmap_io(io)?;
    let lcn = crate::bitmap::find_free_run_io(io, &volume_bitmap, clusters, params.mft_lcn)?
        .ok_or_else(|| {
            Error::io(format!(
                "no {clusters}-cluster run for the first INDX block"
            ))
        })?;
    if !dry_run {
        crate::bitmap::allocate_io(io, &volume_bitmap, lcn, clusters)?;
    }

    let mut listed = None;
    let prepared = (|| -> Result<(Vec<u8>, Vec<u8>), Error> {
        let (_, mut parent) = read_mft_record_io(io, parent_rec)?;
        if !dry_run && attr_io::find_attribute(&parent, AttrType::AttributeList, None).is_some() {
            listed = Some(crate::attr_list::ListedFile::open(io, parent_rec)?);
        }
        let mut block = index_io::promote_index_root_to_first_indx(
            &mut parent,
            index,
            block_size,
            params.bytes_per_sector,
        )?;
        order.insert_into_block(&mut block, entry_bytes)?;

        let mapping = crate::data_runs::encode_runs(&[DataRun {
            starting_vcn: 0,
            length: clusters,
            lcn: Some(lcn),
        }])?;
        let allocation_id = crate::attr_resize::allocate_attribute_id(&mut parent);
        let allocation = crate::record_build::build_nonresident_attribute(
            AttrType::IndexAllocation as u32,
            Some(index),
            allocation_id,
            u64::from(params.index_block_size),
            clusters * params.cluster_size,
            u64::from(params.index_block_size),
            i64::try_from(clusters - 1).map_err(|_| "INDX VCN does not fit i64")?,
            &mapping,
        )?;
        let bitmap_id = crate::attr_resize::allocate_attribute_id(&mut parent);
        let bitmap = build_named_resident_attribute(
            AttrType::Bitmap as u32,
            index,
            bitmap_id,
            &[1, 0, 0, 0, 0, 0, 0, 0],
        );
        if let Some(file) = listed.as_mut() {
            // The root keeps its id, so its list entry is unchanged.
            // New attributes get ids and entries wherever they fit.
            file.change_base(|record| {
                record.copy_from_slice(&parent);
                Ok(())
            })?;
            file.add(io, allocation)?;
            file.add(io, bitmap)?;
        } else {
            crate::attr_resize::insert_attribute_sorted(&mut parent, &allocation)?;
            crate::attr_resize::insert_attribute_sorted(&mut parent, &bitmap)?;
        }
        Ok((parent, block))
    })();

    let (parent, mut block) = match prepared {
        Ok(v) => v,
        Err(e) => {
            let e = match listed.take() {
                Some(file) => file.abandon(io, e),
                None => e,
            };
            if !dry_run {
                crate::bitmap::free_io(io, &volume_bitmap, lcn, clusters)?;
            }
            return Err(e);
        }
    };
    if dry_run {
        return Ok(());
    }

    if let Err(e) =
        crate::mft_io::apply_fixup_on_write_magic(&mut block, params.bytes_per_sector, b"INDX")
    {
        let e = match listed.take() {
            Some(file) => file.abandon(io, e),
            None => e,
        };
        crate::bitmap::free_io(io, &volume_bitmap, lcn, clusters)?;
        return Err(e);
    }
    let block_offset = lcn
        .checked_mul(params.cluster_size)
        .ok_or(Error::io("INDX block offset overflow"))?;
    if let Err(e) = io
        .write_all_at(block_offset, &block)
        .and_then(|_| io.sync())
    {
        let e = Error::io(format!("write first INDX block: {e}"));
        let e = match listed.take() {
            Some(file) => file.abandon(io, e),
            None => e,
        };
        crate::bitmap::free_io(io, &volume_bitmap, lcn, clusters)?;
        return Err(e);
    }
    match listed {
        Some(file) => file.commit(io),
        None => crate::mft_io::restore_mft_record_io(io, parent_rec, &parent),
    }
    .map_err(|e| {
        e.map_message(|m| {
            format!(
                "the first INDX block is allocated and written but parent record {parent_rec} \
                 could not be promoted ({m}); its clusters were left allocated for safety"
            )
        })
    })
}

fn build_named_resident_attribute(
    attr_type: u32,
    name: &str,
    attr_id: u16,
    value: &[u8],
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 24usize;
    let value_offset = crate::record_build::align8(name_offset + name.len() * 2);
    let attr_length = crate::record_build::align8(value_offset + value.len());
    let mut attr = vec![0u8; attr_length];
    attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
    attr[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    attr[9] = name.len() as u8;
    attr[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
    attr[14..16].copy_from_slice(&attr_id.to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        attr[name_offset + i * 2..name_offset + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
    }
    attr[value_offset..value_offset + value.len()].copy_from_slice(value);
    attr
}

// ---------------------------------------------------------------------------
// mkdir (W3)
// ---------------------------------------------------------------------------

/// Create a new empty directory `basename` inside `parent_path`.
/// Returns the new directory's MFT record number on success.
///
/// Shares the index growth limits of [`create_file`].
pub fn mkdir(image: &Path, parent_path: &str, basename: &str) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    mkdir_io(&mut io, parent_path, basename)
}

pub fn mkdir_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
) -> Result<u64, Error> {
    mkdir_mode_io(io, parent_path, basename, 0o777)
}

/// [`mkdir_io`] with the requested Linux creation permission bits (already
/// masked by the caller's umask), so an inherited default POSIX ACL is masked
/// by that mode instead of 0777. Refuses a mode naming another kind before
/// anything is written.
pub fn mkdir_mode_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    mode: u32,
) -> Result<u64, Error> {
    let prepared = prepare_create_io(io, parent_path, basename, true, "mkdir", mode)?;
    let charge = quota_charge_for_create_io(io, parent_path)?;
    let rec = match mkdir_unstamped_io(io, parent_path, basename, prepared) {
        Ok(rec) => rec,
        Err(e) => {
            return Err(match abandon_created_quota_io(io, charge) {
                Ok(()) => e,
                Err(cleanup) => e.map_message(|m| {
                    format!("{m} (removing the new quota owner entry failed: {cleanup})")
                }),
            });
        }
    };
    charge_created_io(io, rec, charge)?;
    let parent = resolve_path_to_record_number_io(io, parent_path)?;
    stamp_written_io(io, parent)?;
    Ok(rec)
}

/// [`mkdir_io`] without advancing the times of what it changed; see
/// [`stamp_written_io`].
fn mkdir_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    prepared: PreparedCreate,
) -> Result<u64, Error> {
    let PreparedCreate {
        parent_rec,
        params,
        parent_record_bytes,
        parent_has_overflow,
        parent_default_acl,
        creation_mode,
    } = prepared;

    let (mbm, new_rec) = crate::mft_bitmap::find_or_grow_free_record_io(io, 24)?;

    let parent_seq = crate::mft_io::record_sequence(&parent_record_bytes);
    let parent_reference = crate::record_build::encode_file_reference(parent_rec, parent_seq);
    let security_id =
        created_security_id_io(io, parent_path, crate::access_check::NewObject::Directory)?;

    let nt_time = crate::record_build::nt_time_now();
    // CONTINUE THE SLOT'S HISTORY RATHER THAN RESTARTING IT. This was
    // the literal `1`, on a slot the allocator hands back the moment its
    // previous occupant is deleted -- so a reference to that occupant
    // matched the new file instead of failing, which is the one thing
    // the sequence number exists to prevent. See
    // `mft_io::next_sequence_for_slot`.
    let new_seq = crate::mft_io::next_sequence_for_allocation_io(io, &params, new_rec)?;
    // THE BOOT SECTOR DECIDES THE INDEX BLOCK SIZE, NOT THIS FUNCTION.
    // This used to be `params.cluster_size`, while `mkfs` writes 4096 at
    // boot+0x44 whatever the cluster size -- so `mkdir` on a volume with
    // any cluster size other than 4096 produced a directory whose
    // `$INDEX_ROOT` contradicted the boot sector, and chkdsk reports
    // `Corrupt master file table` on that mismatch (#144).
    let index_block_size = params.index_block_size;
    let mut new_record = crate::record_build::build_directory_record(
        params.file_record_size as usize,
        new_rec as u32,
        new_seq,
        parent_reference,
        basename,
        nt_time,
        params.bytes_per_sector,
        index_block_size,
        params.cluster_size as u32,
    )?;
    assign_new_record_security_id(&mut new_record, security_id)?;
    crate::mft_io::apply_fixup_on_write(&mut new_record, params.bytes_per_sector)?;

    crate::mft_bitmap::allocate_io(io, &mbm, new_rec)?;

    let rec_offset = crate::mft_io::mft_record_offset_io(io, &params, new_rec)?;
    if let Err(e) = io.write_all_at(rec_offset, &new_record) {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::BitmapOnly,
            Error::io(format!("write new dir record: {e}")),
        ));
    }
    // A new record inside the range `$MFTMirr` holds is mirrored too
    // (#481); on most volumes that range ends before the first free slot.
    crate::mft_io::sync_mftmirr_record_with_io(io, &params, new_rec)?;
    if let Err(e) = io.sync() {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::BitmapOnly,
            Error::io(format!("fsync new dir record: {e}")),
        ));
    }

    if let Err(e) = inherit_posix_acl_into_new_record_io(
        io,
        new_rec,
        parent_default_acl.as_deref(),
        true,
        creation_mode,
    ) {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::RecordWritten,
            e,
        ));
    }

    let new_file_reference = crate::record_build::encode_file_reference(new_rec, new_seq);
    let entry_bytes = index_io::build_file_name_index_entry(
        new_file_reference,
        parent_reference,
        basename,
        nt_time,
        /* is_dir */ true,
    )?;
    let insert_res =
        insert_entry_in_parent_io(io, parent_rec, parent_has_overflow, &entry_bytes, basename);
    if let Err(e) = insert_res {
        return Err(undo_new_record_io(
            io,
            &mbm,
            new_rec,
            NewRecordState::RecordWritten,
            e.context("insert dir index entry"),
        ));
    }

    Ok(new_rec)
}

// ---------------------------------------------------------------------------
// W4.3: Extended Attributes ($EA + $EA_INFORMATION)
// ---------------------------------------------------------------------------

/// Upsert (add or replace by case-insensitive name) a single extended
/// attribute. A set too large for a resident `$EA` is stored in
/// clusters, as Windows stores it (#661).
///
/// The name is stored upper-cased, as NTFS stores a name set through
/// Windows' `NtSetEaFile`: `user.a` is kept as `USER.A` (#482, graded by
/// `tests/ea_names_windows_oracle.rs`). Only ASCII letters are folded.
pub fn write_ea(
    image: &Path,
    file_path: &str,
    ea_name: &[u8],
    ea_value: &[u8],
    flags: u8,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_ea_io(&mut io, file_path, ea_name, ea_value, flags)
}

pub fn write_ea_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    ea_name: &[u8],
    ea_value: &[u8],
    flags: u8,
) -> Result<(), Error> {
    if ea_name.is_empty() || ea_name.len() > 254 {
        return Err(Error::invalid(format!(
            "invalid EA name length {}",
            ea_name.len()
        )));
    }
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write_ea {file_path}"))?;
    change_eas_io(io, rec, |eas| {
        crate::ea_io::upsert(
            eas,
            crate::ea_io::Ea {
                flags,
                name: ea_name.to_ascii_uppercase(),
                value: ea_value.to_vec(),
            },
        );
        Ok(())
    })
}

/// Remove an EA by name (case-insensitive). Errors if not found.
pub fn remove_ea(image: &Path, file_path: &str, ea_name: &[u8]) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    remove_ea_io(&mut io, file_path, ea_name)
}

pub fn remove_ea_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    ea_name: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("remove_ea {file_path}"))?;
    change_eas_io(io, rec, |eas| {
        if !crate::ea_io::remove_by_name(eas, ea_name) {
            return Err(Error::not_found(format!(
                "EA '{}' not found",
                String::from_utf8_lossy(ea_name)
            )));
        }
        Ok(())
    })
}

/// Return all EAs on `file_path` (empty vec if none).
pub fn list_eas(image: &Path, file_path: &str) -> Result<Vec<crate::ea_io::Ea>, Error> {
    let mut io = PathIo::open_ro(image)?;
    list_eas_io(&mut io, file_path)
}

pub fn list_eas_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<crate::ea_io::Ea>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    // THE $EA MAY BE IN AN EXTENSION RECORD. Windows moves it out of a
    // full base record, and so does this crate (#660): the base record
    // alone listed no EAs for such a file. The read follows the file's
    // `$ATTRIBUTE_LIST`.
    let value =
        crate::read::read_attribute_value_if_present(io, rec, AttrType::ExtendedAttribute, None)?;
    value.map_or(Ok(Vec::new()), |value| crate::ea_io::decode(&value))
}

/// Return just the key (name) bytes of every EA on `file_path`,
/// preserving on-disk order. Useful for cheap enumeration when the
/// caller only needs the names and would rather not pay for the
/// values (which can be up to 64KB each).
///
/// EA names are byte-strings on disk (not strictly UTF-8) — they
/// cannot contain NUL but otherwise carry arbitrary bytes. Callers
/// that need UTF-8 should validate at the API boundary.
pub fn list_ea_keys(image: &Path, file_path: &str) -> Result<Vec<Vec<u8>>, Error> {
    let mut io = PathIo::open_ro(image)?;
    list_ea_keys_io(&mut io, file_path)
}

pub fn list_ea_keys_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<Vec<u8>>, Error> {
    let eas = list_eas_io(io, file_path)?;
    Ok(eas.into_iter().map(|ea| ea.name).collect())
}

/// Return all EAs of the record `rec`, following its `$ATTRIBUTE_LIST`.
pub(crate) fn list_eas_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
) -> Result<Vec<crate::ea_io::Ea>, Error> {
    let value =
        crate::read::read_attribute_value_if_present(io, rec, AttrType::ExtendedAttribute, None)?;
    value.map_or(Ok(Vec::new()), |value| crate::ea_io::decode(&value))
}

/// Store a file's Linux owner, group and mode where WSL keeps them, in
/// `$LXUID`, `$LXGID` and `$LXMOD` (#1195, part of #599), in one `$EA`
/// update. A field that is `None` is left as it is; the native security
/// descriptor is never touched.
///
/// A mode of permission bits alone takes the file's type. A mode naming
/// another kind of file is refused, and so is any mode on a file with a
/// reparse point: a symbolic link, device, FIFO or socket needs the reparse
/// tag and the mode to agree, which this crate does not write yet (#1196).
pub fn set_unix_metadata(
    image: &Path,
    file_path: &str,
    meta: &crate::unix_metadata::UnixMetadata,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    set_unix_metadata_io(&mut io, file_path, meta)
}

pub fn set_unix_metadata_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    meta: &crate::unix_metadata::UnixMetadata,
) -> Result<(), Error> {
    if meta.is_empty() {
        return Err(Error::invalid(
            "set_unix_metadata was given no owner, group or mode",
        ));
    }
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    set_unix_metadata_record_io(io, rec, meta, file_path)
}

/// [`set_unix_metadata_io`] addressed by MFT record number, so a restored
/// manifest never resolves a pathname to find the object it already
/// identified by its sequence-bearing reference and creation time.
pub(crate) fn set_unix_metadata_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    meta: &crate::unix_metadata::UnixMetadata,
    name: &str,
) -> Result<(), Error> {
    if meta.is_empty() {
        return Err(Error::invalid(
            "set_unix_metadata was given no owner, group or mode",
        ));
    }
    refuse_metafile_io(io, rec, &format!("set_unix_metadata {name}"))?;
    let mut meta = *meta;
    if let Some(mode) = meta.mode {
        match read_reparse_tag_record_io(io, rec)? {
            Some(tag) => match crate::unix_metadata::SpecialKind::from_reparse_tag(tag) {
                Some(kind) => {
                    meta.mode = Some(crate::unix_metadata::checked_special_mode(mode, kind)?);
                }
                None => {
                    return Err(Error::refused(format!(
                        "{name} is a reparse point whose mode must agree with its reparse tag"
                    )));
                }
            },
            None => {
                let is_dir = crate::read::read_stat(io, rec)?.is_dir;
                meta.mode = Some(crate::unix_metadata::checked_mode(mode, is_dir)?);
            }
        }
    }
    change_eas_io(io, rec, |eas| {
        crate::unix_metadata::apply(&meta, eas);
        Ok(())
    })
}

/// The WSL reparse tag on the record `rec`, read through its
/// `$ATTRIBUTE_LIST` when it has one, or `None` when it carries no reparse
/// point.
pub(crate) fn read_reparse_tag_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
) -> Result<Option<u32>, Error> {
    let Some(value) =
        crate::read::read_attribute_value_if_present(io, rec, AttrType::ReparsePoint, None)?
    else {
        return Ok(None);
    };
    if value.len() < 8 {
        return Err(Error::io(format!(
            "$REPARSE_POINT value too short: {} bytes",
            value.len()
        )));
    }
    Ok(Some(u32::from_le_bytes(
        value[..4].try_into().expect("4 bytes"),
    )))
}

/// Restore missing WSL metadata to the record `rec` that a manifest already
/// identified by its sequence-bearing reference and creation time.
///
/// A mode on a WSL special file must agree with the kind's reparse tag, and
/// the record's current reparse tag must still be that kind. A device number
/// is written only when `device` is set. Only the fields set in `meta` and
/// `device` are written, leaving deliberate updates alone.
pub(crate) fn restore_unix_metadata_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    meta: &crate::unix_metadata::UnixMetadata,
    special: Option<crate::unix_metadata::SpecialKind>,
    device: Option<(u32, u32)>,
    name: &str,
) -> Result<(), Error> {
    if meta.is_empty() && device.is_none() {
        return Err(Error::invalid(
            "restore_unix_metadata was given no owner, group, mode or device number",
        ));
    }
    refuse_metafile_io(io, rec, &format!("restore_unix_metadata {name}"))?;
    let mut meta = *meta;
    let tag = read_reparse_tag_record_io(io, rec)?;
    if let Some(kind) = special {
        if tag != Some(kind.reparse_tag()) {
            return Err(Error::refused(format!(
                "{name} is not the {} reparse point the manifest recorded",
                kind.name()
            )));
        }
    }
    if let Some(mode) = meta.mode {
        match special {
            Some(kind) => {
                meta.mode = Some(crate::unix_metadata::checked_special_mode(mode, kind)?);
            }
            None => {
                if let Some(tag) = tag {
                    match crate::unix_metadata::SpecialKind::from_reparse_tag(tag) {
                        Some(kind) => {
                            meta.mode =
                                Some(crate::unix_metadata::checked_special_mode(mode, kind)?);
                        }
                        None => {
                            return Err(Error::refused(format!(
                                "{name} is a reparse point whose mode must agree with its reparse tag"
                            )));
                        }
                    }
                } else {
                    let is_dir = crate::read::read_stat(io, rec)?.is_dir;
                    meta.mode = Some(crate::unix_metadata::checked_mode(mode, is_dir)?);
                }
            }
        }
    }
    if device.is_some() && !special.is_some_and(|kind| kind.has_device()) {
        return Err(Error::refused(format!(
            "{name} is not a character or block device that can carry $LXDEV"
        )));
    }
    change_eas_io(io, rec, |eas| {
        crate::unix_metadata::apply(&meta, eas);
        if let Some((major, minor)) = device {
            crate::ea_io::upsert(
                eas,
                crate::ea_io::Ea {
                    flags: 0,
                    name: crate::unix_metadata::LXDEV.to_vec(),
                    value: crate::unix_metadata::encode_lxdev(major, minor)?.to_vec(),
                },
            );
        }
        Ok(())
    })
}

/// A file's Linux owner, group and mode, from WSL's `$LXUID`, `$LXGID` and
/// `$LXMOD`. A field the file does not carry is `None`; a value of the wrong
/// length is refused by name.
pub fn read_unix_metadata(
    image: &Path,
    file_path: &str,
) -> Result<crate::unix_metadata::UnixMetadata, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_unix_metadata_io(&mut io, file_path)
}

pub fn read_unix_metadata_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<crate::unix_metadata::UnixMetadata, Error> {
    crate::unix_metadata::from_eas(&list_eas_io(io, file_path)?)
}

/// Store supported Linux inode flags in the documented `$LINUXFLAGS`
/// attribute, replacing any older `$LXFLAGS` store.
pub fn set_inode_flags(
    image: &Path,
    file_path: &str,
    flags: crate::unix_metadata::InodeFlags,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    set_inode_flags_io(&mut io, file_path, flags)
}

/// [`set_inode_flags`] over a block device. The flags are stored in
/// `$LINUXFLAGS`; an older `$LXFLAGS` store is removed so two stores cannot
/// disagree, and unrelated EAs are kept.
pub fn set_inode_flags_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    flags: crate::unix_metadata::InodeFlags,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("set_inode_flags {file_path}"))?;
    change_eas_io(io, rec, |eas| {
        crate::ea_io::remove_by_name(eas, crate::unix_metadata::LXFLAGS);
        crate::ea_io::upsert(
            eas,
            crate::ea_io::Ea {
                flags: 0,
                name: crate::unix_metadata::LINUXFLAGS.to_vec(),
                value: crate::unix_metadata::encode_inode_flags(flags).to_vec(),
            },
        );
        Ok(())
    })
}

/// Read a file's supported Linux inode flags, or `None` when absent.
pub fn read_inode_flags(
    image: &Path,
    file_path: &str,
) -> Result<Option<crate::unix_metadata::InodeFlags>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_inode_flags_io(&mut io, file_path)
}

/// [`read_inode_flags`] over a block device.
pub fn read_inode_flags_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<crate::unix_metadata::InodeFlags>, Error> {
    let eas = list_eas_io(io, file_path)?;
    crate::unix_metadata::inode_flags_from_eas(&eas)
}

/// Store a Linux `security.capability` value byte for byte in the EA named
/// `security.capability`, keeping unrelated EAs and the native descriptor.
pub fn set_security_capability(image: &Path, file_path: &str, value: &[u8]) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    set_security_capability_io(&mut io, file_path, value)
}

/// [`set_security_capability`] over a block device. The value is validated
/// before the EAs change, and a malformed one leaves the volume unchanged.
pub fn set_security_capability_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    value: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("set_security_capability {file_path}"))?;
    crate::unix_metadata::validate_security_capability(value)?;
    change_eas_io(io, rec, |eas| {
        crate::ea_io::upsert(
            eas,
            crate::ea_io::Ea {
                flags: 0,
                name: crate::unix_metadata::SECURITY_CAPABILITY.to_vec(),
                value: value.to_vec(),
            },
        );
        Ok(())
    })
}

/// Read a file's Linux `security.capability` value, or `None` when absent.
pub fn read_security_capability(image: &Path, file_path: &str) -> Result<Option<Vec<u8>>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_security_capability_io(&mut io, file_path)
}

/// [`read_security_capability`] over a block device.
pub fn read_security_capability_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let eas = list_eas_io(io, file_path)?;
    crate::unix_metadata::security_capability_from_eas(&eas)
}

/// Store a Linux `security.selinux` label byte for byte in the EA named
/// `security.selinux`, keeping unrelated EAs and the native descriptor.
pub fn set_security_selinux(image: &Path, file_path: &str, value: &[u8]) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    set_security_selinux_io(&mut io, file_path, value)
}

/// [`set_security_selinux`] over a block device. The label is validated
/// before the EAs change, and a malformed one leaves the volume unchanged.
pub fn set_security_selinux_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    value: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("set_security_selinux {file_path}"))?;
    crate::unix_metadata::validate_security_selinux(value)?;
    change_eas_io(io, rec, |eas| {
        crate::ea_io::upsert(
            eas,
            crate::ea_io::Ea {
                flags: 0,
                name: crate::unix_metadata::SECURITY_SELINUX.to_vec(),
                value: value.to_vec(),
            },
        );
        Ok(())
    })
}

/// Read a file's Linux `security.selinux` label, or `None` when absent.
pub fn read_security_selinux(image: &Path, file_path: &str) -> Result<Option<Vec<u8>>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_security_selinux_io(&mut io, file_path)
}

/// [`read_security_selinux`] over a block device.
pub fn read_security_selinux_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let eas = list_eas_io(io, file_path)?;
    crate::unix_metadata::security_selinux_from_eas(&eas)
}

/// Read the 4-byte `$LXDEV` of `file_path` as `(major, minor)`, or `None`
/// when the file carries none.
pub fn read_lxdev(image: &Path, file_path: &str) -> Result<Option<(u32, u32)>, Error> {
    let eas = list_eas(image, file_path)?;
    let dev = eas
        .iter()
        .find(|ea| ea.name.eq_ignore_ascii_case(crate::unix_metadata::LXDEV));
    match dev {
        Some(ea) => crate::unix_metadata::decode_lxdev(&ea.value).map(Some),
        None => Ok(None),
    }
}

/// Apply `change` to the EAs of the file whose base record is `rec`, and
/// write them back.
///
/// AN EA THE BASE RECORD CANNOT HOLD GOES THROUGH THE FILE'S LIST. An EA
/// on a full base record was refused with "exceeds record capacity", and
/// one on a file with an `$ATTRIBUTE_LIST` was refused outright, where
/// Windows moves attributes to extension records and names them in the
/// list (#660, part of #480). A regular file with a list, or whose base
/// record has no room for its new `$EA` and `$EA_INFORMATION`, is written
/// through [`crate::attr_list`]; any other is written in its base record,
/// as before. A directory is written the same way (#814): the list moves
/// none of its index attributes, so its `$INDEX_ROOT` stays in the base
/// record, where the index edits find it.
///
/// A SET NO RECORD HOLDS RESIDENT GOES INTO CLUSTERS. A file's EAs may
/// total 64 KiB, and Windows keeps a set too large for a resident `$EA`
/// non-resident (#661, graded by `tests/non_resident_ea.rs`). A file whose
/// `$EA` is already non-resident takes the list path too, which keeps it
/// in clusters whatever its size.
fn change_eas_io<T, F>(io: &mut T, rec: u64, change: F) -> Result<(), Error>
where
    T: BlockIo + ?Sized,
    F: Fn(&mut Vec<crate::ea_io::Ea>) -> Result<(), Error>,
{
    let (_, record) = read_mft_record_io(io, rec)?;
    let listed = attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some();
    let nonresident = attr_io::find_attribute(&record, AttrType::ExtendedAttribute, None)
        .is_some_and(|loc| !loc.is_resident);
    if listed || nonresident {
        return write_listed_eas_io(io, rec, &change);
    }
    let mut eas = crate::ea_io::read_from_record(&record)?;
    change(&mut eas)?;
    if !eas_fit_record(&record, &eas)? {
        return write_listed_eas_io(io, rec, &change);
    }
    update_mft_record_io(io, rec, |record| commit_eas(record, &eas))
}

/// Whether `record` holds `eas` as a resident `$EA` and `$EA_INFORMATION`
/// in place of the ones it has.
fn eas_fit_record(record: &[u8], eas: &[crate::ea_io::Ea]) -> Result<bool, Error> {
    if eas.is_empty() {
        return Ok(true);
    }
    let (packed, info) = ea_values(eas)?;
    let align8 = crate::record_build::align8;
    let need = align8(0x18 + packed.len()) + align8(0x18 + info.len());
    let held: usize = [
        AttrType::ExtendedAttribute,
        AttrType::ExtendedAttributeInformation,
    ]
    .into_iter()
    .filter_map(|ty| attr_io::find_attribute(record, ty, None))
    .map(|loc| loc.attr_length)
    .sum();
    let used = u32::from_le_bytes(record[0x18..0x1C].try_into().expect("4 bytes")) as usize;
    let allocated = u32::from_le_bytes(record[0x1C..0x20].try_into().expect("4 bytes")) as usize;
    Ok(allocated.saturating_sub(used) + held >= need)
}

/// Write the EAs `change` makes of those the file whose base record is
/// `rec` has, through the file's `$ATTRIBUTE_LIST`, which is made when the
/// file has none (#660); see [`crate::attr_list`]. `$EA` and
/// `$EA_INFORMATION` stay where they are while their records hold them,
/// and go wherever [`crate::attr_list::ListedFile::add`] puts them when
/// they do not; no EAs left takes both out. A write refused before the
/// records are written gives back what it allocated.
///
/// An `$EA` no empty record holds resident goes into clusters (#661), and
/// one already in clusters stays there when the set shrinks, as a stream
/// does. Each change writes the set to newly allocated clusters and frees
/// the old ones only once the records no longer name them.
fn write_listed_eas_io<T, F>(io: &mut T, rec: u64, change: &F) -> Result<(), Error>
where
    T: BlockIo + ?Sized,
    F: Fn(&mut Vec<crate::ea_io::Ea>) -> Result<(), Error>,
{
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    // A SPLIT `$EA` IS REWRITTEN WHOLE.
    //
    // #803 can split a non-resident `$EA`'s run list into extents; the
    // write went through `find`, which refuses an attribute split across
    // records, so changing the EAs of such a file was refused (#1058).
    // The old extents' clusters are all freed once the records no longer
    // name them; every extent but the first goes with its entry, and the
    // first takes the new `$EA`, split again if its run list needs it.
    let extents = file.extents(AttrType::ExtendedAttribute, "")?;
    let mut old_runs = Vec::new();
    for extent in &extents {
        old_runs.extend(file.runs(extent)?);
    }
    let found = extents.into_iter().next();
    let was_nonresident = found.as_ref().is_some_and(|f| !f.loc.is_resident);
    let mut eas = match found {
        None => Vec::new(),
        // The reader refuses a compressed or encrypted value, so a
        // transformed `$EA` is refused before anything is written.
        Some(found) if !found.loc.is_resident => {
            let value =
                crate::read::read_attribute_value(io, rec, AttrType::ExtendedAttribute, None)?;
            crate::ea_io::decode(&value)?
        }
        Some(found) => {
            let attr = file.attribute_bytes(&found);
            let off = found.loc.resident_value_offset.unwrap_or(0) as usize;
            let len = found.loc.resident_value_length.unwrap_or(0) as usize;
            let value = attr.get(off..off + len).ok_or_else(|| {
                Error::io(format!(
                    "record {rec}: its $EA's value runs past the attribute's {} bytes",
                    attr.len()
                ))
            })?;
            crate::ea_io::decode(value)?
        }
    };
    change(&mut eas)?;
    file.remove_continuations(AttrType::ExtendedAttribute, "")?;
    if let Err(e) = place_listed_eas_io(io, &mut file, &eas, was_nonresident) {
        return Err(file.abandon(io, e));
    }
    file.commit(io)?;
    free_old_runs_io(io, "the $EA", "rewritten", old_runs)
}

/// Put `eas` in `file` as its `$EA_INFORMATION` and `$EA`, replacing the
/// ones it has, or take both out when `eas` is empty. The `$EA` is
/// resident when it fits in an empty extension record and `was_nonresident`
/// is false, else in clusters allocated and written here.
fn place_listed_eas_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file: &mut crate::attr_list::ListedFile,
    eas: &[crate::ea_io::Ea],
    was_nonresident: bool,
) -> Result<(), Error> {
    let kinds = [
        AttrType::ExtendedAttributeInformation,
        AttrType::ExtendedAttribute,
    ];
    if eas.is_empty() {
        for ty in kinds {
            if file.find(ty, "")?.is_some() {
                file.remove(ty, "")?;
            }
        }
        return Ok(());
    }
    let (packed, info) = ea_values(eas)?;
    for ty in kinds {
        let attr = match ty {
            AttrType::ExtendedAttribute => {
                let resident = crate::record_build::build_resident_ea_attribute(0, &packed)?;
                if !was_nonresident && resident.len() <= file.max_attribute_len() {
                    resident
                } else {
                    let extents = listed_nonresident_attribute_io(
                        io,
                        file,
                        AttrType::ExtendedAttribute,
                        None,
                        &packed,
                    )?;
                    let exists = file.find(ty, "")?.is_some();
                    place_listed_extents(io, file, ty, "", exists, extents)?;
                    continue;
                }
            }
            _ => crate::record_build::build_resident_ea_information_attribute(0, &info)?,
        };
        if file.find(ty, "")?.is_some() {
            file.replace(io, ty, "", attr)?;
        } else {
            file.add(io, attr)?;
        }
    }
    Ok(())
}

/// The `$EA` value `eas` packs into, and the `$EA_INFORMATION` value that
/// describes it.
fn ea_values(eas: &[crate::ea_io::Ea]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let packed = crate::ea_io::encode(eas)?;
    let packed_length = crate::ea_io::packed_ea_length(eas)?;
    let need = u16::try_from(crate::ea_io::count_need_ea(eas))
        .map_err(|_| "NEED_EA count too large".to_string())?;
    let query_length = u32::try_from(packed.len())
        .map_err(|_| format!("EA query length too large: {}", packed.len()))?;
    let info = crate::ea_io::build_ea_information_value(packed_length, need, query_length);
    Ok((packed, info))
}

/// Rewrite `$EA` + `$EA_INFORMATION`. Empty list ⇒ both removed.
fn commit_eas(record: &mut [u8], eas: &[crate::ea_io::Ea]) -> Result<(), Error> {
    let (packed, ea_info_value) = ea_values(eas)?;

    if eas.is_empty() {
        remove_unnamed_attr(record, AttrType::ExtendedAttribute)?;
        remove_unnamed_attr(record, AttrType::ExtendedAttributeInformation)?;
        return Ok(());
    }

    // Upsert $EA_INFORMATION (0xD0) first so resize_attribute shifts
    // don't invalidate the $EA offset.
    upsert_unnamed_resident_attr(
        record,
        AttrType::ExtendedAttributeInformation,
        &ea_info_value,
        &crate::record_build::build_resident_ea_information_attribute,
    )?;
    upsert_unnamed_resident_attr(
        record,
        AttrType::ExtendedAttribute,
        &packed,
        &crate::record_build::build_resident_ea_attribute,
    )?;
    Ok(())
}

/// Why a directory's record offers no `$INDEX_ROOT` to change.
///
/// A record that carries an `$ATTRIBUTE_LIST` may hold its `$INDEX_ROOT` in
/// an extension record, as ntfs-3g leaves a large directory: the readers
/// follow the list there (#471), but this driver edits only the base
/// record and does not maintain the list (#468), so the change is refused
/// before anything is written. Any other record is not a directory this
/// crate can read, and the error names what it does hold.
fn missing_index_root(record: &[u8], what: &str) -> Error {
    if let Err(refused) = crate::attr_resize::refuse_if_attribute_list(record, what) {
        return refused;
    }
    let held: Vec<String> = attr_io::iter_attributes(record)
        .map(|a| format!("{:#x}", a.type_code))
        .collect();
    Error::io(format!(
        "{what}: no $INDEX_ROOT on parent; its record holds attributes [{}]",
        held.join(", ")
    ))
}

/// Remove the attribute at `attr_offset` (length `attr_length`) from
/// `record` in place: shift subsequent bytes down, zero-fill the
/// trailing slot, and update the record's `bytes_in_use` field.
///
/// Validates that the declared lengths are consistent with the record
/// before touching memory — guards against malformed on-disk records
/// that would otherwise panic in `copy_within`.
pub(crate) fn remove_attribute_at(
    record: &mut [u8],
    attr_offset: usize,
    attr_length: usize,
) -> Result<(), Error> {
    crate::attr_resize::refuse_if_attribute_list(record, "remove an attribute")?;
    remove_listed_attribute_at(record, attr_offset, attr_length)
}

/// [`remove_attribute_at`] without the `$ATTRIBUTE_LIST` refusal, for
/// [`crate::attr_list`], which takes the attribute's entry out of the
/// file's list itself (#480).
pub(crate) fn remove_listed_attribute_at(
    record: &mut [u8],
    attr_offset: usize,
    attr_length: usize,
) -> Result<(), Error> {
    let bytes_used =
        u32::from_le_bytes([record[0x18], record[0x19], record[0x1A], record[0x1B]]) as usize;
    if attr_length == 0
        || bytes_used > record.len()
        || attr_offset
            .checked_add(attr_length)
            .is_none_or(|end| end > bytes_used)
    {
        return Err(Error::io(format!(
            "remove_attribute: invalid range (off={attr_offset}, len={attr_length}, bytes_used={bytes_used}, record_len={})",
            record.len()
        )));
    }
    record.copy_within(attr_offset + attr_length..bytes_used, attr_offset);
    for byte in &mut record[bytes_used - attr_length..bytes_used] {
        *byte = 0;
    }
    let new_bu = (bytes_used - attr_length) as u32;
    record[0x18..0x1C].copy_from_slice(&new_bu.to_le_bytes());
    Ok(())
}

fn remove_unnamed_attr(record: &mut [u8], ty: AttrType) -> Result<(), Error> {
    let Some(loc) = attr_io::find_attribute(record, ty, None) else {
        return Ok(());
    };
    remove_attribute_at(record, loc.attr_offset, loc.attr_length)
}

fn upsert_unnamed_resident_attr<F>(
    record: &mut [u8],
    ty: AttrType,
    value: &[u8],
    build: &F,
) -> Result<(), Error>
where
    F: Fn(u16, &[u8]) -> Result<Vec<u8>, Error>,
{
    if let Some(loc) = attr_io::find_attribute(record, ty, None) {
        let attr_id = loc.attribute_id;
        let new_attr = build(attr_id, value)?;
        crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr)?;
    } else {
        let attr_id = crate::attr_resize::allocate_attribute_id(record);
        let new_attr = build(attr_id, value)?;
        crate::attr_resize::insert_attribute_sorted(record, &new_attr)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// W4.2: Reparse points (incl. symlinks)
// ---------------------------------------------------------------------------

/// FILE_ATTRIBUTE_REPARSE_POINT bit per MS-FSCC 2.6.
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Write a resident `$REPARSE_POINT` attribute on an existing file
/// with the given tag and tag-specific data. Sets the
/// `FILE_ATTRIBUTE_REPARSE_POINT` flag on `$STANDARD_INFORMATION`.
/// If the file already has a `$REPARSE_POINT`, it's replaced.
pub fn write_reparse_point(
    image: &Path,
    file_path: &str,
    reparse_tag: u32,
    data: &[u8],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_reparse_point_io(&mut io, file_path, reparse_tag, data)
}

pub fn write_reparse_point_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    reparse_tag: u32,
    data: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write_reparse_point {file_path}"))?;
    write_reparse_point_record_io(io, rec, reparse_tag, data)?;
    refresh_directory_entry_reparse_io(io, rec, Some(reparse_tag))
}

/// The record half of [`write_reparse_point_io`]: the `$REPARSE_POINT`,
/// the `$STANDARD_INFORMATION` bit and `$Extend\$Reparse:$R`.
fn write_reparse_point_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    reparse_tag: u32,
    data: &[u8],
) -> Result<(), Error> {
    let (_, before) = read_mft_record_io(io, rec)?;
    let file_ref = file_reference_of(rec, &before);
    let old_tag = reparse_tag_of(&before);
    let set_attribute = |record: &mut [u8]| -> Result<(), Error> {
        let existing = attr_io::find_attribute(record, AttrType::ReparsePoint, None);
        if let Some(loc) = existing {
            let attr_id = loc.attribute_id;
            let new_attr = crate::record_build::build_resident_reparse_point_attribute(
                attr_id,
                reparse_tag,
                data,
            )?;
            crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr)?;
        } else {
            let attr_id = crate::attr_resize::allocate_attribute_id(record);
            let new_attr = crate::record_build::build_resident_reparse_point_attribute(
                attr_id,
                reparse_tag,
                data,
            )?;
            crate::attr_resize::insert_attribute_sorted(record, &new_attr)?;
        }
        set_si_file_attributes_bit(record, FILE_ATTRIBUTE_REPARSE_POINT, true)?;
        Ok(())
    };
    // A file or directory with an $ATTRIBUTE_LIST, or whose base record
    // has no room for the attribute, takes it through the list (#808,
    // #1212); a directory's $INDEX_ROOT stays in its base record.
    let listed = attr_io::find_attribute(&before, AttrType::AttributeList, None).is_some();
    if listed || set_attribute(&mut before.clone()).is_err() {
        return write_listed_reparse_point_io(io, rec, file_ref, reparse_tag, data);
    }
    // $Extend\$Reparse:$R gains the entry for the new tag and loses the
    // old one's (#478), in its root or its INDX blocks (#571). The record's
    // change is tried on a copy and the index's worked out first, so a
    // refusal from either leaves the volume as it was.
    set_attribute(&mut before.clone())?;
    let new_key = view_index::reparse_key(reparse_tag, file_ref);
    let old_key = old_tag.map(|old| view_index::reparse_key(old, file_ref));
    let new_entry = Some((new_key.as_slice(), &[][..]));
    let old_entry = old_key.as_deref().map(|k| (k, &[][..]));
    rekey_view_entry_io(
        io,
        view_index::REPARSE_PATH,
        view_index::REPARSE_INDEX,
        old_entry,
        new_entry,
    )?;
    if let Err(e) = update_mft_record_io(io, rec, set_attribute) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::REPARSE_PATH,
                view_index::REPARSE_INDEX,
                new_entry,
                old_entry,
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $Reparse:$R back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// Set the `$REPARSE_POINT` of the file whose base record is `rec`, whose
/// file reference is `file_ref`, through the file's `$ATTRIBUTE_LIST`,
/// which is made when the file has none (#808); see
/// [`crate::attr_list`]. The attribute stays where it is while its record
/// holds it, and goes wherever [`crate::attr_list::ListedFile::add`] puts
/// it when it does not. `$Extend\$Reparse:$R` is rekeyed as for a file
/// without a list, and put back when the records cannot be written.
fn write_listed_reparse_point_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    file_ref: u64,
    reparse_tag: u32,
    data: &[u8],
) -> Result<(), Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    let old_tag = match file.find(AttrType::ReparsePoint, "")? {
        Some(found) => Some(listed_reparse_tag(&file, &found, rec)?),
        None => None,
    };
    let attr = crate::record_build::build_resident_reparse_point_attribute(0, reparse_tag, data)?;
    if let Err(e) = place_listed_reparse_point(io, &mut file, old_tag.is_some(), attr) {
        return Err(file.abandon(io, e));
    }
    let new_key = view_index::reparse_key(reparse_tag, file_ref);
    let old_key = old_tag.map(|old| view_index::reparse_key(old, file_ref));
    let new_entry = Some((new_key.as_slice(), &[][..]));
    let old_entry = old_key.as_deref().map(|k| (k, &[][..]));
    if let Err(e) = rekey_view_entry_io(
        io,
        view_index::REPARSE_PATH,
        view_index::REPARSE_INDEX,
        old_entry,
        new_entry,
    ) {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = file.commit(io) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::REPARSE_PATH,
                view_index::REPARSE_INDEX,
                new_entry,
                old_entry,
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $Reparse:$R back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// Put `attr`, a whole `$REPARSE_POINT`, in `file`, replacing the one it
/// has when `exists`, and set the reparse bit in its
/// `$STANDARD_INFORMATION`.
fn place_listed_reparse_point<T: BlockIo + ?Sized>(
    io: &mut T,
    file: &mut crate::attr_list::ListedFile,
    exists: bool,
    attr: Vec<u8>,
) -> Result<(), Error> {
    if exists {
        file.replace(io, AttrType::ReparsePoint, "", attr)?;
    } else {
        file.add(io, attr)?;
    }
    file.change_base(|record| {
        set_si_file_attributes_bit(record, FILE_ATTRIBUTE_REPARSE_POINT, true)
    })
}

/// The tag of the `$REPARSE_POINT` `found` in `file`, whose base record is
/// `rec`. One in clusters is refused: this driver writes them resident.
fn listed_reparse_tag(
    file: &crate::attr_list::ListedFile,
    found: &crate::attr_list::Found,
    rec: u64,
) -> Result<u32, Error> {
    if !found.loc.is_resident {
        return Err(Error::refused(format!(
            "record {rec}: its $REPARSE_POINT is non-resident, which this driver does not rewrite"
        )));
    }
    let attr = file.attribute_bytes(found);
    let off = found.loc.resident_value_offset.unwrap_or(0) as usize;
    attr.get(off..off + 4)
        .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
        .ok_or_else(|| {
            Error::io(format!(
                "record {rec}: its $REPARSE_POINT is too short to hold a tag"
            ))
        })
}

/// Take the `$REPARSE_POINT` out of the file whose base record is `rec`,
/// whose file reference is `file_ref`, through the file's
/// `$ATTRIBUTE_LIST` (#808), with its entry in the list and in
/// `$Extend\$Reparse:$R`, and clear the reparse bit.
fn remove_listed_reparse_point_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    file_ref: u64,
) -> Result<(), Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    let found = file
        .find(AttrType::ReparsePoint, "")?
        .ok_or_else(|| Error::io("no $REPARSE_POINT to remove"))?;
    let tag = listed_reparse_tag(&file, &found, rec)?;
    let planned = file.remove(AttrType::ReparsePoint, "").and_then(|_| {
        file.change_base(|record| {
            set_si_file_attributes_bit(record, FILE_ATTRIBUTE_REPARSE_POINT, false)
        })
    });
    if let Err(e) = planned {
        return Err(file.abandon(io, e));
    }
    let key = view_index::reparse_key(tag, file_ref);
    if let Err(e) = remove_view_entry_io(
        io,
        view_index::REPARSE_PATH,
        view_index::REPARSE_INDEX,
        &key,
    ) {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = file.commit(io) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::REPARSE_PATH,
                view_index::REPARSE_INDEX,
                None,
                Some((&key, &[])),
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $Reparse:$R back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// The file reference (record number and sequence) of record `rec`.
fn file_reference_of(rec: u64, record: &[u8]) -> u64 {
    crate::record_build::encode_file_reference(rec, crate::mft_io::record_sequence(record))
}

/// The tag of the record's resident `$REPARSE_POINT`, if it has one.
fn reparse_tag_of(record: &[u8]) -> Option<u32> {
    let loc = attr_io::find_attribute(record, AttrType::ReparsePoint, None)?;
    let start = attr_io::resident_value_start(&loc)?;
    record
        .get(start..start + 4)
        .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

/// The object id of the record's resident `$OBJECT_ID`, and its three
/// birth ids when it carries them, if it has one.
fn object_id_of(record: &[u8]) -> Option<([u8; 16], Option<[u8; 48]>)> {
    let loc = attr_io::find_attribute(record, AttrType::ObjectId, None)?;
    let start = attr_io::resident_value_start(&loc)?;
    let len = loc.resident_value_length? as usize;
    let id: [u8; 16] = record.get(start..start + 16)?.try_into().ok()?;
    let births = (len >= 64)
        .then(|| record.get(start + 16..start + 64))
        .flatten()
        .and_then(|b| b.try_into().ok());
    Some((id, births))
}

/// A view-index entry as its key and its data.
type ViewEntry<'a> = (&'a [u8], &'a [u8]);

/// Move a file's entry in the `$Extend` view index `index` of the record
/// at `path` from `from` to `to` (#478): the entry `from` names leaves, and
/// the one `to` names goes in, in the root or an INDX block (#571). The
/// same key in both is the entry rewritten with `to`'s data; `None` on
/// either side is an entry only put or only taken out.
///
/// The new entry's insert is worked out first, so one the index refuses
/// leaves the volume unchanged. When it then fails, the entry taken out is
/// put back.
fn rekey_view_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    path: &str,
    index: &str,
    from: Option<ViewEntry<'_>>,
    to: Option<ViewEntry<'_>>,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, path)
        .map_err(|e| e.context(format!("{path}, the index this attribute is entered in")))?;
    let at_path = |e: Error| e.context(path.to_string());
    if let Some((key, data)) = to {
        view_index::check_put_io(io, rec, index, key, data).map_err(at_path)?;
    }
    let taken_out = match from {
        Some((old, old_data)) if to.map(|(key, _)| key) != Some(old) => {
            view_index::remove_io(io, rec, index, old)
                .map_err(at_path)?
                .then_some((old, old_data))
        }
        _ => None,
    };
    let Some((key, data)) = to else {
        return Ok(());
    };
    let Err(e) = view_index::put_io(io, rec, index, key, data) else {
        return Ok(());
    };
    let e = at_path(e);
    Err(match taken_out {
        None => e,
        Some((old, old_data)) => match view_index::put_io(io, rec, index, old, old_data) {
            Ok(()) => e,
            Err(u) => e.context(format!("and putting the old entry back failed: {u}")),
        },
    })
}

/// Take the file whose record is `record` out of the `$Extend` view
/// indexes its attributes are entered in: `$Reparse:$R` for a reparse
/// point, `$ObjId:$O` for an object id (#478). Used when the file goes.
/// Both edits are tried before either is written.
fn drop_view_index_entries_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
) -> Result<(), Error> {
    let file_ref = file_reference_of(rec, record);
    if let Some(tag) = reparse_tag_of(record) {
        remove_view_entry_io(
            io,
            view_index::REPARSE_PATH,
            view_index::REPARSE_INDEX,
            &view_index::reparse_key(tag, file_ref),
        )?;
    }
    if let Some((id, _)) = object_id_of(record) {
        remove_view_entry_io(io, view_index::OBJID_PATH, view_index::OBJID_INDEX, &id)?;
    }
    Ok(())
}

/// `$Q`'s quota control entry, under owner id 1, whose flags say whether
/// the volume tracks quotas (Linux-NTFS documentation, `$Quota`).
pub(crate) const QUOTA_CONTROL_OWNER: u32 = 1;
/// The only `$Q` record version this crate charges and refunds under.
pub(crate) const QUOTA_RECORD_VERSION: u32 = 2;
pub(crate) const QUOTA_FLAG_TRACKING_ENABLED: u32 = 0x10;
/// In a `$Q` entry's data: its flags, and the bytes its owner is charged.
pub(crate) const QUOTA_DATA_FLAGS: usize = 0x04;
pub(crate) const QUOTA_DATA_BYTES_USED: usize = 0x08;
/// In a `$Q` entry's data: when the entry was created or changed.
pub(crate) const QUOTA_DATA_CHANGE_TIME: usize = 0x10;
/// In a `$Q` entry's data: its owner's warning limit, in bytes.
pub(crate) const QUOTA_DATA_WARNING_LIMIT: usize = 0x18;
/// In a `$Q` entry's data: its owner's hard limit, in bytes.
pub(crate) const QUOTA_DATA_HARD_LIMIT: usize = 0x20;
/// In a `$Q` entry's data: when it went past its warning limit.
pub(crate) const QUOTA_DATA_EXCEEDED_TIME: usize = 0x28;

/// In a `$Q` owner entry's flags: usage is past the owner's warning limit.
pub(crate) const QUOTA_FLAG_LIMIT_REACHED: u32 = 0x2;

/// The owner a record is charged to and what it is charged, from its
/// `$STANDARD_INFORMATION`; `None` for the 48-byte form, which has no quota
/// fields.
pub(crate) fn quota_charge_of(record: &[u8]) -> Option<(u32, u64)> {
    let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)?;
    let start = attr_io::resident_value_start(&loc)?;
    if (loc.resident_value_length? as usize) < SI_QUOTA + 8 {
        return None;
    }
    let owner = record.get(start + SI_OWNER_ID..start + SI_OWNER_ID + 4)?;
    let charge = record.get(start + SI_QUOTA..start + SI_QUOTA + 8)?;
    Some((
        u32::from_le_bytes(owner.try_into().ok()?),
        u64::from_le_bytes(charge.try_into().ok()?),
    ))
}

/// The `$Q` entry a file's going leaves its owner with: the owner's usage
/// less what the file was charged (#674).
struct QuotaRefund {
    quota_rec: u64,
    owner: u32,
    data: Vec<u8>,
    /// The new owner SID when this charge added its `$O` and `$Q` entries.
    new_sid: Option<Vec<u8>>,
}

/// What the file whose record is `record` gives back to its owner's quota
/// usage when it goes, worked out with nothing written (#674).
///
/// With tracking on, Windows charges each file to the owner its
/// `$STANDARD_INFORMATION` names, and each owner's usage in
/// `$Extend\$Quota:$Q` is the sum of what its files are charged (measured
/// on `test-disks/windows-interrupted-quota.recovered`). A file that goes
/// takes its charge with it. Only the bytes used change: the entry's change
/// time stays, as most of Windows' charges leave it, logged as a 16-byte
/// update of version, flags and bytes used
/// (`test-disks/windows-interrupted-quota`).
///
/// `None` when nothing is charged: a volume not tracking quotas, a file
/// charged to owner 0 or charged nothing, or the 48-byte
/// `$STANDARD_INFORMATION`. An owner with no entry, or one charged less
/// than the file, is accounting this cannot follow: refused, so the delete
/// writes nothing.
fn quota_refund_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
) -> Result<Option<QuotaRefund>, Error> {
    let Some((owner, charge)) = quota_charge_of(record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(None);
    };
    let (params, _) = read_mft_record_io(io, rec)?;
    let due = quota_charge_due_io(io, rec, record, params.file_record_size)?;
    if due != charge {
        return Err(Error::io(format!(
            "record {rec} is charged {charge} bytes in $STANDARD_INFORMATION but its streams \
             cost {due} bytes; the per-file charge drifted and chkdsk rebuilds the quota \
             accounting"
        )));
    }
    quota_move_io(io, owner, charge, 0)
}

/// The `$Q` entry that leaves `owner` charged `to` bytes for a file it was
/// charged `from` bytes for, worked out with nothing written: its usage
/// moves by the difference (#674, #675).
///
/// `None` when the volume does not track quotas. An owner with no entry,
/// or one charged less than `from`, is accounting this cannot follow:
/// refused.
fn quota_move_io<T: BlockIo + ?Sized>(
    io: &mut T,
    owner: u32,
    charge: u64,
    to: u64,
) -> Result<Option<QuotaRefund>, Error> {
    let path = view_index::QUOTA_PATH;
    let quota_rec = resolve_path_to_record_number_io(io, path).map_err(|e| {
        e.context(format!(
            "{path}, which holds the quota usage files are charged to"
        ))
    })?;
    let entry = |io: &mut T, id: u32| {
        view_index::data_io(io, quota_rec, view_index::QUOTA_INDEX, &id.to_le_bytes())
            .map_err(|e| e.context(path))
    };
    // The little-endian field of `n` bytes at `at` of an entry's data.
    let field = |data: &[u8], at: usize, n: usize| -> Result<u64, Error> {
        let bytes = data
            .get(at..at + n)
            .ok_or_else(|| Error::io(format!("{path}: a $Q entry of {} bytes", data.len())))?;
        let mut value = [0u8; 8];
        value[..n].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    };
    let control = entry(io, QUOTA_CONTROL_OWNER)?
        .ok_or_else(|| Error::io(format!("{path}: $Q has no quota control entry")))?;
    let version = field(&control, 0, 4)?;
    if version != u64::from(QUOTA_RECORD_VERSION) {
        return Err(Error::io(format!(
            "{path}: unsupported $Q record version {version}"
        )));
    }
    let control_flags = field(&control, QUOTA_DATA_FLAGS, 4)?;
    if control_flags & u64::from(QUOTA_FLAG_TRACKING_ENABLED) == 0 {
        return Ok(None);
    }
    let enforced = control_flags & u64::from(crate::quota::QUOTA_FLAG_ENFORCEMENT_ENABLED) != 0;
    let mut data = entry(io, owner)?.ok_or_else(|| {
        Error::io(format!(
            "{path}: the file is charged {charge} bytes to owner {owner}, who has no $Q \
             entry; chkdsk rebuilds the quota accounting"
        ))
    })?;
    let version = field(&data, 0, 4)?;
    if version != u64::from(QUOTA_RECORD_VERSION) {
        return Err(Error::io(format!(
            "{path}: unsupported $Q record version {version}"
        )));
    }
    let used = field(&data, QUOTA_DATA_BYTES_USED, 8)?;
    let left = used.checked_sub(charge).ok_or_else(|| {
        Error::io(format!(
            "{path}: owner {owner} is charged {used} bytes in $Q, less than the {charge} bytes \
             the file is charged; chkdsk rebuilds the quota accounting"
        ))
    })?;
    let left = left.checked_add(to).ok_or_else(|| {
        Error::io(format!(
            "{path}: owner {owner} is charged {used} bytes in $Q, too many to add {to} to"
        ))
    })?;
    if enforced && left > used {
        let hard_limit = field(&data, QUOTA_DATA_HARD_LIMIT, 8)?;
        if left > hard_limit {
            return Err(Error::no_space(format!(
                "{path}: owner {owner} would be charged {left} bytes, over its hard limit of \
                 {hard_limit} bytes"
            )));
        }
    }
    let warning_limit = field(&data, QUOTA_DATA_WARNING_LIMIT, 8)?;
    let over_warning = left > warning_limit;
    let exceeded = if over_warning {
        let recorded = field(&data, QUOTA_DATA_EXCEEDED_TIME, 8)?;
        if recorded == 0 {
            crate::record_build::nt_time_now()
        } else {
            recorded
        }
    } else {
        0
    };
    let mut flags = field(&data, QUOTA_DATA_FLAGS, 4)? as u32;
    if over_warning {
        flags |= QUOTA_FLAG_LIMIT_REACHED;
    } else {
        flags &= !QUOTA_FLAG_LIMIT_REACHED;
    }
    data[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    data[QUOTA_DATA_EXCEEDED_TIME..QUOTA_DATA_EXCEEDED_TIME + 8]
        .copy_from_slice(&exceeded.to_le_bytes());
    data[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8].copy_from_slice(&left.to_le_bytes());
    Ok(Some(QuotaRefund {
        quota_rec,
        owner,
        data,
        new_sid: None,
    }))
}

/// What a file or directory created in `parent_path` is charged, and the
/// `$Q` entry that charges it, worked out before anything is written
/// (#848).
///
/// With tracking on, Windows charges a new file its MFT record (measured on
/// `test-disks/windows-interrupted-quota.recovered`). The owner is the
/// parent directory's, standing in for the owner of the new file's security
/// descriptor (#849). `None` when the volume does not track quotas or the
/// parent is charged to owner 0, or has the 48-byte
/// `$STANDARD_INFORMATION`: the new file is then charged to nobody, as
/// before.
fn quota_charge_for_create_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
) -> Result<Option<(QuotaRefund, u64)>, Error> {
    let parent = resolve_path_to_record_number_io(io, parent_path)?;
    let (params, record) = read_mft_record_io(io, parent)?;
    let Some((parent_owner, _)) = quota_charge_of(&record) else {
        return Ok(None);
    };
    let charge = params.file_record_size;
    let path = view_index::QUOTA_PATH;
    let quota_rec = resolve_path_to_record_number_io(io, path).map_err(|e| {
        e.context(format!(
            "{path}, which holds the quota usage files are charged to"
        ))
    })?;
    let control = view_index::data_io(
        io,
        quota_rec,
        view_index::QUOTA_INDEX,
        &QUOTA_CONTROL_OWNER.to_le_bytes(),
    )
    .map_err(|e| e.context(path))?
    .ok_or_else(|| Error::io(format!("{path}: $Q has no quota control entry")))?;
    let field = |data: &[u8], at: usize, n: usize| -> Result<u64, Error> {
        let bytes = data
            .get(at..at + n)
            .ok_or_else(|| Error::io(format!("{path}: a $Q entry of {} bytes", data.len())))?;
        let mut value = [0u8; 8];
        value[..n].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    };
    let version = field(&control, 0, 4)?;
    if version != u64::from(QUOTA_RECORD_VERSION) {
        return Err(Error::io(format!(
            "{path}: unsupported $Q record version {version}"
        )));
    }
    let control_flags = field(&control, QUOTA_DATA_FLAGS, 4)?;
    if control_flags & u64::from(QUOTA_FLAG_TRACKING_ENABLED) == 0 {
        return Ok(None);
    }
    // Windows charges a created file to the owner SID of its descriptor,
    // looked up in `$O` and given a new owner id and `$Q` record when the
    // SID is new to the volume, not copied from the parent's owner id.
    let owner_sid = crate::sds::file_descriptor_io(io, parent_path)
        .ok()
        .and_then(|bytes| {
            crate::security_descriptor::SecurityDescriptor::parse(&bytes)
                .ok()
                .and_then(|sd| sd.owner.map(|sid| sid.as_bytes().to_vec()))
        });
    let Some(owner_sid) = owner_sid else {
        return Ok(quota_move_io(io, parent_owner, 0, charge)?.map(|entry| (entry, charge)));
    };
    for (sid, _) in view_index::keys_io(io, quota_rec, crate::quota::OWNER_INDEX)
        .map_err(|e| e.context(path))?
    {
        if sid == owner_sid {
            let data = view_index::data_io(io, quota_rec, crate::quota::OWNER_INDEX, &sid)
                .map_err(|e| e.context(path))?
                .ok_or_else(|| Error::io(format!("{path}: an $O key with no entry")))?;
            let owner = data
                .get(..4)
                .ok_or_else(|| Error::io(format!("{path}: an $O entry of {} bytes", data.len())))?;
            let owner = u32::from_le_bytes(owner.try_into().expect("four bytes"));
            return Ok(quota_move_io(io, owner, 0, charge)?.map(|entry| (entry, charge)));
        }
    }
    // A new SID gets max non-control owner id + 1, as Windows assigns
    // them in order.
    let mut next = 0x100u32;
    for (key, _) in
        view_index::keys_io(io, quota_rec, view_index::QUOTA_INDEX).map_err(|e| e.context(path))?
    {
        let id: [u8; 4] = key
            .as_slice()
            .try_into()
            .map_err(|_| Error::io(format!("{path}: a $Q key of {} bytes", key.len())))?;
        let id = u32::from_le_bytes(id);
        if id != QUOTA_CONTROL_OWNER && id >= next {
            next = id
                .checked_add(1)
                .ok_or_else(|| Error::io(format!("{path}: no owner id past {id}")))?;
        }
    }
    let owner = next;
    let mut q = control[..0x30].to_vec();
    q[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4].copy_from_slice(&1u32.to_le_bytes());
    q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8].copy_from_slice(&0u64.to_le_bytes());
    // Windows stamps a new owner's $Q entry with when it was added
    // (quota-new-owner.txt of the Windows run: both new owners carry the
    // time the entry was created).
    q[QUOTA_DATA_CHANGE_TIME..QUOTA_DATA_CHANGE_TIME + 8]
        .copy_from_slice(&crate::record_build::nt_time_now().to_le_bytes());
    q[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
    q.extend_from_slice(&owner_sid);
    let o_data = owner.to_le_bytes();
    let key = owner.to_le_bytes();
    view_index::check_put_io(
        io,
        quota_rec,
        crate::quota::OWNER_INDEX,
        &owner_sid,
        &o_data,
    )
    .map_err(|e| e.context(path))?;
    view_index::check_put_io(io, quota_rec, view_index::QUOTA_INDEX, &key, &q)
        .map_err(|e| e.context(path))?;
    let enforced = control_flags & u64::from(crate::quota::QUOTA_FLAG_ENFORCEMENT_ENABLED) != 0;
    if enforced {
        let hard_limit = field(&control, QUOTA_DATA_HARD_LIMIT, 8)?;
        if charge > hard_limit {
            return Err(Error::no_space(format!(
                "{path}: owner {owner} would be charged {charge} bytes, over its hard limit of {hard_limit} bytes"
            )));
        }
    }
    view_index::put_io(
        io,
        quota_rec,
        crate::quota::OWNER_INDEX,
        &owner_sid,
        &o_data,
    )
    .map_err(|e| e.context(path))?;
    if let Err(e) = view_index::put_io(io, quota_rec, view_index::QUOTA_INDEX, &key, &q)
        .map_err(|e| e.context(path.to_string()))
    {
        let _ = view_index::remove_io(io, quota_rec, crate::quota::OWNER_INDEX, &owner_sid);
        return Err(e);
    }
    match quota_move_io(io, owner, 0, charge) {
        Ok(moved) => Ok(moved.map(|mut entry| {
            entry.new_sid = Some(owner_sid.clone());
            (entry, charge)
        })),
        Err(e) => {
            let _ = view_index::remove_io(io, quota_rec, crate::quota::OWNER_INDEX, &owner_sid);
            let _ = view_index::remove_io(io, quota_rec, view_index::QUOTA_INDEX, &key);
            Err(e)
        }
    }
}

/// Remove the new owner mapping [`quota_charge_for_create_io`] wrote when
/// the create it was planned for is refused before anything else changed.
fn abandon_created_quota_io<T: BlockIo + ?Sized>(
    io: &mut T,
    charge: Option<(QuotaRefund, u64)>,
) -> Result<(), Error> {
    let Some((
        QuotaRefund {
            quota_rec,
            owner,
            new_sid: Some(sid),
            ..
        },
        _,
    )) = charge
    else {
        return Ok(());
    };
    let path = view_index::QUOTA_PATH;
    view_index::remove_io(io, quota_rec, view_index::QUOTA_INDEX, &owner.to_le_bytes())
        .map_err(|e| e.context(path))?;
    view_index::remove_io(io, quota_rec, crate::quota::OWNER_INDEX, &sid)
        .map_err(|e| e.context(path))?;
    Ok(())
}

/// A planned move of an existing file's quota charge to the owner SID of
/// its edited descriptor: what [`plan_quota_owner_change_io`] worked out
/// with nothing written.
pub(crate) struct QuotaOwnerChange {
    rec: u64,
    quota_rec: u64,
    old_owner: u32,
    new_owner: u32,
    charged: u64,
    /// The new `$O` and `$Q` entries when the new owner is new to the
    /// volume.
    new_entries: Option<(Vec<u8>, Vec<u8>)>,
}

/// Work out what moving the file at `file_path` to the owner SID
/// `new_owner_sid` costs its old and new owners, before anything is
/// written (#1586, ACCESS-06). A file charged under tracking quotas
/// moves its charge from its old owner's `$Q` entry to its new owner's,
/// creating the new owner's `$O` mapping and `$Q` entry when the SID is
/// new to the volume. An enforced hard limit the new owner would pass
/// refuses with `NoSpace` before the edit writes anything. An old owner
/// with no `$Q` entry, or charged less than the file is, refuses with
/// the accounting error before anything is planned to move, so a refused
/// change leaves the volume unchanged. `None` when
/// the volume does not track quotas, the file is charged to nobody, or
/// the new owner is already the owner.
pub(crate) fn plan_quota_owner_change_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_owner_sid: &[u8],
) -> Result<Option<QuotaOwnerChange>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (params, record) = read_mft_record_io(io, rec)?;
    let Some((old_owner, charged)) = quota_charge_of(&record).filter(|&(o, c)| o != 0 && c != 0)
    else {
        return Ok(None);
    };
    let due = quota_charge_due_io(io, rec, &record, params.file_record_size)?;
    if due != charged {
        return Err(Error::io(format!(
            "record {rec} is charged {charged} bytes in $STANDARD_INFORMATION but its streams \
             cost {due} bytes; the per-file charge drifted and chkdsk rebuilds the quota \
             accounting"
        )));
    }
    let path = view_index::QUOTA_PATH;
    let quota_rec = resolve_path_to_record_number_io(io, path).map_err(|e| {
        e.context(format!(
            "{path}, which holds the quota usage files are charged to"
        ))
    })?;
    let field = |data: &[u8], at: usize, n: usize| -> Result<u64, Error> {
        let bytes = data
            .get(at..at + n)
            .ok_or_else(|| Error::io(format!("{path}: a $Q entry of {} bytes", data.len())))?;
        let mut value = [0u8; 8];
        value[..n].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    };
    let control = view_index::data_io(
        io,
        quota_rec,
        view_index::QUOTA_INDEX,
        &QUOTA_CONTROL_OWNER.to_le_bytes(),
    )
    .map_err(|e| e.context(path))?
    .ok_or_else(|| Error::io(format!("{path}: $Q has no quota control entry")))?;
    let version = field(&control, 0, 4)?;
    if version != u64::from(QUOTA_RECORD_VERSION) {
        return Err(Error::io(format!(
            "{path}: unsupported $Q record version {version}"
        )));
    }
    let control_flags = field(&control, QUOTA_DATA_FLAGS, 4)?;
    if control_flags & u64::from(QUOTA_FLAG_TRACKING_ENABLED) == 0 {
        return Ok(None);
    }
    let old_data = view_index::data_io(
        io,
        quota_rec,
        view_index::QUOTA_INDEX,
        &old_owner.to_le_bytes(),
    )
    .map_err(|e| e.context(path))?
    .ok_or_else(|| {
        Error::io(format!(
            "{path}: the file is charged {charged} bytes to owner {old_owner}, who has no \
                     $Q entry; chkdsk rebuilds the quota accounting"
        ))
    })?;
    let version = field(&old_data, 0, 4)?;
    if version != u64::from(QUOTA_RECORD_VERSION) {
        return Err(Error::io(format!(
            "{path}: unsupported $Q record version {version}"
        )));
    }
    let used = field(&old_data, QUOTA_DATA_BYTES_USED, 8)?;
    if used < charged {
        return Err(Error::io(format!(
            "{path}: owner {old_owner} is charged {used} bytes in $Q, less than the {charged} \
             bytes the file is charged; chkdsk rebuilds the quota accounting"
        )));
    }
    let enforced = control_flags & u64::from(crate::quota::QUOTA_FLAG_ENFORCEMENT_ENABLED) != 0;
    let mut new_entries = None;
    let mut new_owner = None;
    for (sid, _) in view_index::keys_io(io, quota_rec, crate::quota::OWNER_INDEX)
        .map_err(|e| e.context(path))?
    {
        if sid == new_owner_sid {
            let data = view_index::data_io(io, quota_rec, crate::quota::OWNER_INDEX, &sid)
                .map_err(|e| e.context(path))?
                .ok_or_else(|| Error::io(format!("{path}: an $O key with no entry")))?;
            let id = data
                .get(..4)
                .ok_or_else(|| Error::io(format!("{path}: an $O entry of {} bytes", data.len())))?;
            new_owner = Some(u32::from_le_bytes(id.try_into().expect("four bytes")));
            break;
        }
    }
    let new_owner = if let Some(owner) = new_owner {
        if owner == old_owner {
            return Ok(None);
        }
        let data =
            view_index::data_io(io, quota_rec, view_index::QUOTA_INDEX, &owner.to_le_bytes())
                .map_err(|e| e.context(path))?
                .ok_or_else(|| Error::io(format!("{path}: owner {owner} has no $Q entry")))?;
        let version = field(&data, 0, 4)?;
        if version != u64::from(QUOTA_RECORD_VERSION) {
            return Err(Error::io(format!(
                "{path}: unsupported $Q record version {version}"
            )));
        }
        if enforced {
            let used = field(&data, QUOTA_DATA_BYTES_USED, 8)?;
            let hard = field(&data, QUOTA_DATA_HARD_LIMIT, 8)?;
            let left = used
                .checked_add(charged)
                .ok_or_else(|| Error::io(format!("{path}: owner {owner}'s usage overflows")))?;
            if left > hard {
                return Err(Error::no_space(format!(
                    "{path}: owner {owner} would be charged {left} bytes, over its hard limit of {hard} bytes"
                )));
            }
        }
        owner
    } else {
        let mut next = 0x100u32;
        for (key, _) in view_index::keys_io(io, quota_rec, view_index::QUOTA_INDEX)
            .map_err(|e| e.context(path))?
        {
            let id: [u8; 4] = key
                .as_slice()
                .try_into()
                .map_err(|_| Error::io(format!("{path}: a $Q key of {} bytes", key.len())))?;
            let id = u32::from_le_bytes(id);
            if id != QUOTA_CONTROL_OWNER && id >= next {
                next = id
                    .checked_add(1)
                    .ok_or_else(|| Error::io(format!("{path}: no owner id past {id}")))?;
            }
        }
        let owner = next;
        let mut q = control[..0x30].to_vec();
        q[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4].copy_from_slice(&1u32.to_le_bytes());
        q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8].copy_from_slice(&0u64.to_le_bytes());
        // Windows stamps a new owner's $Q entry with when it was added
        // (quota-new-owner.txt of the Windows run: both new owners carry the
        // time the entry was created).
        q[QUOTA_DATA_CHANGE_TIME..QUOTA_DATA_CHANGE_TIME + 8]
            .copy_from_slice(&crate::record_build::nt_time_now().to_le_bytes());
        q[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
        q.extend_from_slice(new_owner_sid);
        let o_data = owner.to_le_bytes();
        let key = owner.to_le_bytes();
        view_index::check_put_io(
            io,
            quota_rec,
            crate::quota::OWNER_INDEX,
            new_owner_sid,
            &o_data,
        )
        .map_err(|e| e.context(path))?;
        view_index::check_put_io(io, quota_rec, view_index::QUOTA_INDEX, &key, &q)
            .map_err(|e| e.context(path))?;
        if enforced {
            let hard = field(&control, QUOTA_DATA_HARD_LIMIT, 8)?;
            if charged > hard {
                return Err(Error::no_space(format!(
                    "{path}: owner {owner} would be charged {charged} bytes, over its hard limit of {hard} bytes"
                )));
            }
        }
        new_entries = Some((o_data.to_vec(), q));
        owner
    };
    Ok(Some(QuotaOwnerChange {
        rec,
        quota_rec,
        old_owner,
        new_owner,
        charged,
        new_entries,
    }))
}

/// Apply the owner change [`plan_quota_owner_change_io`] worked out: add a
/// new owner's `$O` and `$Q` entries, move the file's charge in `$Q` from
/// its old owner to its new owner, and write the new owner id into the
/// file's `$STANDARD_INFORMATION`.
pub(crate) fn apply_quota_owner_change_io<T: BlockIo + ?Sized>(
    io: &mut T,
    change: QuotaOwnerChange,
    new_owner_sid: &[u8],
) -> Result<(), Error> {
    let path = view_index::QUOTA_PATH;
    let QuotaOwnerChange {
        rec,
        quota_rec,
        old_owner,
        new_owner,
        charged,
        new_entries,
    } = change;
    if let Some((o_data, q)) = new_entries {
        let key = new_owner.to_le_bytes();
        view_index::put_io(
            io,
            quota_rec,
            crate::quota::OWNER_INDEX,
            new_owner_sid,
            &o_data,
        )
        .map_err(|e| e.context(path))?;
        if let Err(e) = view_index::put_io(io, quota_rec, view_index::QUOTA_INDEX, &key, &q)
            .map_err(|e| e.context(path.to_string()))
        {
            let _ = view_index::remove_io(io, quota_rec, crate::quota::OWNER_INDEX, new_owner_sid);
            return Err(e);
        }
    }
    let moved = quota_move_io(io, new_owner, 0, charged)?;
    give_back_quota_io(io, moved)?;
    let moved = quota_move_io(io, old_owner, charged, 0)?;
    give_back_quota_io(io, moved)?;
    update_mft_record_io(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or_else(|| Error::io("no $STANDARD_INFORMATION to charge"))?;
        let start = attr_io::resident_value_start(&loc)
            .filter(|_| loc.resident_value_length.unwrap_or(0) as usize >= SI_QUOTA + 8)
            .ok_or_else(|| Error::io("a $STANDARD_INFORMATION with no quota fields"))?;
        record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4]
            .copy_from_slice(&new_owner.to_le_bytes());
        Ok(())
    })
}

/// Charge the record `rec` just created what
/// [`quota_charge_for_create_io`] worked out, and write its owner's `$Q`
/// entry.
fn charge_created_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    charge: Option<(QuotaRefund, u64)>,
) -> Result<(), Error> {
    let Some((entry, charged)) = charge else {
        return Ok(());
    };
    let owner = entry.owner;
    update_mft_record_io(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or_else(|| Error::io("no $STANDARD_INFORMATION to charge"))?;
        let start = attr_io::resident_value_start(&loc)
            .filter(|_| loc.resident_value_length.unwrap_or(0) as usize >= SI_QUOTA + 8)
            .ok_or_else(|| Error::io("a $STANDARD_INFORMATION with no quota fields"))?;
        record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4].copy_from_slice(&owner.to_le_bytes());
        record[start + SI_QUOTA..start + SI_QUOTA + 8].copy_from_slice(&charged.to_le_bytes());
        Ok(())
    })?;
    give_back_quota_io(io, Some(entry))
}

/// Write the `$Q` entry [`quota_refund_io`] worked out, in the root or the
/// INDX block that holds it.
fn give_back_quota_io<T: BlockIo + ?Sized>(
    io: &mut T,
    refund: Option<QuotaRefund>,
) -> Result<(), Error> {
    let Some(QuotaRefund {
        quota_rec,
        owner,
        data,
        ..
    }) = refund
    else {
        return Ok(());
    };
    view_index::put_io(
        io,
        quota_rec,
        view_index::QUOTA_INDEX,
        &owner.to_le_bytes(),
        &data,
    )
    .map_err(|e| e.context(view_index::QUOTA_PATH))
}

/// Take the entry for `key` out of the `$Extend` view index `index` of the
/// record at `path`, in its root or in an INDX block (#571).
fn remove_view_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    path: &str,
    index: &str,
    key: &[u8],
) -> Result<bool, Error> {
    let rec = resolve_path_to_record_number_io(io, path)
        .map_err(|e| e.context(format!("{path}, the index this attribute is entered in")))?;
    view_index::remove_io(io, rec, index, key).map_err(|e| e.context(path.to_string()))
}

/// Remove the `$REPARSE_POINT` attribute and clear the
/// `FILE_ATTRIBUTE_REPARSE_POINT` flag.
pub fn remove_reparse_point(image: &Path, file_path: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    remove_reparse_point_io(&mut io, file_path)
}

pub fn remove_reparse_point_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("remove_reparse_point {file_path}"))?;
    remove_reparse_point_record_io(io, rec)?;
    refresh_directory_entry_reparse_io(io, rec, None)
}

/// Every `$I30` entry of the file at `rec` duplicates its reparse state:
/// `FILE_ATTRIBUTE_REPARSE_POINT` in the key's file attributes, and the
/// tag in the word after them, which otherwise holds the packed EA size.
/// Windows lists a directory from these entries, so an entry without them
/// shows a symlink as a plain file, and opening that file follows the link
/// (#1357). `tag` is the file's tag, or `None` once its reparse point is
/// gone. Each name is refreshed, since the change is made through none of
/// them. tests/readlink_windows_oracle.rs compares the result with the
/// entries Windows writes for its own symlinks.
fn refresh_directory_entry_reparse_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    tag: Option<u32>,
) -> Result<(), Error> {
    let (_, record) = read_mft_record_io(io, rec)?;
    let word = match tag {
        Some(tag) => tag,
        None => packed_ea_size_io(io, rec)?,
    };
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    for name in file_names_io(io, rec, &record)? {
        let parent = name.parent_reference & 0x0000_FFFF_FFFF_FFFF;
        let patch = |node: &mut [u8], entry: &index_io::IndexEntryLocation| {
            index_io::set_index_entry_reparse(node, entry, tag.is_some(), word)
        };
        patch_directory_entry_io(io, parent, rec, &name.name, &upcase, patch).map_err(|e| {
            e.map_message(|m| {
                format!(
                    "the reparse point was written, but refreshing the directory entry '{}' \
                     in record {parent} failed: {m}",
                    name.name
                )
            })
        })?;
    }
    Ok(())
}

/// The packed EA size `$EA_INFORMATION` gives, in whichever record of the
/// file holds it, or 0 when the file has none.
fn packed_ea_size_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<u32, Error> {
    let kind = AttrType::ExtendedAttributeInformation;
    let value = crate::read::read_attribute_value_if_present(io, rec, kind, None)?;
    Ok(match value.as_deref() {
        Some([low, high, ..]) => u32::from(u16::from_le_bytes([*low, *high])),
        _ => 0,
    })
}

/// Apply `patch` to `parent`'s `$I30` entry for `name`, in `$INDEX_ROOT` or
/// whichever INDX block holds it, when that entry points at `rec`. `patch`
/// says whether it changed anything, and only a changed node is written.
fn patch_directory_entry_io<T, F>(
    io: &mut T,
    parent: u64,
    rec: u64,
    name: &str,
    upcase: &crate::upcase::UpcaseTable,
    patch: F,
) -> Result<(), Error>
where
    T: BlockIo + ?Sized,
    F: Fn(&mut [u8], &index_io::IndexEntryLocation) -> Result<bool, Error>,
{
    let (_, mut node) = read_mft_record_io(io, parent)?;
    let Some(flags) = index_io::index_root_flags(&node) else {
        return Ok(());
    };
    if let Some(entry) = index_io::find_index_entry(&node, name, Some(upcase))? {
        if entry.file_record_number != rec || !patch(&mut node, &entry)? {
            return Ok(());
        }
        return update_mft_record_io(io, parent, |record| {
            let entry = index_io::find_index_entry(record, name, Some(upcase))?
                .ok_or_else(|| Error::io("race: $INDEX_ROOT entry vanished"))?;
            patch(record, &entry).map(|_| ())
        });
    }
    if flags & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(());
    }
    let ia = idx_block::load_for_directory_io(io, parent)?;
    for vcn in ia.tree_block_vcns(io)? {
        let mut block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        if let Some(entry) = index_io::find_entry_in_indx_block(&block, name, Some(upcase))? {
            if entry.file_record_number != rec || !patch(&mut block, &entry)? {
                return Ok(());
            }
            return idx_block::update_indx_block_io(io, &ia, vcn, |block| {
                let entry = index_io::find_entry_in_indx_block(block, name, Some(upcase))?
                    .ok_or_else(|| Error::io("race: INDX entry vanished"))?;
                patch(block, &entry).map(|_| ())
            });
        }
    }
    Ok(())
}

/// The record half of [`remove_reparse_point_io`].
fn remove_reparse_point_record_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<(), Error> {
    let (_, before) = read_mft_record_io(io, rec)?;
    let file_ref = file_reference_of(rec, &before);
    if attr_io::find_attribute(&before, AttrType::AttributeList, None).is_some() {
        return remove_listed_reparse_point_io(io, rec, file_ref);
    }
    let tag = reparse_tag_of(&before).ok_or_else(|| Error::io("no $REPARSE_POINT to remove"))?;
    let key = view_index::reparse_key(tag, file_ref);
    let clear = |record: &mut [u8]| -> Result<(), Error> {
        let loc = attr_io::find_attribute(record, AttrType::ReparsePoint, None)
            .ok_or_else(|| Error::io("no $REPARSE_POINT to remove"))?;
        remove_attribute_at(record, loc.attr_offset, loc.attr_length)?;

        set_si_file_attributes_bit(record, FILE_ATTRIBUTE_REPARSE_POINT, false)?;
        Ok(())
    };
    clear(&mut before.clone())?;
    // Its entry leaves $Extend\$Reparse:$R with it (#478), from the root or
    // an INDX block (#571).
    remove_view_entry_io(
        io,
        view_index::REPARSE_PATH,
        view_index::REPARSE_INDEX,
        &key,
    )?;
    if let Err(e) = update_mft_record_io(io, rec, clear) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::REPARSE_PATH,
                view_index::REPARSE_INDEX,
                None,
                Some((&key, &[])),
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $Reparse:$R back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// Decoded `$REPARSE_POINT` attribute: the 32-bit reparse tag plus the
/// raw tag-specific data bytes (the on-disk `DataBuffer` field — *not*
/// including the 8-byte REPARSE_DATA_BUFFER header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReparsePoint {
    pub reparse_tag: u32,
    pub data: Vec<u8>,
}

/// Read a file's `$REPARSE_POINT` attribute and return the tag plus the
/// tag-specific data bytes. Unlike [`fs_ntfs_readlink`] which only
/// handles symlinks / mount points, this returns the raw payload for
/// any reparse type (including third-party tags like dedup, HSM, etc.).
///
/// Resident-only: this crate writes reparse points resident; reading
/// non-resident on-disk reparse data would require run-list decoding
/// and is not yet supported.
pub fn read_reparse_point(image: &Path, file_path: &str) -> Result<Option<ReparsePoint>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_reparse_point_io(&mut io, file_path)
}

pub fn read_reparse_point_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<ReparsePoint>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, base) = read_mft_record_io(io, rec)?;
    // A file with an $ATTRIBUTE_LIST may keep its $REPARSE_POINT in an
    // extension record, so it is found through the list (#812).
    if attr_io::find_attribute(&base, AttrType::AttributeList, None).is_some() {
        let file = crate::attr_list::ListedFile::open(io, rec)?;
        return match file.find(AttrType::ReparsePoint, "")? {
            Some(found) => {
                let attr = file.attribute_bytes(&found);
                // `attribute_bytes` starts at the attribute, so `found.loc`
                // is rebased onto it.
                let mut loc = found.loc;
                loc.attr_offset = 0;
                decode_reparse_point(attr, &loc).map(Some)
            }
            None => Ok(None),
        };
    }
    let Some(loc) = attr_io::find_attribute(&base, AttrType::ReparsePoint, None) else {
        return Ok(None);
    };
    decode_reparse_point(&base, &loc).map(Some)
}

/// The tag and tag-specific data of the resident `$REPARSE_POINT` that
/// `loc` locates in `record`.
fn decode_reparse_point(record: &[u8], loc: &attr_io::AttrLocation) -> Result<ReparsePoint, Error> {
    if !loc.is_resident {
        return Err(Error::io(
            "$REPARSE_POINT is non-resident (not yet supported)",
        ));
    }
    let val_off = loc.attr_offset
        + loc
            .resident_value_offset
            .ok_or(Error::io("$REPARSE_POINT has no value_offset"))? as usize;
    let val_len = loc.resident_value_length.unwrap_or(0) as usize;
    // REPARSE_DATA_BUFFER (MS-FSCC §2.1.2): u32 ReparseTag, u16 ReparseDataLength,
    // u16 Reserved, then `ReparseDataLength` bytes of tag-specific data.
    if val_len < 8 {
        return Err(Error::io(format!(
            "$REPARSE_POINT value too short: {val_len} bytes"
        )));
    }
    if val_off
        .checked_add(val_len)
        .is_none_or(|end| end > record.len())
    {
        return Err(Error::io(format!(
            "$REPARSE_POINT value range out of record: val_off={val_off}, val_len={val_len}, record_len={}",
            record.len()
        )));
    }
    let buf = &record[val_off..val_off + val_len];
    let reparse_tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let data_len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let data_start = 8usize;
    if data_start + data_len > val_len {
        return Err(Error::io(format!(
            "$REPARSE_POINT data_length ({data_len}) runs past attribute value ({val_len})"
        )));
    }
    let data = buf[data_start..data_start + data_len].to_vec();
    Ok(ReparsePoint { reparse_tag, data })
}

/// The substitute name, print name and relative flag a symlink to
/// `target` is written with, in Windows path syntax (#505).
///
/// The target used to be stored verbatim: `/` separators, and a POSIX
/// absolute target with the relative flag clear, which neither Windows nor
/// ntfs-3g can resolve. Windows decides from the target's form, and so
/// does this, whatever `relative` says:
///
/// * a drive path `X:\…` is absolute, `\??\X:\…` in the substitute name
///   and `X:\…` in the print name; an NT path `\??\…` is kept as it is,
///   and a UNC path `\\server\share` becomes `\??\UNC\server\share`;
/// * anything else is relative to the link's directory;
/// * a POSIX absolute target `/d/small` names no drive, and is written as
///   Windows writes a rooted path without one: `\d\small`, relative, from
///   the root of the link's own volume.
///
/// `/` becomes `\` throughout.
fn symlink_names(target: &str, _relative: bool) -> Result<(String, String, bool), Error> {
    if target.is_empty() {
        return Err(Error::invalid("a symlink target must not be empty"));
    }
    let t = target.replace('/', "\\");
    if let Some(rest) = t.strip_prefix(r"\??\") {
        let print = match rest.strip_prefix(r"UNC\") {
            Some(unc) => format!(r"\\{unc}"),
            None => rest.to_string(),
        };
        return Ok((t.clone(), print, false));
    }
    let b = t.as_bytes();
    if b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b.get(2).is_none_or(|&c| c == b'\\')
    {
        return Ok((format!(r"\??\{t}"), t, false));
    }
    if let Some(unc) = t.strip_prefix(r"\\") {
        return Ok((format!(r"\??\UNC\{unc}"), t, false));
    }
    Ok((t.clone(), t, true))
}

/// Convenience: create a symbolic link at `parent/basename` pointing
/// to `target`.
pub fn create_symlink(
    image: &Path,
    parent_path: &str,
    basename: &str,
    target: &str,
    relative: bool,
) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    create_symlink_io(&mut io, parent_path, basename, target, relative)
}

pub fn create_symlink_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    target: &str,
    relative: bool,
) -> Result<u64, Error> {
    let (substitute, print, relative) = symlink_names(target, relative)?;
    let rec = create_file_io(io, parent_path, basename)?;
    let data = crate::record_build::build_symlink_reparse_data(&substitute, Some(&print), relative);
    let child_path = if parent_path == "/" {
        format!("/{basename}")
    } else {
        format!("{parent_path}/{basename}")
    };
    if let Err(e) = write_reparse_point_io(
        io,
        &child_path,
        crate::record_build::reparse_tag::SYMLINK,
        &data,
    ) {
        let _ = unlink_io(io, &child_path);
        return Err(e.context("write_reparse_point"));
    }
    Ok(rec)
}

/// Create a WSL special file at `parent_path/basename`: a FIFO, socket,
/// character device or block device, carrying its WSL reparse tag, explicit
/// `$LXMOD` and, for a device, `$LXDEV` (#1196).
///
/// `mode` either names permission bits alone, which take the kind's type
/// bits, or names the same type bits. `major` and `minor` are stored in
/// `$LXDEV` only for a character or block device.
pub fn create_special(
    image: &Path,
    parent_path: &str,
    basename: &str,
    kind: crate::unix_metadata::SpecialKind,
    major: u32,
    minor: u32,
    mode: u32,
) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    create_special_io(&mut io, parent_path, basename, kind, major, minor, mode)
}

pub fn create_special_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_path: &str,
    basename: &str,
    kind: crate::unix_metadata::SpecialKind,
    major: u32,
    minor: u32,
    mode: u32,
) -> Result<u64, Error> {
    let mode = crate::unix_metadata::checked_special_mode(mode, kind)?;
    let rec = create_file_mode_io(
        io,
        parent_path,
        basename,
        mode & crate::unix_metadata::PERMISSION_BITS,
    )?;
    let child_path = if parent_path == "/" {
        format!("/{basename}")
    } else {
        format!("{parent_path}/{basename}")
    };
    let write_metadata = |io: &mut T| -> Result<(), Error> {
        write_reparse_point_io(io, &child_path, kind.reparse_tag(), &[])?;
        change_eas_io(io, rec, |eas| {
            crate::unix_metadata::apply(
                &crate::unix_metadata::UnixMetadata {
                    uid: None,
                    gid: None,
                    mode: Some(mode),
                },
                eas,
            );
            if kind.has_device() {
                crate::ea_io::upsert(
                    eas,
                    crate::ea_io::Ea {
                        flags: 0,
                        name: crate::unix_metadata::LXDEV.to_vec(),
                        value: crate::unix_metadata::encode_lxdev(major, minor)?.to_vec(),
                    },
                );
            }
            Ok(())
        })
    };
    if let Err(e) = write_metadata(io) {
        let _ = unlink_io(io, &child_path);
        return Err(e.context(format!("create_special {}", kind.name())));
    }
    Ok(rec)
}

/// Describe every attribute in a file's MFT record. Returns a
/// list of [`crate::attr_io::AttrDescription`] — type code + decoded
/// name + dimensions, suitable for human inspection / diagnostics
/// (e.g. matching what reference volumes ship vs. what our mkfs
/// emits when investigating chkdsk disagreements).
///
/// Does NOT follow `$ATTRIBUTE_LIST` extension records — callers
/// interested in the full attribute set of a multi-record file must
/// chase those references explicitly. For files that fit in a single
/// MFT record (the common case in this crate today), this returns
/// the complete picture.
pub fn read_attributes(
    image: &Path,
    file_path: &str,
) -> Result<Vec<crate::attr_io::AttrDescription>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_attributes_io(&mut io, file_path)
}

pub fn read_attributes_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<crate::attr_io::AttrDescription>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    Ok(crate::attr_io::describe_attributes(&record))
}

/// One entry returned by [`read_file_names`] — a single `$FILE_NAME`
/// attribute on a file's MFT record. NTFS files often carry multiple
/// `$FILE_NAME` attributes — one per namespace (POSIX / WIN32 / DOS /
/// WIN32_AND_DOS) — when the long Win32 name doesn't fit DOS 8.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNameRecord {
    /// `$FILE_NAME.namespace` byte at value +0x41 (Linux-NTFS documentation;
    /// Microsoft's FILE_NAME devnote names the byte and its NTFS and DOS bits):
    /// `0 = POSIX`, `1 = WIN32`, `2 = DOS`, `3 = WIN32_AND_DOS`.
    pub namespace: u8,
    /// The decoded UTF-16 name (lossy on invalid surrogates).
    pub name: String,
    /// `$FILE_NAME.parent_directory_reference` (low 48 bits = MFT
    /// record number, high 16 = sequence). The caller can decode via
    /// `(parent_ref & 0xFFFF_FFFF_FFFF) as u64` to get the parent
    /// record number.
    pub parent_reference: u64,
    /// `$FILE_NAME.file_attributes` (the denormalised copy of the
    /// SI bits — useful for spotting per-file flags like
    /// `FILE_ATTRIBUTE_DIRECTORY` (0x10000000) without re-reading SI).
    pub file_attributes: u32,
}

/// List every `$FILE_NAME` attribute on a file's MFT record. Returns
/// one entry per attribute, in record order — so a file with separate
/// WIN32 + DOS names ships two entries, while a single WIN32_AND_DOS
/// name ships one.
///
/// Useful for diagnostic tooling (e.g. confirming that a runtime
/// `create_file` emitted the right namespace for a long name), for
/// the case-sensitive-dir investigation, and for visualising how
/// `$FILE_NAME` entries differ between system records (where mkfs
/// uses skeleton streams) and user records.
pub fn read_file_names(image: &Path, file_path: &str) -> Result<Vec<FileNameRecord>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_file_names_io(&mut io, file_path)
}

pub fn read_file_names_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<FileNameRecord>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    file_names_io(io, rec, &record)
}

/// Every `$FILE_NAME` of the file `rec`, whose base record is `record`:
/// those in it and, through its `$ATTRIBUTE_LIST`, those in extension
/// records (#1491).
fn file_names_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
) -> Result<Vec<FileNameRecord>, Error> {
    if attr_io::find_attribute(record, AttrType::AttributeList, None).is_some() {
        crate::attr_list::ListedFile::open(io, rec)?.file_names()
    } else {
        file_names_in_record(record)
    }
}

/// Every `$FILE_NAME` attribute in `record`, in record order; see
/// [`read_file_names_io`].
pub(crate) fn file_names_in_record(record: &[u8]) -> Result<Vec<FileNameRecord>, Error> {
    let mut out = Vec::new();
    for loc in attr_io::iter_attributes(record) {
        if loc.type_code != AttrType::FileName as u32 {
            continue;
        }
        if !loc.is_resident {
            // $FILE_NAME is always resident (Linux-NTFS documentation); a
            // non-resident one would itself be a corruption we don't
            // want to silently elide. Skip it but flag in the error
            // string of the next caller if surprising. For now: skip.
            continue;
        }
        let val_off = loc.attr_offset
            + loc
                .resident_value_offset
                .ok_or(Error::io("$FILE_NAME no value_offset"))? as usize;
        let val_len = loc.resident_value_length.unwrap_or(0) as usize;
        // $FILE_NAME value layout (Linux-NTFS documentation):
        //   +0x00 parent_directory_reference (u64)
        //   +0x08..+0x40 timestamps + sizes + attributes
        //   +0x40 name_length (u8, UTF-16 code units)
        //   +0x41 namespace (u8)
        //   +0x42..+0x42+2*name_length name bytes
        if val_len < 0x42 {
            continue;
        }
        let v = val_off;
        if v + val_len > record.len() {
            continue;
        }
        let parent_reference = u64::from_le_bytes([
            record[v],
            record[v + 1],
            record[v + 2],
            record[v + 3],
            record[v + 4],
            record[v + 5],
            record[v + 6],
            record[v + 7],
        ]);
        let file_attributes = u32::from_le_bytes([
            record[v + 0x38],
            record[v + 0x39],
            record[v + 0x3A],
            record[v + 0x3B],
        ]);
        let name_length = record[v + 0x40] as usize;
        let namespace = record[v + 0x41];
        let name_bytes_end = v + 0x42 + name_length * 2;
        if name_bytes_end > v + val_len {
            continue;
        }
        let utf16: Vec<u16> = record[v + 0x42..name_bytes_end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&utf16);
        out.push(FileNameRecord {
            namespace,
            name,
            parent_reference,
            file_attributes,
        });
    }
    Ok(out)
}

/// Advance a file's or directory's last-write and change times to now, as
/// Windows does when its data or its entries change (#493).
///
/// No write path touched `$STANDARD_INFORMATION`'s times, so a file this
/// crate rewrote, or a directory it created a file in, kept the times it
/// had: backup tools, `rsync`, `make`, sync clients and Explorer's "date
/// modified" all took it as unchanged. Every path-based write that changes
/// a file's data stamps the file, and every one that adds, removes or
/// renames an entry stamps the directory. The `*_by_record_number_io`
/// primitives leave the times to the host, which sets its own, as they
/// leave the directory entry's copy of the size (#506).
fn stamp_written_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<(), Error> {
    let now = crate::record_build::nt_time_now();
    set_times_by_record_number_io(
        io,
        rec,
        FileTimes {
            modification: Some(now),
            mft_record_modification: Some(now),
            ..FileTimes::default()
        },
    )
}

/// Advance only a file's change time: its record changed -- a new name, a
/// new link -- and its data did not.
fn stamp_changed_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<(), Error> {
    set_times_by_record_number_io(
        io,
        rec,
        FileTimes {
            mft_record_modification: Some(crate::record_build::nt_time_now()),
            ..FileTimes::default()
        },
    )
}

/// The end of a path-based write to a file's data: its times advance and
/// its directory entries carry its new size.
fn finish_data_write_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<(), Error> {
    stamp_written_io(io, rec)?;
    refresh_directory_entry_sizes_io(io, rec)?;
    recharge_quota_io(io, rec)
}

/// What Windows charges a file on a volume tracking quotas: its MFT record,
/// another record-sized charge for each named `$DATA` stream (even resident
/// or empty), and each non-resident stream's allocated size, read from its
/// first extent. Measured with 1024- and 4096-byte Windows file records;
/// see `docs/quota-charge-findings.md` and
/// `test-disks/windows-interrupted-quota.recovered`.
pub(crate) fn quota_charge_due(record: &[u8], record_size: u64) -> u64 {
    let field = |at: usize| {
        record
            .get(at..at + 8)
            .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    record_size
        + attr_io::iter_attributes(record)
            .filter(|attribute| attribute.type_code == AttrType::Data as u32)
            .filter(|attribute| {
                attribute.is_resident || field(attribute.attr_offset + NR_LOWEST_VCN) == 0
            })
            .map(|attribute| {
                let stream_record = if attribute.name_length == 0 {
                    0
                } else {
                    record_size
                };
                let allocation = if attribute.is_resident {
                    0
                } else {
                    field(attribute.attr_offset + NR_ALLOCATED_SIZE)
                };
                stream_record + allocation
            })
            .sum::<u64>()
}

/// [`quota_charge_due`] for the file at `rec`, whose base record is
/// `record`, reading each `$DATA` stream's first extent wherever its
/// `$ATTRIBUTE_LIST` says it sits (#1092): the base record is charged, and
/// every stream's allocation, whichever record holds it. Extension records
/// are not charged themselves; what Windows charges for them is not
/// measured yet (#1093).
pub(crate) fn quota_charge_due_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    record_size: u64,
) -> Result<u64, Error> {
    let mut due = quota_charge_due(record, record_size);
    if attr_io::find_attribute(record, AttrType::AttributeList, None).is_none() {
        return Ok(due);
    }
    let list = crate::read::read_attribute_value(io, rec, AttrType::AttributeList, None)?;
    let mut holders: Vec<u64> = crate::read::parse_attribute_list(&list)?
        .into_iter()
        .filter(|e| e.type_code == AttrType::Data as u32 && e.starting_vcn == 0)
        .map(|e| e.record_number)
        .filter(|&n| n != rec)
        .collect();
    holders.sort_unstable();
    holders.dedup();
    for n in holders {
        let (_, extension) = read_mft_record_io(io, n)?;
        due += quota_charge_due(&extension, record_size) - record_size;
    }
    Ok(due)
}

/// In a non-resident attribute's header: the first VCN its extent maps,
/// and, in the first extent, the stream's allocated size.
const NR_LOWEST_VCN: usize = 0x10;
const NR_ALLOCATED_SIZE: usize = 0x28;

/// Charge the file at `rec` what its allocation now costs, and move its
/// owner's usage in `$Extend\$Quota:$Q` by the difference, as Windows does
/// when a write changes a file's allocation (#675).
///
/// Nothing changes on a volume not tracking quotas, for a file charged to
/// owner 0 or charged nothing, or for one whose charge already matches. A
/// file with an `$ATTRIBUTE_LIST` is charged through it, by
/// [`quota_charge_due_io`].
fn recharge_quota_io<T: BlockIo + ?Sized>(io: &mut T, rec: u64) -> Result<(), Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    let Some((owner, charged)) = quota_charge_of(&record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let due = quota_charge_due_io(io, rec, &record, params.file_record_size)?;
    if due == charged {
        return Ok(());
    }
    let Some(moved) = quota_move_io(io, owner, charged, due)? else {
        return Ok(());
    };
    give_back_quota_io(io, Some(moved))?;
    update_mft_record_io(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or_else(|| Error::io("no $STANDARD_INFORMATION to charge"))?;
        let start = attr_io::resident_value_start(&loc)
            .ok_or_else(|| Error::io("a non-resident $STANDARD_INFORMATION"))?;
        record[start + SI_QUOTA..start + SI_QUOTA + 8].copy_from_slice(&due.to_le_bytes());
        Ok(())
    })
}

/// Refuse a write to the file at `rec` whose recharge could not succeed,
/// before any of its data lands (#1081): its owner has no `$Q` entry, or is
/// charged less than the file is. Worked out with nothing written, so the
/// refused write leaves the file and `$Q` as they were; checked after the
/// data write, the error would come with the file already changed.
///
/// Passes whatever [`recharge_quota_io`] leaves alone: a volume not
/// tracking quotas, and a file charged to owner 0 or charged nothing.
fn check_quota_recharge_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    new_unnamed_size: Option<u64>,
) -> Result<(), Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    let Some((owner, charged)) = quota_charge_of(&record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let due = match new_unnamed_size {
        Some(new_size) => quota_charge_due_after_unnamed_size_io(
            io,
            rec,
            &record,
            params.file_record_size,
            params.cluster_size,
            new_size,
        )?,
        None => quota_charge_due_io(io, rec, &record, params.file_record_size)?,
    };
    check_quota_recharge_due(io, owner, charged, due)
}

/// Refuse writing the sparse `$DATA` stream of the file at `rec`, whose
/// unnamed stream is resident, with `allocated` bytes of full VCN span, when
/// the charge it would incur cannot be moved in `$Q`; the sparse writer
/// allocates whole sparse units, so the charge follows that span, not the
/// data's length. Worked out with nothing written, so the refused write
/// leaves the file and `$Q` as they were.
fn check_sparse_quota_recharge_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    record_size: u64,
    allocated: u64,
) -> Result<(), Error> {
    let Some((owner, charged)) = quota_charge_of(record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let due = quota_charge_due_io(io, rec, record, record_size)?
        .checked_add(allocated)
        .ok_or_else(|| Error::io("quota: sparse allocation overflows"))?;
    check_quota_recharge_due(io, owner, charged, due)
}

/// Refuse moving `owner` from `charged` to `due` bytes when `$Q` will not
/// take it; see [`quota_move_io`].
fn check_quota_recharge_due<T: BlockIo + ?Sized>(
    io: &mut T,
    owner: u32,
    charged: u64,
    due: u64,
) -> Result<(), Error> {
    if due == charged {
        return Ok(());
    }
    quota_move_io(io, owner, charged, due)
        .map(|_| ())
        .map_err(|e| e.context("write refused before any data was written"))
}

/// What a named `$DATA` stream costs its file's charge: its record-sized
/// amount, plus its allocation when non-resident.
struct NamedStreamCharge {
    exists: bool,
    nonresident: bool,
    allocated: u64,
}

/// The charge state of the stream `stream_name` on the file whose base
/// record is `rec`, read wherever the record or its `$ATTRIBUTE_LIST`
/// keeps it, with nothing written.
fn named_stream_charge_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    stream_name: &str,
) -> Result<NamedStreamCharge, Error> {
    if attr_io::find_attribute(record, AttrType::AttributeList, None).is_some() {
        let file = crate::attr_list::ListedFile::open(io, rec)?;
        let extents = file.extents(AttrType::Data, stream_name)?;
        let Some(found) = extents.first() else {
            return Ok(NamedStreamCharge {
                exists: false,
                nonresident: false,
                allocated: 0,
            });
        };
        if found.loc.is_resident {
            return Ok(NamedStreamCharge {
                exists: true,
                nonresident: false,
                allocated: 0,
            });
        }
        let attr = file.attribute_bytes(found);
        let allocated = attr
            .get(NR_ALLOCATED_SIZE..NR_ALLOCATED_SIZE + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or_else(|| Error::io("quota: non-resident named $DATA header is short"))?;
        return Ok(NamedStreamCharge {
            exists: true,
            nonresident: true,
            allocated,
        });
    }
    let Some(loc) = attr_io::find_attribute(record, AttrType::Data, Some(stream_name)) else {
        return Ok(NamedStreamCharge {
            exists: false,
            nonresident: false,
            allocated: 0,
        });
    };
    if loc.is_resident {
        return Ok(NamedStreamCharge {
            exists: true,
            nonresident: false,
            allocated: 0,
        });
    }
    let at = loc.attr_offset + NR_ALLOCATED_SIZE;
    let allocated = record
        .get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| Error::io("quota: non-resident named $DATA header is short"))?;
    Ok(NamedStreamCharge {
        exists: true,
        nonresident: true,
        allocated,
    })
}

/// What [`quota_charge_due_io`] would charge the file at `rec` once its
/// named stream `stream_name` holds `new_size` bytes, worked out with
/// nothing written.
fn quota_charge_due_after_named_stream_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    record_size: u64,
    cluster_size: u64,
    stream_name: &str,
    new_size: u64,
) -> Result<u64, Error> {
    let current = quota_charge_due_io(io, rec, record, record_size)?;
    let state = named_stream_charge_io(io, rec, record, stream_name)?;
    let old = if state.exists {
        record_size
            .checked_add(state.allocated)
            .ok_or_else(|| Error::io("quota: charge overflows"))?
    } else {
        0
    };
    let new_size_usize =
        usize::try_from(new_size).map_err(|_| Error::io("quota: named stream size overflows"))?;
    let name_bytes = 2usize
        .checked_mul(stream_name.encode_utf16().count())
        .ok_or_else(|| Error::io("quota: named stream name overflows"))?;
    let header = 0x18usize
        .checked_add(name_bytes)
        .ok_or_else(|| Error::io("quota: named stream name overflows"))?;
    let resident_len = crate::record_build::align8(
        crate::record_build::align8(header)
            .checked_add(new_size_usize)
            .ok_or_else(|| Error::io("quota: resident $DATA length overflows"))?,
    );
    let file = crate::attr_list::ListedFile::open(io, rec)?;
    let nonresident = if state.nonresident {
        true
    } else if named_stream_takes_list_io(io, rec, stream_name, new_size_usize)? {
        resident_len > file.max_attribute_len()
    } else {
        let used = u32::from_le_bytes(record[0x18..0x1C].try_into().expect("4 bytes")) as usize;
        let allocated =
            u32::from_le_bytes(record[0x1C..0x20].try_into().expect("4 bytes")) as usize;
        let existing = attr_io::find_attribute(record, AttrType::Data, Some(stream_name));
        let room = allocated.saturating_sub(used) + existing.as_ref().map_or(0, |l| l.attr_length);
        resident_len > room
    };
    let allocated = if nonresident {
        if new_size == 0 {
            0
        } else {
            new_size
                .checked_sub(1)
                .and_then(|v| v.checked_div(cluster_size))
                .and_then(|v| v.checked_add(1))
                .and_then(|clusters| clusters.checked_mul(cluster_size))
                .ok_or_else(|| Error::io("quota: new named stream allocation overflows"))?
        }
    } else {
        0
    };
    let new = record_size
        .checked_add(allocated)
        .ok_or_else(|| Error::io("quota: charge overflows"))?;
    current
        .checked_sub(old)
        .and_then(|d| d.checked_add(new))
        .ok_or_else(|| Error::io("quota: charge overflows"))
}

/// Refuse writing `new_size` bytes to the named stream `stream_name` when
/// the charge it would incur cannot be moved in `$Q`, before any data
/// lands, as [`check_quota_recharge_io`] does for the unnamed stream.
fn check_named_stream_quota_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    stream_name: &str,
    new_size: u64,
) -> Result<(), Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    let Some((owner, charged)) = quota_charge_of(&record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let due = quota_charge_due_after_named_stream_io(
        io,
        rec,
        &record,
        params.file_record_size,
        params.cluster_size,
        stream_name,
        new_size,
    )?;
    check_quota_recharge_due(io, owner, charged, due)
}

/// Refuse deleting `stream_name` when the charge it gives back cannot be
/// moved in `$Q`, before the stream, its clusters or its file change, as
/// [`check_quota_recharge_io`] does for writes.
fn check_named_stream_delete_quota_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    stream_name: &str,
) -> Result<(), Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    let Some((owner, charged)) = quota_charge_of(&record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let state = named_stream_charge_io(io, rec, &record, stream_name)?;
    if !state.exists {
        return Ok(());
    }
    let stream_charge = params
        .file_record_size
        .checked_add(state.allocated)
        .ok_or_else(|| Error::io("quota: charge overflows"))?;
    let current = quota_charge_due_io(io, rec, &record, params.file_record_size)?;
    let due = current
        .checked_sub(stream_charge)
        .ok_or_else(|| Error::io("quota: charge underflows"))?;
    check_quota_recharge_due(io, owner, charged, due)
}

/// Refuse promoting the resident unnamed `$DATA` of the file at `rec` into
/// `n_clusters` clusters when the charge it would incur cannot be moved in
/// `$Q`, before any cluster is allocated or written, as
/// [`check_quota_recharge_io`] does for writes.
fn check_promote_quota_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    record_size: u64,
    cluster_size: u64,
    n_clusters: u64,
) -> Result<(), Error> {
    let Some((owner, charged)) = quota_charge_of(record).filter(|&(o, c)| o != 0 && c != 0) else {
        return Ok(());
    };
    let current = quota_charge_due_io(io, rec, record, record_size)?;
    let allocated = n_clusters
        .checked_mul(cluster_size)
        .ok_or_else(|| Error::io("quota: promoted allocation overflows"))?;
    let due = current
        .checked_add(allocated)
        .ok_or_else(|| Error::io("quota: charge overflows"))?;
    check_quota_recharge_due(io, owner, charged, due)
}

/// What [`quota_charge_due_io`] would charge the file at `rec` once its
/// unnamed stream holds `new_size` bytes, worked out with nothing written.
fn quota_charge_due_after_unnamed_size_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    record: &[u8],
    record_size: u64,
    cluster_size: u64,
    new_size: u64,
) -> Result<u64, Error> {
    let new_allocated = if new_size == 0 {
        0
    } else {
        (new_size - 1)
            .checked_div(cluster_size)
            .and_then(|vcn| vcn.checked_add(1))
            .and_then(|clusters| clusters.checked_mul(cluster_size))
            .ok_or_else(|| Error::io("quota: new stream allocation overflows"))?
    };
    if attr_io::find_attribute(record, AttrType::AttributeList, None).is_some() {
        // The stream may live in an extension record; follow the list to its
        // first extent, which is where its resident flag and allocation are.
        let current = quota_charge_due_io(io, rec, record, record_size)?;
        let file = crate::attr_list::ListedFile::open(io, rec)?;
        let extents = file.extents(AttrType::Data, "")?;
        let Some(found) = extents.first() else {
            return Ok(current);
        };
        let attr = file.attribute_bytes(found);
        if found.loc.is_resident {
            // A listed resident stream stays resident while its whole
            // attribute fits one record, moving to another if it must; only
            // past that capacity does it promote into clusters.
            let attr_len = 0x18usize
                .checked_add(
                    usize::try_from(new_size)
                        .map_err(|_| Error::io("quota: resident $DATA length overflows"))?,
                )
                .and_then(|n| n.checked_add(7))
                .map(|n| n & !7)
                .ok_or_else(|| Error::io("quota: resident $DATA length overflows"))?;
            if attr_len <= file.max_attribute_len() {
                return Ok(current);
            }
            return current
                .checked_add(new_allocated)
                .ok_or_else(|| Error::io("quota: charge overflows"));
        }
        let old_allocated = attr
            .get(NR_ALLOCATED_SIZE..NR_ALLOCATED_SIZE + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or_else(|| Error::io("quota: non-resident $DATA header is short"))?;
        return current
            .checked_sub(old_allocated)
            .and_then(|d| d.checked_add(new_allocated))
            .ok_or_else(|| Error::io("quota: charge overflows"));
    }
    let current = quota_charge_due(record, record_size);
    let Some(loc) = attr_io::find_attribute(record, AttrType::Data, None) else {
        return Ok(current);
    };
    if loc.is_resident {
        let old_len = record
            .get(
                loc.attr_offset + attr_io::attr_off::LENGTH
                    ..loc.attr_offset + attr_io::attr_off::LENGTH + 4,
            )
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(|| Error::io("quota: resident $DATA header is short"))?
            as u64;
        let value_offset = record
            .get(
                loc.attr_offset + attr_io::attr_off::RESIDENT_VALUE_OFFSET
                    ..loc.attr_offset + attr_io::attr_off::RESIDENT_VALUE_OFFSET + 2,
            )
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
            .ok_or_else(|| Error::io("quota: resident $DATA header is short"))?
            as u64;
        let bytes_used = record
            .get(0x18..0x1C)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(|| Error::io("quota: MFT record header is short"))?
            as u64;
        let bytes_allocated = record
            .get(0x1C..0x20)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(|| Error::io("quota: MFT record header is short"))?
            as u64;
        let new_attr_len = value_offset
            .checked_add(new_size)
            .and_then(|n| n.checked_add(7))
            .map(|n| n & !7)
            .ok_or_else(|| Error::io("quota: resident $DATA length overflows"))?;
        if new_attr_len <= old_len.saturating_add(bytes_allocated.saturating_sub(bytes_used)) {
            return Ok(current);
        }
        return current
            .checked_add(new_allocated)
            .ok_or_else(|| Error::io("quota: charge overflows"));
    }
    let old_allocated = record
        .get(loc.attr_offset + NR_ALLOCATED_SIZE..loc.attr_offset + NR_ALLOCATED_SIZE + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| Error::io("quota: non-resident $DATA header is short"))?;
    current
        .checked_sub(old_allocated)
        .and_then(|d| d.checked_add(new_allocated))
        .ok_or_else(|| Error::io("quota: charge overflows"))
}

/// The directory `path` names its last component in.
fn parent_path_of(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

/// Refresh the data size and allocated size that the parent directory's
/// entry for each of `rec`'s names duplicates from the file (#506).
///
/// Every `$I30` entry holds a copy of the file's `$FILE_NAME`, and Windows
/// serves directory enumeration -- `dir`, Explorer, `FindFirstFile` --
/// from that copy, refreshing it when the last handle to the file closes.
/// Written once at create time and never again, it listed every file this
/// crate wrote as 0 bytes until something on Windows opened and closed it.
/// Windows refreshes the name it was opened by; this refreshes every name,
/// since a write here is not made through any one of them.
///
/// Every path-based write calls it once the write is done. The
/// `*_by_record_number_io` primitives do not: they are the single steps a
/// host composes, and one that writes by record number calls this when it
/// is done with the file, as Windows does when the last handle closes. The
/// exception is [`truncate_by_record_number_io`] on a resident or listed
/// value, which it rewrites whole and finishes itself.
///
/// A record with no unnamed `$DATA` in it -- a directory -- has nothing to
/// copy, and a name whose parent has no entry for it pointing back at
/// `rec` is left alone. Each entry is written only when it changes.
pub fn refresh_directory_entry_sizes_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
) -> Result<(), Error> {
    let (_, record) = read_mft_record_io(io, rec)?;
    let Some((allocated, size)) = duplicated_data_sizes(&record) else {
        return Ok(());
    };
    let names = file_names_io(io, rec, &record)?;
    if names.is_empty() {
        return Ok(());
    }
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    for name in names {
        let parent_rec = name.parent_reference & 0x0000_FFFF_FFFF_FFFF;
        refresh_entry_sizes_io(io, parent_rec, rec, &name.name, allocated, size, &upcase).map_err(
            |e| {
                e.map_message(|m| {
                    format!(
                        "the data was written, but refreshing the size that the directory \
                         entry '{}' in record {parent_rec} carries failed: {m}",
                        name.name
                    )
                })
            },
        )?;
    }
    Ok(())
}

/// The (allocated, data) sizes a `$FILE_NAME` duplicates from the
/// record's unnamed `$DATA`, or `None` when the record holds none.
///
/// A resident value's allocation is its length rounded up to 8, as the
/// attribute stores it. A compressed or sparse attribute's is the
/// clusters it actually holds, its total-allocated field.
fn duplicated_data_sizes(record: &[u8]) -> Option<(u64, u64)> {
    let loc = attr_io::iter_attributes(record)
        .find(|l| l.type_code == AttrType::Data as u32 && l.name_length == 0)?;
    if loc.is_resident {
        let len = loc.resident_value_length? as u64;
        return Some((len.div_ceil(8) * 8, len));
    }
    let field = |off: usize| -> Option<u64> {
        let at = loc.attr_offset.checked_add(off)?;
        Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?))
    };
    let flags = u16::from_le_bytes(
        record
            .get(loc.attr_offset + 0x0C..loc.attr_offset + 0x0E)?
            .try_into()
            .ok()?,
    );
    const COMPRESSED_OR_SPARSE: u16 = 0x0001 | 0x8000;
    let has_total = loc.non_resident_mapping_pairs_offset? >= 0x48;
    let allocated = if flags & COMPRESSED_OR_SPARSE != 0 && has_total {
        field(0x40)?
    } else {
        field(0x28)?
    };
    Some((allocated, field(0x30)?))
}

/// Write (`allocated`, `size`) into `parent_rec`'s index entry for `name`,
/// in `$INDEX_ROOT` or in whichever INDX block holds it, when that entry
/// points at `rec` and carries something else.
#[allow(clippy::too_many_arguments)]
fn refresh_entry_sizes_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    rec: u64,
    name: &str,
    allocated: u64,
    size: u64,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    let (_, mut parent) = read_mft_record_io(io, parent_rec)?;
    let Some(flags) = index_io::index_root_flags(&parent) else {
        return Ok(());
    };
    if let Some(entry) = index_io::find_index_entry(&parent, name, Some(upcase))? {
        if entry.file_record_number != rec
            || !index_io::set_index_entry_file_sizes(&mut parent, &entry, allocated, size)?
        {
            return Ok(());
        }
        return update_mft_record_io(io, parent_rec, |record| {
            let entry = index_io::find_index_entry(record, name, Some(upcase))?
                .ok_or_else(|| Error::io("race: $INDEX_ROOT entry vanished"))?;
            index_io::set_index_entry_file_sizes(record, &entry, allocated, size).map(|_| ())
        });
    }
    if flags & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(());
    }
    let ia = idx_block::load_for_directory_io(io, parent_rec)?;
    for vcn in ia.tree_block_vcns(io)? {
        let mut block = idx_block::read_indx_block_io(io, &ia, vcn)?;
        if let Some(entry) = index_io::find_entry_in_indx_block(&block, name, Some(upcase))? {
            if entry.file_record_number != rec
                || !index_io::set_index_entry_file_sizes(&mut block, &entry, allocated, size)?
            {
                return Ok(());
            }
            return idx_block::update_indx_block_io(io, &ia, vcn, |block| {
                let entry = index_io::find_entry_in_indx_block(block, name, Some(upcase))?
                    .ok_or_else(|| Error::io("race: INDX entry vanished"))?;
                index_io::set_index_entry_file_sizes(block, &entry, allocated, size).map(|_| ())
            });
        }
    }
    Ok(())
}

/// Maximum volume-label length per Microsoft tools convention: 32
/// UTF-16 code units (64 bytes on disk). The on-disk format places no
/// length cap, but Windows Explorer / Disk Management refuse to
/// display labels longer than this.
pub const VOLUME_LABEL_MAX_UTF16: usize = 32;

/// Read the volume label from `$Volume:$VOLUME_NAME`. Returns the
/// decoded UTF-8 string. Returns an empty `String` if the volume has
/// no label set (the `$VOLUME_NAME` attribute is absent or
/// zero-length).
pub fn read_volume_label(image: &Path) -> Result<String, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_volume_label_io(&mut io)
}

pub fn read_volume_label_io<T: BlockIo + ?Sized>(io: &mut T) -> Result<String, Error> {
    // $Volume is at MFT slot 3 per canonical NTFS layout.
    let (_, record) = read_mft_record_io(io, 3)?;
    let Some(loc) = attr_io::find_attribute(&record, AttrType::VolumeName, None) else {
        return Ok(String::new());
    };
    if !loc.is_resident {
        return Err(Error::io("$VOLUME_NAME is non-resident (unexpected)"));
    }
    let val_off = loc.attr_offset
        + loc
            .resident_value_offset
            .ok_or(Error::io("$VOLUME_NAME has no value_offset"))? as usize;
    let val_len = loc.resident_value_length.unwrap_or(0) as usize;
    if val_off + val_len > record.len() {
        return Err(Error::io(format!(
            "$VOLUME_NAME range out of record (val_off={val_off}, val_len={val_len})"
        )));
    }
    if val_len == 0 {
        return Ok(String::new());
    }
    if !val_len.is_multiple_of(2) {
        return Err(Error::io(format!(
            "$VOLUME_NAME has odd byte length: {val_len} (must be multiple of 2 for UTF-16)"
        )));
    }
    let utf16: Vec<u16> = record[val_off..val_off + val_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&utf16))
}

/// Set the volume label on the `$Volume` MFT record (slot 3).
/// Passes the new label through UTF-16 encoding; an empty string
/// removes the `$VOLUME_NAME` attribute entirely (no zero-length
/// attribute left behind — Windows tools treat both states as
/// "unnamed" so the simpler representation is to omit the attribute).
///
/// Returns `Err` if the encoded label exceeds
/// [`VOLUME_LABEL_MAX_UTF16`] code units.
pub fn set_volume_label(image: &Path, label: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    set_volume_label_io(&mut io, label)
}

pub fn set_volume_label_io<T: BlockIo + ?Sized>(io: &mut T, label: &str) -> Result<(), Error> {
    let label_utf16: Vec<u16> = label.encode_utf16().collect();
    if label_utf16.len() > VOLUME_LABEL_MAX_UTF16 {
        return Err(Error::io(format!(
            "volume label too long: {} UTF-16 code units (max {})",
            label_utf16.len(),
            VOLUME_LABEL_MAX_UTF16
        )));
    }
    let mut label_bytes: Vec<u8> = Vec::with_capacity(label_utf16.len() * 2);
    for c in &label_utf16 {
        label_bytes.extend_from_slice(&c.to_le_bytes());
    }
    update_mft_record_io(io, 3, |record| {
        if label_bytes.is_empty() {
            // Empty label: remove the $VOLUME_NAME attribute entirely.
            if let Some(loc) = attr_io::find_attribute(record, AttrType::VolumeName, None) {
                remove_attribute_at(record, loc.attr_offset, loc.attr_length)?;
            }
            return Ok(());
        }
        if let Some(loc) = attr_io::find_attribute(record, AttrType::VolumeName, None) {
            let attr_id = loc.attribute_id;
            let new_attr =
                crate::record_build::build_resident_volume_name_attribute(attr_id, &label_bytes);
            crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr)?;
        } else {
            let attr_id = crate::attr_resize::allocate_attribute_id(record);
            let new_attr =
                crate::record_build::build_resident_volume_name_attribute(attr_id, &label_bytes);
            crate::attr_resize::insert_attribute_sorted(record, &new_attr)?;
        }
        Ok(())
    })?;
    // `$Volume` is one of the first four records carried by `$MFTMirr`.
    // Leaving the mirror at the previous label makes the two recovery
    // copies disagree even though the primary update reported success.
    crate::mft_io::sync_mftmirr_record_io(io, 3)?;
    Ok(())
}

/// Read the 16-byte object ID (`$OBJECT_ID` attribute value) for a
/// file. Returns `Ok(None)` if the file has no `$OBJECT_ID`.
pub fn read_object_id(image: &Path, file_path: &str) -> Result<Option<[u8; 16]>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_object_id_io(&mut io, file_path)
}

pub fn read_object_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<[u8; 16]>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    let Some(loc) = attr_io::find_attribute(&record, AttrType::ObjectId, None) else {
        return Ok(listed_object_id_value(io, rec)?.map(|value| {
            let mut out = [0u8; 16];
            out.copy_from_slice(&value[..16]);
            out
        }));
    };
    if !loc.is_resident {
        return Err(Error::io("$OBJECT_ID is non-resident (unexpected)"));
    }
    let val_off = loc.attr_offset
        + loc
            .resident_value_offset
            .ok_or(Error::io("$OBJECT_ID has no value_offset"))? as usize;
    let val_len = loc.resident_value_length.unwrap_or(0) as usize;
    if val_len < 16 {
        return Err(Error::io(format!(
            "$OBJECT_ID value too short: {val_len} bytes"
        )));
    }
    // Guard against a corrupt on-disk value_offset that lands 16 bytes
    // can't be read from — independent of val_len, which is only the
    // declared size field and could disagree with the attribute's
    // actual placement in the record.
    if val_off.checked_add(16).is_none_or(|end| end > record.len()) {
        return Err(Error::io(format!(
            "$OBJECT_ID value range out of record: val_off={val_off}, record_len={}",
            record.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&record[val_off..val_off + 16]);
    Ok(Some(out))
}

/// The `$OBJECT_ID` value of record `rec` when its base record does not
/// hold one: on a file with an `$ATTRIBUTE_LIST` the object id may live in
/// an extension record the list names (#809). `None` when the file has no
/// object id at all.
fn listed_object_id_value<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(value) =
        crate::read::read_attribute_value_if_present(io, rec, AttrType::ObjectId, None)?
    else {
        return Ok(None);
    };
    if value.len() != 16 && value.len() != 64 {
        return Err(Error::io(format!(
            "unexpected $OBJECT_ID length: {} (expected 16 or 64)",
            value.len()
        )));
    }
    Ok(Some(value))
}

/// Result of [`read_object_id_extended`]: the file's `$OBJECT_ID`
/// attribute decoded as the full 64-byte form when present, or the
/// 16-byte-only form when the Birth GUIDs are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectIdExtended {
    pub object_id: [u8; 16],
    /// `Some((bv, bo, bd))` when the on-disk attribute is the
    /// 64-byte extended form; `None` for the 16-byte short form.
    pub birth_ids: Option<([u8; 16], [u8; 16], [u8; 16])>,
}

/// Read the full `$OBJECT_ID` attribute, decoding the optional Birth
/// GUIDs (Linux-NTFS documentation) when present. Returns:
///   * `Ok(None)` — file has no `$OBJECT_ID` attribute.
///   * `Ok(Some(ext))` — attribute present. `ext.birth_ids` is
///     `Some(...)` when `value_length == 64`, `None` otherwise.
pub fn read_object_id_extended(
    image: &Path,
    file_path: &str,
) -> Result<Option<ObjectIdExtended>, Error> {
    let mut io = PathIo::open_ro(image)?;
    read_object_id_extended_io(&mut io, file_path)
}

pub fn read_object_id_extended_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Option<ObjectIdExtended>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    let Some(loc) = attr_io::find_attribute(&record, AttrType::ObjectId, None) else {
        return Ok(listed_object_id_value(io, rec)?.map(|value| {
            let mut object_id = [0u8; 16];
            object_id.copy_from_slice(&value[..16]);
            let birth_ids = (value.len() == 64).then(|| {
                let mut ids = [[0u8; 16]; 3];
                for (i, id) in ids.iter_mut().enumerate() {
                    id.copy_from_slice(&value[16 * (i + 1)..16 * (i + 2)]);
                }
                (ids[0], ids[1], ids[2])
            });
            ObjectIdExtended {
                object_id,
                birth_ids,
            }
        }));
    };
    if !loc.is_resident {
        return Err(Error::io("$OBJECT_ID is non-resident (unexpected)"));
    }
    let val_off = loc.attr_offset
        + loc
            .resident_value_offset
            .ok_or(Error::io("$OBJECT_ID has no value_offset"))? as usize;
    let val_len = loc.resident_value_length.unwrap_or(0) as usize;
    // Linux-NTFS documentation: $OBJECT_ID is either 16 bytes (object_id only) or
    // 64 bytes (object_id + 3 Birth GUIDs). Reject anything else as
    // malformed instead of silently downgrading.
    if val_len != 16 && val_len != 64 {
        return Err(Error::io(format!(
            "unexpected $OBJECT_ID length: {val_len} (expected 16 or 64)"
        )));
    }
    if val_off
        .checked_add(val_len)
        .is_none_or(|end| end > record.len())
    {
        return Err(Error::io(format!(
            "$OBJECT_ID value range out of record: val_off={val_off}, val_len={val_len}, record_len={}",
            record.len()
        )));
    }
    let mut object_id = [0u8; 16];
    object_id.copy_from_slice(&record[val_off..val_off + 16]);
    let birth_ids = if val_len == 64 {
        let mut bv = [0u8; 16];
        let mut bo = [0u8; 16];
        let mut bd = [0u8; 16];
        bv.copy_from_slice(&record[val_off + 16..val_off + 32]);
        bo.copy_from_slice(&record[val_off + 32..val_off + 48]);
        bd.copy_from_slice(&record[val_off + 48..val_off + 64]);
        Some((bv, bo, bd))
    } else {
        None
    };
    Ok(Some(ObjectIdExtended {
        object_id,
        birth_ids,
    }))
}

/// Write a 16-byte `$OBJECT_ID` to a file. Adds the attribute if absent,
/// replaces the existing value in place if present. To also write the
/// 48 bytes of DLT Birth-volume / Birth-object / Birth-domain GUIDs
/// (Linux-NTFS documentation), use [`write_object_id_extended`].
pub fn write_object_id(image: &Path, file_path: &str, object_id: &[u8; 16]) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_object_id_io(&mut io, file_path, object_id)
}

pub fn write_object_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    object_id: &[u8; 16],
) -> Result<(), Error> {
    write_object_id_inner(io, file_path, object_id, None)
}

/// Write a 64-byte extended `$OBJECT_ID` carrying the mandatory
/// `object_id` plus the three optional DLT Birth GUIDs
/// (`birth_volume_id`, `birth_object_id`, `birth_domain_id`).
/// Adds the attribute if absent, replaces in place if present.
///
/// DLT (Distributed Link Tracking, the Windows shortcut-resolution
/// service) uses the Birth fields to chase moved files across
/// volumes and machines. Most consumers don't read them; the
/// 16-byte short form from `write_object_id` is functionally
/// equivalent for the common case.
pub fn write_object_id_extended(
    image: &Path,
    file_path: &str,
    object_id: &[u8; 16],
    birth_volume_id: &[u8; 16],
    birth_object_id: &[u8; 16],
    birth_domain_id: &[u8; 16],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_object_id_extended_io(
        &mut io,
        file_path,
        object_id,
        birth_volume_id,
        birth_object_id,
        birth_domain_id,
    )
}

pub fn write_object_id_extended_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    object_id: &[u8; 16],
    birth_volume_id: &[u8; 16],
    birth_object_id: &[u8; 16],
    birth_domain_id: &[u8; 16],
) -> Result<(), Error> {
    write_object_id_inner(
        io,
        file_path,
        object_id,
        Some((birth_volume_id, birth_object_id, birth_domain_id)),
    )
}

fn write_object_id_inner<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    object_id: &[u8; 16],
    birth_ids: Option<(&[u8; 16], &[u8; 16], &[u8; 16])>,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write_object_id {file_path}"))?;
    let (_, before) = read_mft_record_io(io, rec)?;
    let file_ref = file_reference_of(rec, &before);
    // A file with an $ATTRIBUTE_LIST may keep its $OBJECT_ID in an
    // extension record, so its old id is found through the list (#809).
    let is_directory =
        crate::mft_io::record_flags(&before) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    let listed =
        !is_directory && attr_io::find_attribute(&before, AttrType::AttributeList, None).is_some();
    let old = if listed {
        let file = crate::attr_list::ListedFile::open(io, rec)?;
        match file.find(AttrType::ObjectId, "")? {
            Some(found) => Some(listed_object_id(&file, &found, rec)?),
            None => None,
        }
    } else {
        object_id_of(&before)
    };
    // An object id names one file on the volume: $Extend\$ObjId:$O is
    // keyed by it, and Windows refuses a second file the same id.
    // The whole index is searched, its root and its INDX blocks (#571).
    let objid_rec = resolve_path_to_record_number_io(io, view_index::OBJID_PATH)?;
    let taken = view_index::keys_io(io, objid_rec, view_index::OBJID_INDEX)
        .map_err(|e| e.context(view_index::OBJID_PATH))?
        .iter()
        .any(|(k, _)| k.as_slice() == object_id.as_slice());
    if taken && old.map(|(id, _)| id) != Some(*object_id) {
        return Err(Error::exists(format!(
            "write_object_id {file_path}: another file already has that object id"
        )));
    }
    let births: Option<[u8; 48]> = birth_ids.map(|(v, o, d)| {
        let mut b = [0u8; 48];
        b[..16].copy_from_slice(v);
        b[16..32].copy_from_slice(o);
        b[32..].copy_from_slice(d);
        b
    });
    let entry_data = view_index::objid_data(file_ref, object_id, births.as_ref());
    let old_data = old
        .map(|(old_id, old_births)| view_index::objid_data(file_ref, &old_id, old_births.as_ref()));
    // The file's entry in $O moves to the new id (#478), in the root or an
    // INDX block (#571).
    let new_entry = Some((object_id.as_slice(), entry_data.as_slice()));
    let old_entry = old
        .as_ref()
        .zip(old_data.as_ref())
        .map(|((old_id, _), data)| (old_id.as_slice(), data.as_slice()));
    let set_attribute = |record: &mut [u8]| -> Result<(), Error> {
        if let Some(loc) = attr_io::find_attribute(record, AttrType::ObjectId, None) {
            let attr_id = loc.attribute_id;
            let new_attr = crate::record_build::build_resident_object_id_attribute_full(
                attr_id, object_id, birth_ids,
            );
            crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr)?;
        } else {
            let attr_id = crate::attr_resize::allocate_attribute_id(record);
            let new_attr = crate::record_build::build_resident_object_id_attribute_full(
                attr_id, object_id, birth_ids,
            );
            crate::attr_resize::insert_attribute_sorted(record, &new_attr)?;
        }
        Ok(())
    };
    // A file with an $ATTRIBUTE_LIST, or whose base record has no room
    // for the attribute, takes it through the list (#809).
    if !is_directory && (listed || set_attribute(&mut before.clone()).is_err()) {
        let attr =
            crate::record_build::build_resident_object_id_attribute_full(0, object_id, birth_ids);
        return write_listed_object_id_io(io, rec, old.is_some(), attr, old_entry, new_entry);
    }
    set_attribute(&mut before.clone())?;
    rekey_view_entry_io(
        io,
        view_index::OBJID_PATH,
        view_index::OBJID_INDEX,
        old_entry,
        new_entry,
    )?;
    if let Err(e) = update_mft_record_io(io, rec, set_attribute) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::OBJID_PATH,
                view_index::OBJID_INDEX,
                new_entry,
                old_entry,
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $ObjId:$O back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// Remove the `$OBJECT_ID` attribute. Returns `Ok(false)` if the file
/// had no `$OBJECT_ID` (idempotent — not an error). Returns `Ok(true)`
/// if an attribute was removed.
pub fn remove_object_id(image: &Path, file_path: &str) -> Result<bool, Error> {
    let mut io = open_for_write(image)?;
    remove_object_id_io(&mut io, file_path)
}

pub fn remove_object_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<bool, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("remove_object_id {file_path}"))?;
    let (_, before) = read_mft_record_io(io, rec)?;
    let is_directory =
        crate::mft_io::record_flags(&before) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    if !is_directory && attr_io::find_attribute(&before, AttrType::AttributeList, None).is_some() {
        return remove_listed_object_id_io(io, rec, file_reference_of(rec, &before));
    }
    if let Some((id, births)) = object_id_of(&before) {
        // Its entry leaves $Extend\$ObjId:$O with it (#478), from the root
        // or an INDX block (#571).
        remove_view_entry_io(io, view_index::OBJID_PATH, view_index::OBJID_INDEX, &id)?;
        let data = view_index::objid_data(file_reference_of(rec, &before), &id, births.as_ref());
        let mut removed = false;
        let result = update_mft_record_io(io, rec, |record| {
            let Some(loc) = attr_io::find_attribute(record, AttrType::ObjectId, None) else {
                return Ok(());
            };
            remove_attribute_at(record, loc.attr_offset, loc.attr_length)?;
            removed = true;
            Ok(())
        });
        if let Err(e) = result {
            return Err(
                match rekey_view_entry_io(
                    io,
                    view_index::OBJID_PATH,
                    view_index::OBJID_INDEX,
                    None,
                    Some((&id, &data)),
                ) {
                    Ok(()) => e,
                    Err(u) => e.context(format!("and putting $ObjId:$O back failed: {u}")),
                },
            );
        }
        return Ok(removed);
    }
    let mut removed = false;
    update_mft_record_io(io, rec, |record| {
        let Some(loc) = attr_io::find_attribute(record, AttrType::ObjectId, None) else {
            return Ok(());
        };
        remove_attribute_at(record, loc.attr_offset, loc.attr_length)?;
        removed = true;
        Ok(())
    })?;
    Ok(removed)
}

/// The object id, and its three birth ids when it carries them, of the
/// `$OBJECT_ID` `found` in `file`, whose base record is `rec`. One in
/// clusters is refused: this driver writes them resident.
fn listed_object_id(
    file: &crate::attr_list::ListedFile,
    found: &crate::attr_list::Found,
    rec: u64,
) -> Result<([u8; 16], Option<[u8; 48]>), Error> {
    if !found.loc.is_resident {
        return Err(Error::refused(format!(
            "record {rec}: its $OBJECT_ID is non-resident, which this driver does not rewrite"
        )));
    }
    let attr = file.attribute_bytes(found);
    let off = found.loc.resident_value_offset.unwrap_or(0) as usize;
    let len = found.loc.resident_value_length.unwrap_or(0) as usize;
    let value = attr
        .get(off..off + len)
        .filter(|v| v.len() >= 16)
        .ok_or_else(|| {
            Error::io(format!(
                "record {rec}: its $OBJECT_ID is too short to hold an object id"
            ))
        })?;
    let id: [u8; 16] = value[..16].try_into().expect("16 bytes");
    let births = value.get(16..64).and_then(|b| b.try_into().ok());
    Ok((id, births))
}

/// Put `attr`, a whole `$OBJECT_ID`, in the file whose base record is
/// `rec` through the file's `$ATTRIBUTE_LIST`, which is made when the file
/// has none (#809), replacing the one it has when `exists`. The file's
/// entry in `$Extend\$ObjId:$O` moves from `old_entry` to `new_entry` as
/// for a file without a list, and is put back when the records cannot be
/// written.
fn write_listed_object_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    exists: bool,
    attr: Vec<u8>,
    old_entry: Option<ViewEntry<'_>>,
    new_entry: Option<ViewEntry<'_>>,
) -> Result<(), Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    let placed = if exists {
        file.replace(io, AttrType::ObjectId, "", attr).map(|_| ())
    } else {
        file.add(io, attr).map(|_| ())
    };
    if let Err(e) = placed {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = rekey_view_entry_io(
        io,
        view_index::OBJID_PATH,
        view_index::OBJID_INDEX,
        old_entry,
        new_entry,
    ) {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = file.commit(io) {
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::OBJID_PATH,
                view_index::OBJID_INDEX,
                new_entry,
                old_entry,
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $ObjId:$O back failed: {u}")),
            },
        );
    }
    Ok(())
}

/// Take the `$OBJECT_ID` out of the file whose base record is `rec`, whose
/// file reference is `file_ref`, through the file's `$ATTRIBUTE_LIST`
/// (#809), with its entry in the list and in `$Extend\$ObjId:$O`.
/// `Ok(false)` when the file has none.
fn remove_listed_object_id_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    file_ref: u64,
) -> Result<bool, Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    let Some(found) = file.find(AttrType::ObjectId, "")? else {
        return Ok(false);
    };
    let (id, births) = listed_object_id(&file, &found, rec)?;
    if let Err(e) = file.remove(AttrType::ObjectId, "") {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = remove_view_entry_io(io, view_index::OBJID_PATH, view_index::OBJID_INDEX, &id) {
        return Err(file.abandon(io, e));
    }
    if let Err(e) = file.commit(io) {
        let data = view_index::objid_data(file_ref, &id, births.as_ref());
        return Err(
            match rekey_view_entry_io(
                io,
                view_index::OBJID_PATH,
                view_index::OBJID_INDEX,
                None,
                Some((&id, &data)),
            ) {
                Ok(()) => e,
                Err(u) => e.context(format!("and putting $ObjId:$O back failed: {u}")),
            },
        );
    }
    Ok(true)
}

/// The most names Windows gives one file; see [`link_io`].
pub const MAX_HARD_LINKS: u16 = 1024;

/// Add a new hard link to an existing file. The new link lives at
/// `new_parent_path/new_basename`. The target file's MFT record gains
/// a new `$FILE_NAME` attribute and its hard-link count is incremented;
/// the parent directory's index gains a matching entry.
///
/// Refuses directories (NTFS disallows hardlinked directories).
/// Refuses if the new basename already exists in the target parent.
/// Refuses a file whose record already counts [`MAX_HARD_LINKS`] links.
pub fn link(
    image: &Path,
    existing_path: &str,
    new_parent_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    link_io(&mut io, existing_path, new_parent_path, new_basename)
}

pub fn link_io<T: BlockIo + ?Sized>(
    io: &mut T,
    existing_path: &str,
    new_parent_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    link_unstamped_io(io, existing_path, new_parent_path, new_basename)?;
    let parent = resolve_path_to_record_number_io(io, new_parent_path)?;
    stamp_written_io(io, parent)?;
    let file = resolve_path_to_record_number_io(io, existing_path)?;
    stamp_changed_io(io, file)
}

/// [`link_io`] without advancing the times of what it changed; see
/// [`stamp_written_io`].
fn link_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    existing_path: &str,
    new_parent_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    validate_basename(new_basename)?;
    let target_rec = resolve_path_to_record_number_io(io, existing_path)?;
    refuse_metafile_io(io, target_rec, &format!("link {existing_path}"))?;
    let (_, target_record_bytes) = read_mft_record_io(io, target_rec)?;
    let target_flags = crate::mft_io::record_flags(&target_record_bytes);
    if target_flags & crate::mft_io::MFT_FLAG_DIRECTORY != 0 {
        return Err(Error::refused(format!(
            "link: refusing to hardlink directory '{existing_path}'"
        )));
    }
    // Windows gives a file at most 1024 names: CreateHardLinkW's
    // documentation allows 1023 links beyond the first. The record's own
    // count is checked, so no name is added that Windows could not have
    // made, and the count can never saturate below what is stored.
    let links = u16::from_le_bytes([target_record_bytes[0x12], target_record_bytes[0x13]]);
    if links >= MAX_HARD_LINKS {
        return Err(Error::refused(format!(
            "link: '{existing_path}' already has {links} links, the most Windows allows a file"
        )));
    }

    let new_parent_rec = resolve_path_to_record_number_io(io, new_parent_path)?;
    refuse_metafile_io(io, new_parent_rec, &format!("link into {new_parent_path}"))?;
    let (_, parent_record_bytes) = read_mft_record_io(io, new_parent_rec)?;
    let parent_flags = crate::mft_io::record_flags(&parent_record_bytes);
    if parent_flags & crate::mft_io::MFT_FLAG_DIRECTORY == 0 {
        return Err(Error::not_directory(format!(
            "link: new parent '{new_parent_path}' is not a directory"
        )));
    }
    let ir_flags = index_io::index_root_flags(&parent_record_bytes)
        .ok_or_else(|| missing_index_root(&parent_record_bytes, "add a name to a directory"))?;
    let parent_has_overflow = ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0;
    if index_io::find_index_entry(&parent_record_bytes, new_basename, Some(&upcase))?.is_some() {
        return Err(Error::exists(format!(
            "'{new_basename}' already exists in '{new_parent_path}'"
        )));
    }
    if parent_has_overflow {
        let ia = idx_block::load_for_directory_io(io, new_parent_rec)?;
        for vcn in ia.tree_block_vcns(io)? {
            let blk = idx_block::read_indx_block_io(io, &ia, vcn)?;
            if index_io::find_entry_in_indx_block(&blk, new_basename, Some(&upcase))?.is_some() {
                return Err(Error::exists(format!(
                    "'{new_basename}' already exists in '{new_parent_path}'"
                )));
            }
        }
    }

    // The independent Windows hard-link capture (run 39710860283) stores
    // added names in namespace 0, even when they fit 8.3. A fresh link is
    // not a second DOS alias for the original name. Keep the record and
    // its directory key in the same namespace; leave existing names alone.
    const HARD_LINK_NAMESPACE: u8 = 0;
    add_file_name_io(
        io,
        target_rec,
        &target_record_bytes,
        new_parent_rec,
        &parent_record_bytes,
        new_basename,
        HARD_LINK_NAMESPACE,
    )
}

/// Give the regular file `target_rec` the name `new_basename` in directory
/// `new_parent_rec`, in `namespace`: a `$FILE_NAME` in its record, the
/// record's link count one higher, and a matching entry in the directory's
/// index. `target_record_bytes` and `parent_record_bytes` are the two
/// records as read; the caller has checked the name is free. A failed index
/// insert takes the `$FILE_NAME` back out. Shared by [`link_io`] and
/// [`move_to_io`].
fn add_file_name_io<T: BlockIo + ?Sized>(
    io: &mut T,
    target_rec: u64,
    target_record_bytes: &[u8],
    new_parent_rec: u64,
    parent_record_bytes: &[u8],
    new_basename: &str,
    namespace: u8,
) -> Result<(), Error> {
    let ir_flags = index_io::index_root_flags(parent_record_bytes)
        .ok_or_else(|| missing_index_root(parent_record_bytes, "add a name to a directory"))?;
    let parent_has_overflow = ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0;
    let parent_seq = crate::mft_io::record_sequence(parent_record_bytes);
    let parent_reference = crate::record_build::encode_file_reference(new_parent_rec, parent_seq);
    let target_seq = u16::from_le_bytes([target_record_bytes[0x10], target_record_bytes[0x11]]);
    let target_reference = crate::record_build::encode_file_reference(target_rec, target_seq);
    let nt_time = crate::record_build::nt_time_now();
    let is_dir = crate::mft_io::record_flags(target_record_bytes) & MFT_FLAG_DIRECTORY != 0;

    // Step 1: append a new $FILE_NAME to the target record + bump
    // hard_link_count. A file that carries an $ATTRIBUTE_LIST, or whose
    // base record has no room for the name, takes it through the list,
    // which is made if the file has none (#779).
    let fn_len = crate::record_build::build_file_name_attribute(
        0,
        parent_reference,
        new_basename,
        nt_time,
        is_dir,
    )?
    .len();
    let through_list = attr_io::find_attribute(target_record_bytes, AttrType::AttributeList, None)
        .is_some()
        || !crate::attr_list::ListedFile::record_has_room(target_record_bytes, fn_len);
    if through_list {
        let mut fn_attr = crate::record_build::build_file_name_attribute(
            0,
            parent_reference,
            new_basename,
            nt_time,
            is_dir,
        )?;
        // Resident value starts at 24; FILE_NAME's namespace is at +65.
        fn_attr[24 + 65] = namespace;
        let mut listed = crate::attr_list::ListedFile::open(io, target_rec)?;
        if let Err(e) = listed.add_file_name(io, fn_attr) {
            return Err(listed.abandon(io, e));
        }
        listed.commit(io)?;
    } else {
        update_mft_record_io(io, target_rec, |record| {
            let attr_id = crate::attr_resize::allocate_attribute_id(record);
            let mut fn_attr = crate::record_build::build_file_name_attribute(
                attr_id,
                parent_reference,
                new_basename,
                nt_time,
                is_dir,
            )?;
            // Resident value starts at 24; FILE_NAME's namespace is at +65.
            fn_attr[24 + 65] = namespace;
            crate::attr_resize::insert_attribute_sorted(record, &fn_attr)?;
            let cur = u16::from_le_bytes([record[0x12], record[0x13]]);
            record[0x12..0x14].copy_from_slice(&cur.saturating_add(1).to_le_bytes());
            Ok(())
        })?;
    }

    // Step 2: insert index entry in new parent.
    let mut entry = index_io::build_file_name_index_entry(
        target_reference,
        parent_reference,
        new_basename,
        nt_time,
        is_dir,
    )?;
    index_io::set_entry_namespace(&mut entry, namespace)?;
    let insert_res = insert_entry_in_parent_io(
        io,
        new_parent_rec,
        parent_has_overflow,
        &entry,
        new_basename,
    );
    if let Err(e) = insert_res {
        // Roll back: remove the $FILE_NAME we added and decrement the
        // link count. Best-effort; mostly for tests since insertion
        // failures here would indicate a full directory.
        if through_list {
            let _ = crate::attr_list::ListedFile::open(io, target_rec).and_then(|mut listed| {
                listed.remove_file_name(parent_reference, new_basename)?;
                listed.commit(io)
            });
            return Err(e.context("link: insert index entry"));
        }
        let _ = update_mft_record_io(io, target_rec, |record| {
            // Find the last $FILE_NAME matching new_basename+parent_ref
            // and strip it.
            if let Some(loc) = find_file_name_attr(record, parent_reference, new_basename) {
                let bytes_used =
                    u32::from_le_bytes([record[0x18], record[0x19], record[0x1A], record[0x1B]])
                        as usize;
                record.copy_within(
                    loc.attr_offset + loc.attr_length..bytes_used,
                    loc.attr_offset,
                );
                for byte in &mut record[bytes_used - loc.attr_length..bytes_used] {
                    *byte = 0;
                }
                let new_bu = (bytes_used - loc.attr_length) as u32;
                record[0x18..0x1C].copy_from_slice(&new_bu.to_le_bytes());
                let cur = u16::from_le_bytes([record[0x12], record[0x13]]);
                record[0x12..0x14].copy_from_slice(&cur.saturating_sub(1).to_le_bytes());
            }
            Ok(())
        });
        return Err(e.context("link: insert index entry"));
    }
    Ok(())
}

/// Find the `$FILE_NAME` attribute whose parent_reference + name match
/// the given pair. Used to unwind a partial `link` or to remove a
/// specific hardlink. Returns the attribute location or `None`.
pub(crate) fn find_file_name_attr(
    record: &[u8],
    parent_reference: u64,
    name: &str,
) -> Option<attr_io::AttrLocation> {
    let name_utf16: Vec<u16> = name.encode_utf16().collect();
    for loc in attr_io::iter_attributes(record) {
        if loc.type_code != attr_io::AttrType::FileName as u32 {
            continue;
        }
        let val_off = loc.attr_offset + loc.resident_value_offset? as usize;
        let pr = u64::from_le_bytes([
            record[val_off],
            record[val_off + 1],
            record[val_off + 2],
            record[val_off + 3],
            record[val_off + 4],
            record[val_off + 5],
            record[val_off + 6],
            record[val_off + 7],
        ]);
        if pr != parent_reference {
            continue;
        }
        let name_len = record[val_off + 64] as usize;
        if name_len != name_utf16.len() {
            continue;
        }
        let mut ok = true;
        for (i, expected) in name_utf16.iter().enumerate() {
            let off = val_off + 66 + i * 2;
            let got = u16::from_le_bytes([record[off], record[off + 1]]);
            if got != *expected {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(loc);
        }
    }
    None
}

fn set_si_file_attributes_bit(record: &mut [u8], bit: u32, set: bool) -> Result<(), Error> {
    let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not found"))?;
    let data_start = attr_io::resident_value_start(&loc)
        .ok_or_else(|| Error::io("$STANDARD_INFORMATION not resident"))?;
    // The file-attributes word sits 0x20 into the value, so the value
    // has to be that long. `AttrIter` bounds where a value starts and
    // ends but imposes no minimum on its length, so a
    // $STANDARD_INFORMATION with a short one put this write inside the
    // NEXT attribute -- for the usual $FILE_NAME, over the low bytes of
    // its parent-directory reference, committed with a correct fixup
    // and a correct bytes_used so nothing downstream noticed. The three
    // sibling setters in this file all check; this one and the sparse
    // path did not.
    let value_length = loc.resident_value_length.unwrap_or(0) as usize;
    if value_length < SI_FILE_ATTRIBUTES + 4 {
        return Err(Error::io(format!(
            "$STANDARD_INFORMATION value is {value_length} bytes, too short to hold its \
             file attributes"
        )));
    }
    let off = data_start + SI_FILE_ATTRIBUTES;
    let current = u32::from_le_bytes([
        record[off],
        record[off + 1],
        record[off + 2],
        record[off + 3],
    ]);
    let new = if set { current | bit } else { current & !bit };
    record[off..off + 4].copy_from_slice(&new.to_le_bytes());
    Ok(())
}

// ---------------------------------------------------------------------------
// W4.1: Alternate Data Streams (named $DATA)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResidentWriteError {
    NeedsPromotion(Error),
    Other(Error),
}

impl ResidentWriteError {
    fn into_error(self) -> Error {
        match self {
            Self::NeedsPromotion(error) | Self::Other(error) => error,
        }
    }
}

impl From<Error> for ResidentWriteError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl From<String> for ResidentWriteError {
    fn from(message: String) -> Self {
        Self::Other(Error::from(message))
    }
}

impl From<crate::attr_resize::ResidentResizeError> for ResidentWriteError {
    fn from(error: crate::attr_resize::ResidentResizeError) -> Self {
        match error {
            crate::attr_resize::ResidentResizeError::Capacity(error) => Self::NeedsPromotion(error),
            crate::attr_resize::ResidentResizeError::Other(error) => Self::Other(error),
        }
    }
}

/// Create or replace a named `$DATA` stream (an Alternate Data Stream
/// in NTFS parlance) with resident data. If the stream already exists,
/// its body is overwritten (resizing the attribute as needed).
/// Otherwise a new resident named `$DATA` attribute is appended to
/// the file's MFT record.
///
/// MVP scope:
/// * Resident only — stream content must fit in the file's free MFT
///   record space. Promotion of named streams to non-resident is a
///   later step.
/// * Stream name must be non-empty.
pub fn write_named_stream_resident(
    image: &Path,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_named_stream_resident_io(&mut io, file_path, stream_name, data)
}

pub fn write_named_stream_resident_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    write_named_stream_resident_unstamped_io(io, file_path, stream_name, data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    stamp_written_io(io, rec)?;
    recharge_quota_io(io, rec)
}

/// [`write_named_stream_resident_io`] without advancing the file's times; see
/// [`stamp_written_io`].
fn write_named_stream_resident_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    let stream_name = &stored_stream_name_io(io, file_path, stream_name)?;
    if !stream_name.is_empty() {
        let rec = resolve_path_to_record_number_io(io, file_path)?;
        check_named_stream_quota_io(io, rec, stream_name, data.len() as u64)?;
    }
    write_named_stream_resident_attempt_io(io, file_path, stream_name, data)
        .map_err(ResidentWriteError::into_error)
}

/// The spelling of the file's stream that `name` names: an existing named
/// `$DATA` whose name collates equal to it under `$UpCase`, or `name`
/// itself when there is none (#494).
///
/// Stream names were matched code unit for code unit, so `s1` written to
/// a file holding `S1` made a second stream. Windows matches them
/// case-insensitively for the case-insensitive open Win32 makes by
/// default, so the two name one stream there, and it keeps the spelling
/// it was created with. The names come from the file's `$ATTRIBUTE_LIST`
/// when it has one, so a stream in an extension record is found too.
fn stored_stream_name_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    name: &str,
) -> Result<String, Error> {
    if name.is_empty() {
        return Ok(String::new());
    }
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    crate::read::stored_attribute_name_io(io, rec, AttrType::Data, name)
        .map(|stored| stored.unwrap_or_else(|| name.to_string()))
}

fn write_named_stream_resident_attempt_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), ResidentWriteError> {
    if stream_name.is_empty() {
        return Err(ResidentWriteError::Other(Error::invalid(
            "stream_name must be non-empty",
        )));
    }
    validate_stream_name(stream_name).map_err(ResidentWriteError::Other)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write_named_stream {file_path}"))
        .map_err(ResidentWriteError::Other)?;
    // Where the new stream sorts among the record's others is decided by
    // the volume's own upcase table (#467).
    let upcase = crate::upcase::UpcaseTable::load_io(io).ok();
    update_mft_record_io_typed(io, rec, |record| {
        // Existing stream?
        let existing = attr_io::find_attribute(record, AttrType::Data, Some(stream_name));
        if let Some(loc) = existing {
            if !loc.is_resident {
                return Err(ResidentWriteError::NeedsPromotion(Error::io(format!(
                    "named stream '{stream_name}' is non-resident; use write_at + grow instead"
                ))));
            }
            crate::attr_resize::set_resident_value_typed(record, loc.attr_offset, data)
                .map_err(ResidentWriteError::from)
        } else {
            let attr_id = crate::attr_resize::allocate_attribute_id(record);
            let new_attr = crate::record_build::build_named_resident_data_attribute(
                attr_id,
                stream_name,
                data,
            )?;
            crate::attr_resize::insert_attribute_collated_typed(record, &new_attr, upcase.as_ref())
                .map_err(ResidentWriteError::from)
        }
    })
}

/// High-level: write a named `$DATA` stream (alternate data stream).
/// Stays resident if the new data fits; promotes to non-resident by
/// allocating clusters and emitting a single-run mapping-pairs blob
/// otherwise. Replaces the existing stream body if one already exists.
pub fn write_named_stream(
    image: &Path,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_named_stream_io(&mut io, file_path, stream_name, data)
}

pub fn write_named_stream_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    write_named_stream_unstamped_io(io, file_path, stream_name, data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    stamp_written_io(io, rec)?;
    recharge_quota_io(io, rec)
}

/// [`write_named_stream_io`] without advancing the file's times; see
/// [`stamp_written_io`].
fn write_named_stream_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    let stream_name = &stored_stream_name_io(io, file_path, stream_name)?;
    // A STREAM THE BASE RECORD CANNOT HOLD GOES THROUGH THE FILE'S LIST.
    //
    // A third or fourth stream on a file whose record was full was refused
    // with "no room for new attribute", where Windows moves attributes to
    // extension records and names them in an `$ATTRIBUTE_LIST` (#480). A
    // file that has a list already is written through it too, so its
    // streams in extension records are found and the list stays true.
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let takes_list =
        !stream_name.is_empty() && named_stream_takes_list_io(io, rec, stream_name, data.len())?;
    if takes_list {
        validate_stream_name(stream_name)?;
        refuse_metafile_io(io, rec, &format!("write_named_stream {file_path}"))?;
        check_named_stream_quota_io(io, rec, stream_name, data.len() as u64)?;
        return write_listed_named_stream_io(io, rec, stream_name, data);
    }
    if !stream_name.is_empty() {
        validate_stream_name(stream_name)?;
        refuse_metafile_io(io, rec, &format!("write_named_stream {file_path}"))?;
        check_named_stream_quota_io(io, rec, stream_name, data.len() as u64)?;
    }
    match write_named_stream_resident_attempt_io(io, file_path, stream_name, data) {
        Ok(()) => Ok(()),
        Err(ResidentWriteError::NeedsPromotion(_)) => {
            // THE OLD STREAM GOES ONLY ONCE THE NEW ONE IS WRITTEN.
            //
            // This deleted the existing stream first, so that the
            // non-resident replacement would insert cleanly. Whenever the
            // promote then failed -- no room in the record for the new
            // header, no free run of clusters -- the call returned `Err`
            // with the stream already gone: a refused write that deleted
            // the data it was only meant to replace (#469).
            //
            // The promote replaces an existing attribute in place, and its
            // failures leave the record and the bitmap as they were. The
            // old stream's runs are read first and freed only after the
            // new attribute is written, as `delete_named_stream_io` does,
            // so its clusters cannot be handed to the new contents either.
            let rec = resolve_path_to_record_number_io(io, file_path)?;
            let (_, record) = read_mft_record_io(io, rec)?;
            let old_runs = named_stream_runs(&record, stream_name)?;
            promote_attribute_to_nonresident_io(
                io,
                file_path,
                AttrType::Data,
                Some(stream_name),
                data,
            )?;
            free_named_stream_runs_io(io, stream_name, "rewritten", old_runs)
        }
        Err(ResidentWriteError::Other(error)) => Err(error),
    }
}

/// Whether writing `data` to the stream `stream_name` of the file whose
/// base record is `rec` takes the file's `$ATTRIBUTE_LIST` (#480): the file
/// has one, or its base record has room for the stream neither resident
/// nor as the non-resident header the promotion would write.
///
/// The header's mapping pairs are those of the run the promotion would be
/// given, found the same way and before anything changes, so this agrees
/// with it to the byte. With no such run the promotion is left to report
/// that the volume is full.
fn named_stream_takes_list_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    stream_name: &str,
    data_len: usize,
) -> Result<bool, Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    if attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some() {
        return Ok(true);
    }
    let existing = attr_io::find_attribute(&record, AttrType::Data, Some(stream_name));
    let used = u32::from_le_bytes(record[0x18..0x1C].try_into().expect("4 bytes")) as usize;
    let allocated = u32::from_le_bytes(record[0x1C..0x20].try_into().expect("4 bytes")) as usize;
    let room = allocated.saturating_sub(used) + existing.as_ref().map_or(0, |l| l.attr_length);
    let name_bytes = 2 * stream_name.encode_utf16().count();
    let align8 = crate::record_build::align8;
    let resident = align8(align8(0x18 + name_bytes) + data_len);
    if existing.as_ref().is_none_or(|l| l.is_resident) && room >= resident {
        return Ok(false);
    }
    let clusters = (data_len as u64).div_ceil(params.cluster_size).max(1);
    let bm = bitmap::locate_bitmap_io(io)?;
    let Some(lcn) = bitmap::find_free_run_io(io, &bm, clusters, params.mft_lcn)? else {
        return Ok(false);
    };
    let mapping = data_runs::encode_runs(&[DataRun {
        starting_vcn: 0,
        length: clusters,
        lcn: Some(lcn),
    }])?;
    let nonresident = align8(align8(0x40 + name_bytes) + mapping.len());
    Ok(room < nonresident)
}

/// Write `data` to the stream `stream_name` of the file whose base record
/// is `rec`, through the file's `$ATTRIBUTE_LIST`, which is made when the
/// file has none (#480); see [`crate::attr_list`].
///
/// The stream is resident when it fits in an empty extension record and
/// was not already non-resident, as Windows never moves a stream back into
/// its record; otherwise its clusters are allocated and written first. A
/// rewrite frees the old stream's clusters only once the records no
/// longer name them, and a write refused before then gives back what it
/// allocated.
fn write_listed_named_stream_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    stream_name: &str,
    data: &[u8],
) -> Result<(), Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    // A SPLIT NAMED STREAM IS REWRITTEN WHOLE.
    //
    // #800 moved the extents of a split unnamed `$DATA` on a rewrite;
    // a named stream split the same way (#799) went through `find`,
    // which refuses an attribute split across records, so its rewrite
    // was refused (#805). The old extents' clusters are all freed once
    // the records no longer name them; every extent but the first goes
    // with its entry, and the first takes the new stream, split again if
    // its run list needs it.
    let extents = file.extents(AttrType::Data, stream_name)?;
    let found = extents.first();
    let mut old_runs = Vec::new();
    for extent in &extents {
        old_runs.extend(file.runs(extent)?);
    }
    let was_nonresident = found.is_some_and(|f| !f.loc.is_resident);
    let exists = found.is_some();
    file.remove_continuations(AttrType::Data, stream_name)?;
    let resident = crate::record_build::build_named_resident_data_attribute(0, stream_name, data)?;
    let extents = if !was_nonresident && resident.len() <= file.max_attribute_len() {
        vec![resident]
    } else {
        match listed_nonresident_attribute_io(
            io,
            &mut file,
            AttrType::Data,
            Some(stream_name),
            data,
        ) {
            Ok(extents) => extents,
            Err(e) => return Err(file.abandon(io, e)),
        }
    };
    let placed = place_listed_extents(io, &mut file, AttrType::Data, stream_name, exists, extents);
    if let Err(e) = placed {
        return Err(file.abandon(io, e));
    }
    file.commit(io)?;
    free_named_stream_runs_io(io, stream_name, "rewritten", old_runs)
}

/// Put `extents`, the pieces of the attribute `ty` named `name`, in the
/// records of `file`: the first where the attribute is when it `exists`,
/// else wherever [`crate::attr_list::ListedFile::add`] puts it, and each
/// continuation in an extension record with its own list entry.
fn place_listed_extents<T: BlockIo + ?Sized>(
    io: &mut T,
    file: &mut crate::attr_list::ListedFile,
    ty: AttrType,
    name: &str,
    exists: bool,
    extents: Vec<Vec<u8>>,
) -> Result<(), Error> {
    let mut extents = extents.into_iter();
    let first = extents
        .next()
        .ok_or(Error::io("an attribute with no extents"))?;
    if exists {
        file.replace(io, ty, name, first)?;
    } else {
        file.add(io, first)?;
    }
    let rest: Vec<Vec<u8>> = extents.collect();
    if rest.is_empty() {
        return Ok(());
    }
    let id = file.split_instance(ty, name)?;
    for extent in rest {
        file.add_extent(io, extent, id)?;
    }
    Ok(())
}

/// A non-resident attribute of type `ty` named `name` holding `data`, in
/// clusters allocated and written here and counted among those `file`
/// gives back if the change is abandoned. It comes back as extents with
/// ascending starting VCNs: one when its mapping pairs fit an MFT record,
/// else as many as it takes.
fn listed_nonresident_attribute_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file: &mut crate::attr_list::ListedFile,
    ty: AttrType,
    name: Option<&str>,
    data: &[u8],
) -> Result<Vec<Vec<u8>>, Error> {
    // AN EMPTY STREAM HOLDS NO CLUSTERS.
    //
    // A stream in clusters truncated to zero kept one cluster allocated
    // for no bytes, where Windows frees them all (#795). It stays
    // non-resident with no runs, the form a truncate to zero leaves on a
    // file without a list: allocated length zero, highest VCN -1, and
    // mapping pairs that are only the terminator.
    if data.is_empty() {
        let mapping = data_runs::encode_runs(&[])?;
        let attr = crate::record_build::build_nonresident_attribute(
            ty as u32, name, 0, 0, 0, 0, -1, &mapping,
        )?;
        return Ok(vec![attr]);
    }
    let params = *file.params();
    let size = data.len() as u64;
    let clusters = size.div_ceil(params.cluster_size);
    let bm = bitmap::locate_bitmap_io(io)?;
    // ONE RUN WHEN ONE FREE RUN HOLDS THE STREAM, ELSE AS MANY AS IT TAKES.
    //
    // On fragmented free space no run may be long enough, and the write
    // was refused however much space the volume had (#798). Windows places
    // such a stream in several runs; so does this, while the mapping pairs
    // still fit one record.
    let runs = match bitmap::find_free_run_io(io, &bm, clusters, params.mft_lcn)? {
        Some(lcn) => vec![(lcn, clusters)],
        None => bitmap::find_free_runs_io(io, &bm, clusters, params.mft_lcn)?
            .ok_or_else(|| Error::no_space(format!("no {clusters} free clusters")))?,
    };
    let allocated = clusters * params.cluster_size;
    let mut bytes = data.to_vec();
    bytes.resize(allocated as usize, 0);
    let mut mapped = Vec::with_capacity(runs.len());
    let mut vcn = 0u64;
    for &(lcn, count) in &runs {
        bitmap::allocate_io(io, &bm, lcn, count)?;
        file.adopt_clusters(lcn, count);
        mapped.push(DataRun {
            starting_vcn: vcn,
            length: count,
            lcn: Some(lcn),
        });
        vcn += count;
    }
    write_runs_io(io, &params, &mapped, &bytes)?;
    split_into_extents(file, ty, name, &mapped, size, allocated)
}

/// Write `bytes`, a whole number of clusters, into the clusters `runs`
/// map in VCN order, then sync.
fn write_runs_io<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    runs: &[DataRun],
    bytes: &[u8],
) -> Result<(), Error> {
    for run in runs {
        let lcn = run
            .lcn
            .ok_or_else(|| Error::io("a run to write maps no clusters"))?;
        let len = run.length * params.cluster_size;
        let at = crate::mft_io::cluster_span(params, lcn, 0, 0, len, io.size())
            .map_err(|e| e.context("write data"))?;
        let from = (run.starting_vcn * params.cluster_size) as usize;
        io.write_all_at(at, &bytes[from..from + len as usize])
            .map_err(|e| Error::io(format!("write data: {e}")))?;
    }
    io.sync()?;
    Ok(())
}

/// The attributes that map `mapped`, a stream of `size` bytes in
/// `allocated`, split into as many extents as one record each holds.
fn split_into_extents(
    file: &crate::attr_list::ListedFile,
    ty: AttrType,
    name: Option<&str>,
    mapped: &[DataRun],
    size: u64,
    allocated: u64,
) -> Result<Vec<Vec<u8>>, Error> {
    let params = *file.params();
    // A RUN LIST TOO LONG FOR ONE RECORD IS SPLIT INTO EXTENTS.
    //
    // Fragmented free space gives a stream a run per hole, and its mapping
    // pairs outgrew the record that had to hold them, so the write was
    // refused (#799). Windows splits such a run list into extents, each
    // with its own lowest and highest VCN and its own list entry; only the
    // first carries the stream's sizes, the others zero.
    let name_units = name.map_or(0, |n| n.encode_utf16().count());
    let room = file
        .max_attribute_len()
        .saturating_sub(crate::record_build::align8(64 + 2 * name_units));
    let mut extents = Vec::new();
    let mut start = 0usize;
    while start < mapped.len() {
        let lowest = mapped[start].starting_vcn;
        let mut end = start + 1;
        let mut mapping = encode_extent(&mapped[start..end], lowest)?;
        if mapping.len() > room {
            return Err(Error::no_space(format!(
                "one run's mapping pairs take {} bytes, more than an MFT record of {} holds",
                mapping.len(),
                params.file_record_size
            )));
        }
        while end < mapped.len() {
            let longer = encode_extent(&mapped[start..=end], lowest)?;
            if longer.len() > room {
                break;
            }
            mapping = longer;
            end += 1;
        }
        let highest = mapped[end - 1].starting_vcn + mapped[end - 1].length - 1;
        let (data_len, alloc_len) = if start == 0 {
            (size, allocated)
        } else {
            (0, 0)
        };
        let mut attr = crate::record_build::build_nonresident_attribute(
            ty as u32,
            name,
            0,
            data_len,
            alloc_len,
            data_len,
            highest as i64,
            &mapping,
        )?;
        attr[16..24].copy_from_slice(&lowest.to_le_bytes());
        extents.push(attr);
        start = end;
    }
    Ok(extents)
}

/// The mapping pairs of `runs`, an extent starting at VCN `lowest`.
fn encode_extent(runs: &[DataRun], lowest: u64) -> Result<Vec<u8>, Error> {
    let rebased: Vec<DataRun> = runs
        .iter()
        .map(|r| DataRun {
            starting_vcn: r.starting_vcn - lowest,
            ..*r
        })
        .collect();
    data_runs::encode_runs(&rebased)
}

/// Enumerate the names of every *named* `$DATA` stream on a file
/// (i.e. alternate data streams — excludes the unnamed primary
/// `$DATA`). Returns names in on-disk MFT record order.
///
/// The record keeps `$DATA` attributes in NTFS order -- the unnamed
/// primary first, then by name under `$UpCase` -- and this crate's
/// writers insert them that way (#467), so a volume they wrote lists
/// its streams in collation order.
///
/// Resident and non-resident streams are both reported (this is a
/// header-only walk; we don't read the bodies).
pub fn list_named_streams(image: &Path, file_path: &str) -> Result<Vec<String>, Error> {
    let mut io = PathIo::open_ro(image)?;
    list_named_streams_io(&mut io, file_path)
}

pub fn list_named_streams_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<String>, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    // A FILE WITH AN $ATTRIBUTE_LIST KEEPS STREAMS OUTSIDE ITS BASE RECORD.
    //
    // The list names every attribute instance the file has, wherever it
    // sits, so it is what this walks when there is one. Walking the base
    // record alone gave a file whose streams spilled into extension
    // records a short list and no error, while each stream still read by
    // name (#472). A stream split across records appears once per piece.
    if attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some() {
        let list = crate::read::read_attribute_value(io, rec, AttrType::AttributeList, None)?;
        let mut names: Vec<String> = Vec::new();
        for entry in crate::read::parse_attribute_list(&list)? {
            if entry.type_code != AttrType::Data as u32 {
                continue;
            }
            if let Some(name) = entry.name {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        return Ok(names);
    }
    let mut names = Vec::new();
    for loc in attr_io::iter_attributes(&record) {
        if loc.type_code != AttrType::Data as u32 {
            continue;
        }
        if loc.name_length == 0 {
            // Unnamed primary $DATA — not an ADS.
            continue;
        }
        names.push(attr_io::decode_attr_name(&record, &loc));
    }
    Ok(names)
}

/// Delete a named `$DATA` stream from a file. Fails if the stream
/// doesn't exist.
pub fn delete_named_stream(image: &Path, file_path: &str, stream_name: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    delete_named_stream_io(&mut io, file_path, stream_name)
}

pub fn delete_named_stream_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    check_quota_recharge_io(io, rec, None)?;
    delete_named_stream_unstamped_io(io, file_path, stream_name)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    stamp_written_io(io, rec)?;
    recharge_quota_io(io, rec)
}

/// [`delete_named_stream_io`] without advancing the file's times; see
/// [`stamp_written_io`].
fn delete_named_stream_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    stream_name: &str,
) -> Result<(), Error> {
    if stream_name.is_empty() {
        return Err(Error::invalid("stream_name must be non-empty"));
    }
    let stream_name = &stored_stream_name_io(io, file_path, stream_name)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("delete_named_stream {file_path}"))?;
    check_named_stream_delete_quota_io(io, rec, stream_name)?;

    // A NON-RESIDENT STREAM OWNS CLUSTERS, and removing the attribute
    // was the whole of the delete -- so the last reference to those
    // clusters went with it and `$Bitmap` still called them allocated.
    // Nothing on the volume pointed at them afterwards, so even `unlink`
    // could not reclaim them: the loss was permanent, and it happened on
    // every rewrite of a promoted stream too, because that path deletes
    // the old attribute before inserting the new one (#142).
    //
    // The runs are read BEFORE the attribute is removed, and freed after
    // the record is written -- the ordering `truncate` documents and
    // `unlink` now follows (#141): a crash between the two leaves
    // clusters marked allocated that nothing owns, never a live
    // attribute pointing at free space.
    let (_params, record_bytes) = read_mft_record_io(io, rec)?;
    // Before the lookup: on a file with an $ATTRIBUTE_LIST the stream may
    // live in an extension record, where the base record's walk would call
    // it missing. The list finds it, and loses its entry with it (#480).
    if attr_io::find_attribute(&record_bytes, AttrType::AttributeList, None).is_some() {
        let mut file = crate::attr_list::ListedFile::open(io, rec)?;
        let found = file
            .find(AttrType::Data, stream_name)?
            .ok_or_else(|| Error::not_found(format!("named stream '{stream_name}' not found")))?;
        let runs_to_free = file.runs(&found)?;
        if let Err(e) = file.remove(AttrType::Data, stream_name) {
            return Err(file.abandon(io, e));
        }
        file.commit(io)?;
        return free_named_stream_runs_io(io, stream_name, "removed", runs_to_free);
    }
    let runs_to_free = named_stream_runs(&record_bytes, stream_name)?;

    update_mft_record_io(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, Some(stream_name))
            .ok_or_else(|| Error::not_found(format!("named stream '{stream_name}' not found")))?;
        remove_attribute_at(record, loc.attr_offset, loc.attr_length)
    })?;

    free_named_stream_runs_io(io, stream_name, "removed", runs_to_free)
}

/// The allocated runs of `stream_name`, as `(lcn, clusters)`: none for a
/// resident stream or one that does not exist.
fn named_stream_runs(record_bytes: &[u8], stream_name: &str) -> Result<Vec<(u64, u64)>, Error> {
    match attr_io::find_attribute(record_bytes, AttrType::Data, Some(stream_name)) {
        Some(loc) if !loc.is_resident => {
            let mapping_offset = loc.non_resident_mapping_pairs_offset.ok_or(Error::io(
                "non-resident named stream has no mapping-pairs offset",
            ))? as usize;
            let start = loc.attr_offset + mapping_offset;
            let end = loc.attr_offset + loc.attr_length;
            if start >= end || end > record_bytes.len() {
                return Err(Error::io(format!(
                    "named stream '{stream_name}' has a mapping-pair range outside its record"
                )));
            }
            Ok(data_runs::decode_runs(&record_bytes[start..end])?
                .into_iter()
                .filter_map(|run| {
                    run.lcn
                        .filter(|_| run.length > 0)
                        .map(|lcn| (lcn, run.length))
                })
                .collect())
        }
        _ => Ok(Vec::new()),
    }
}

/// Give back the clusters a stream held before it was `done` --
/// "removed" or "rewritten" -- once the record no longer names them.
fn free_named_stream_runs_io<T: BlockIo + ?Sized>(
    io: &mut T,
    stream_name: &str,
    done: &str,
    runs: Vec<(u64, u64)>,
) -> Result<(), Error> {
    free_old_runs_io(io, &format!("the named stream '{stream_name}'"), done, runs)
}

/// Free the clusters `runs` an attribute, `what`, held before it was
/// `done`, once the records no longer name them.
fn free_old_runs_io<T: BlockIo + ?Sized>(
    io: &mut T,
    what: &str,
    done: &str,
    runs: Vec<(u64, u64)>,
) -> Result<(), Error> {
    if runs.is_empty() {
        return Ok(());
    }
    let bm = bitmap::locate_bitmap_io(io)?;
    for (lcn, n) in runs {
        bitmap::free_io(io, &bm, lcn, n).map_err(|e| {
            e.map_message(|m| {
                format!(
                    "{what} was {done}, but freeing its old clusters \
                     [{lcn}..{}] failed ({m}): those clusters are still marked allocated \
                     and nothing owns them now",
                    lcn + n
                )
            })
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// W2.2: promote resident $DATA to non-resident (optionally writing new content)
// ---------------------------------------------------------------------------

/// Promote a file's resident `$DATA` to non-resident, setting its
/// content to `new_data`. Allocates clusters, writes data, rewrites
/// the attribute header as non-resident.
///
/// Useful on its own (e.g. as a staging step) but also the building
/// block for `write_file_contents` that transparently dispatches
/// between resident + non-resident.
pub fn promote_resident_data_to_nonresident(
    image: &Path,
    file_path: &str,
    new_data: &[u8],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    promote_resident_data_to_nonresident_io(&mut io, file_path, new_data)
}

pub fn promote_resident_data_to_nonresident_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<(), Error> {
    promote_resident_data_to_nonresident_unrefreshed_io(io, file_path, new_data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    finish_data_write_io(io, rec)
}

/// [`promote_resident_data_to_nonresident_io`] without the refresh of the size the file's directory
/// entries carry; see [`refresh_directory_entry_sizes_io`].
fn promote_resident_data_to_nonresident_unrefreshed_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write {file_path}"))?;
    promote_resident_record_data_io(io, rec, new_data)
}

/// Move the resident unnamed `$DATA` of the file whose base record is `rec`
/// into newly allocated clusters holding `new_data`. The caller has already
/// refused a metafile.
fn promote_resident_record_data_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    new_data: &[u8],
) -> Result<(), Error> {
    let (params, record) = read_mft_record_io(io, rec)?;
    let cluster_size = params.cluster_size;

    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    if !loc.is_resident {
        return Err(Error::io("$DATA is already non-resident"));
    }

    // Allocate clusters for the new data.
    let new_size = new_data.len() as u64;
    let n_clusters = new_size.div_ceil(cluster_size).max(1);
    check_promote_quota_io(
        io,
        rec,
        &record,
        params.file_record_size,
        cluster_size,
        n_clusters,
    )?;
    let bm = crate::bitmap::locate_bitmap_io(io)?;
    let new_lcn = crate::bitmap::find_free_run_io(io, &bm, n_clusters, params.mft_lcn)?
        .ok_or_else(|| {
            Error::no_space(format!("no contiguous free run of {n_clusters} clusters"))
        })?;
    crate::bitmap::allocate_io(io, &bm, new_lcn, n_clusters)?;
    let allocated_length = n_clusters * cluster_size;

    // EVERYTHING BELOW THE ALLOCATION IS FALLIBLE AND ROLLED BACK ONCE.
    //
    // Four of the error paths below already gave the clusters back, one
    // per hand-written `let _ = free_io(...)`. `encode_runs` and the
    // record replacement did not: both returned through `?`, leaving
    // `n_clusters` marked in use with nothing on the volume naming them.
    // Splitting at the allocation is the shape `write_sparse_file_io`
    // already moved to, and it is what makes one test of one failure
    // path exercise the rollback for every path. See #251.
    match promote_data_commit_io(
        io,
        &params,
        rec,
        new_data,
        new_lcn,
        n_clusters,
        allocated_length,
        loc.attribute_id,
    ) {
        Ok(()) => Ok(()),
        Err(e) => Err(undo_cluster_allocation_io(
            io,
            &bm,
            &[(new_lcn, n_clusters)],
            e,
        )),
    }
}

/// The part of [`promote_resident_data_to_nonresident_io`] that runs after the allocation, with every
/// failure as a `?`.
///
/// Split out so the rollback has exactly one site; see
/// `undo_cluster_allocation_io`.
#[allow(clippy::too_many_arguments)]
fn promote_data_commit_io<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    rec: u64,
    new_data: &[u8],
    new_lcn: u64,
    n_clusters: u64,
    allocated_length: u64,
    attr_id: u16,
) -> Result<(), Error> {
    let new_size = new_data.len() as u64;
    {
        // Checked and bounded by the volume and the device; see
        // `mft_io::cluster_span`. The LCN comes from
        // `bitmap::find_free_run_io`, which searches the range $Bitmap
        // declares for itself -- so a bitmap whose length field says the
        // volume is larger than it is hands back a cluster the volume
        // does not have, and on a file-backed image `write_all_at`
        // silently extends the file rather than failing. The caller
        // gives the allocation back on any error from here down, so a
        // rejected write does not leave the clusters marked in use.
        let disk_offset =
            crate::mft_io::cluster_span(params, new_lcn, 0, 0, allocated_length, io.size())
                .map_err(|e| e.context("write data"))?;
        io.write_all_at(disk_offset, new_data)
            .map_err(|e| format!("write data: {e}"))?;
        let pad = (allocated_length - new_size) as usize;
        if pad > 0 {
            let zeros = vec![0u8; pad];
            io.write_all_at(disk_offset + new_size, &zeros)
                .map_err(|e| format!("write zero-pad: {e}"))?;
        }
        io.sync().map_err(|e| format!("fsync data: {e}"))?;
    }

    // Build mapping_pairs (single run).
    let runs = vec![DataRun {
        starting_vcn: 0,
        length: n_clusters,
        lcn: Some(new_lcn),
    }];
    let mapping_pairs = data_runs::encode_runs(&runs)?;

    // HIGHEST VCN IS DERIVED FROM THE RUNS, NOT FROM THE SIZE.
    //
    // This used to read `if new_size == 0 { -1 } else { n_clusters - 1 }`,
    // and `-1` is the encoding for "this attribute maps no clusters" —
    // which was a lie here, because the `.max(1)` above allocates a
    // cluster and the run list below covers it whatever the size is. The
    // header then said three different things: `HighestVcn` no clusters,
    // `AllocatedLength` one cluster, and the mapping pairs one run.
    //
    // `ntfs.sys` validates `HighestVcn` against the mapping pairs when it
    // opens a non-resident attribute and fails the mismatch with
    // STATUS_FILE_CORRUPT_ERROR; chkdsk reports the attribute record as
    // corrupt and may delete the `$DATA`, taking the file's contents with
    // it. The file that reached this was one truncated to zero and then
    // promoted, which a user would reasonably expect to be the safest
    // case there is.
    //
    // Computing it from `runs` — the same vector encoded just above — is
    // what stops the two drifting apart again. It also stays correct on
    // its own if a later change emits no runs at all, because the sum is
    // then zero and this is `-1`, which is what `-1` actually means.
    let clusters_covered: u64 = runs.iter().map(|r| r.length).sum();
    let last_vcn = clusters_covered as i64 - 1;
    let new_attr_bytes = crate::record_build::build_nonresident_data_attribute(
        attr_id,
        new_size,
        allocated_length,
        new_size, // initialized_length = data_length for fully-written new data
        last_vcn,
        &mapping_pairs,
    )?;

    // Replace $DATA in the MFT record.
    let replace_res = update_mft_record_io(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or_else(|| Error::io("$DATA vanished during RMW"))?;
        crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr_bytes)
    });
    replace_res.map_err(|e| e.context("replace $DATA"))?;

    Ok(())
}

/// Write `data` as a **sparse** non-resident `$DATA` stream: cluster-aligned
/// all-zero regions become holes (no clusters allocated, read back as zeros);
/// only non-zero regions consume clusters. Sets the attribute SPARSE flag
/// (`0x8000`) and `FILE_ATTRIBUTE_SPARSE_FILE` (`0x200`) on
/// `$STANDARD_INFORMATION`.
///
/// MVP precondition: the file's current `$DATA` must be resident (same as
/// [`promote_resident_data_to_nonresident`]). On any failure, every cluster
/// allocation made here is rolled back.
pub fn write_sparse_file(image: &Path, file_path: &str, data: &[u8]) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    write_sparse_file_io(&mut io, file_path, data)
}

pub fn write_sparse_file_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    data: &[u8],
) -> Result<(), Error> {
    write_sparse_file_unrefreshed_io(io, file_path, data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    finish_data_write_io(io, rec)
}

/// [`write_sparse_file_io`] without the refresh of the size the file's directory
/// entries carry; see [`refresh_directory_entry_sizes_io`].
fn write_sparse_file_unrefreshed_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    data: &[u8],
) -> Result<(), Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write_sparse_file {file_path}"))?;
    let (params, record) = read_mft_record_io(io, rec)?;
    let cluster_size = params.cluster_size;

    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    if !loc.is_resident {
        return Err(Error::io(
            "write_sparse_file: $DATA is already non-resident (MVP)",
        ));
    }
    let attr_id = loc.attribute_id;

    // A whole sparse unit at a time, as Windows lays a sparse file out (#512).
    let segments = crate::sparse::plan_sparse_units(data, cluster_size);
    // Work out the charge the sparse stream's full VCN span would incur
    // before allocating or changing anything, so an enforced hard limit or
    // unchargeable owner refuses with the volume unchanged (#1586).
    let covered_clusters: u64 = segments
        .iter()
        .map(|segment| match segment {
            crate::sparse::SparseSegment::Hole { clusters, .. }
            | crate::sparse::SparseSegment::Data { clusters, .. } => *clusters,
        })
        .sum();
    let full_allocated_length = covered_clusters
        .checked_mul(cluster_size)
        .ok_or_else(|| Error::io("quota: sparse allocation overflows"))?;
    check_sparse_quota_recharge_io(
        io,
        rec,
        &record,
        params.file_record_size,
        full_allocated_length,
    )?;

    let bm = crate::bitmap::locate_bitmap_io(io)?;

    // Every cluster this call has taken, so a failure anywhere below can
    // give them all back.
    //
    // The rollback used to be a closure invoked at **ten** separate
    // error paths, each spelled `free_all(io, &allocated); return
    // Err(...)`. Every one of them was correct, and none of them had a
    // test: removing any single one left the whole suite green. That is
    // the shape an eleventh omission hides in — and B4, the torn
    // rename, is what happens when one is actually forgotten.
    //
    // Now the work happens in `write_sparse_file_inner`, which uses `?`
    // throughout, and the rollback happens once, here. One test of one
    // failure path exercises the rollback for all of them, because
    // there is only one.
    let mut allocated: Vec<(u64, u64)> = Vec::new();
    let outcome = write_sparse_file_inner(
        io,
        rec,
        &params,
        &bm,
        data,
        &segments,
        attr_id,
        &mut allocated,
    );
    match outcome {
        Ok(()) => Ok(()),
        // Through the shared helper, so a rollback that itself fails is
        // reported rather than dropped -- this site spelled it
        // `let _ = free_io(...)` too. See #146.
        Err(e) => Err(undo_cluster_allocation_io(io, &bm, &allocated, e)),
    }
}

/// The body of [`write_sparse_file_io`], with every failure as a `?`.
///
/// `allocated` is the caller's, so the clusters taken before a failure
/// are still visible to it afterwards. That is the whole reason this is
/// a separate function rather than a block: the rollback needs the list
/// after the error, and `?` discards everything local.
#[allow(clippy::too_many_arguments)]
fn write_sparse_file_inner<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    params: &crate::mft_io::BootParams,
    bm: &crate::bitmap::BitmapLocation,
    data: &[u8],
    segments: &[crate::sparse::SparseSegment],
    attr_id: u16,
    allocated: &mut Vec<(u64, u64)>,
) -> Result<(), Error> {
    let cluster_size = params.cluster_size;
    // Allocate one contiguous run per Data segment, write its bytes, and
    // record (lcn, n) for rollback. Holes allocate nothing.
    let mut data_lcns: Vec<u64> = Vec::new();
    let mut hint = params.mft_lcn;
    for seg in segments {
        let crate::sparse::SparseSegment::Data {
            clusters,
            byte_start,
            byte_len,
            ..
        } = seg
        else {
            continue; // holes: nothing to allocate or write
        };
        let n = *clusters;
        let lcn = crate::bitmap::find_free_run_io(io, bm, n, hint)?
            .ok_or_else(|| Error::no_space(format!("no contiguous free run of {n} clusters")))?;
        crate::bitmap::allocate_io(io, bm, lcn, n)
            .map_err(|e| e.context(format!("allocate {n}@{lcn}")))?;
        allocated.push((lcn, n));
        data_lcns.push(lcn);
        hint = lcn + n;

        // Checked and bounded by the volume and the device; see
        // `mft_io::cluster_span`. `?` here unwinds through the caller's
        // rollback, which frees every cluster this call has taken.
        let disk = crate::mft_io::cluster_span(params, lcn, 0, 0, n * cluster_size, io.size())?;
        io.write_all_at(disk, &data[*byte_start..*byte_start + *byte_len])
            .map_err(|e| format!("write data segment: {e}"))?;
        // Zero-pad the last (possibly partial) cluster of the run.
        let pad = (n * cluster_size) as usize - *byte_len;
        if pad > 0 {
            let zeros = vec![0u8; pad];
            io.write_all_at(disk + *byte_len as u64, &zeros)
                .map_err(|e| format!("write zero-pad: {e}"))?;
        }
    }
    io.sync().map_err(|e| format!("fsync data: {e}"))?;

    let runs = crate::sparse::build_runs(segments, &data_lcns)?;
    // encode_runs can fail at runtime (length > i63, LCN delta overflow,
    // VCN overflow); roll back the cluster allocations like every other
    // error path here, so a failure never leaks $Bitmap clusters.
    let mapping_pairs = data_runs::encode_runs(&runs)?;

    // Sparse attributes carry two distinct size fields: `allocated_size`
    // (0x28) is the FULL VCN-span (holes included); `total_allocated`
    // (0x40) is only the real (non-hole) cluster bytes — the on-disk
    // footprint. See build_sparse_nonresident_data_attribute.
    //
    // AND BOTH OF THIS ONE'S VCN-SPAN FIELDS COME FROM `runs`, NOT FROM A
    // COUNT.
    //
    // This is the third site of the defect #211 fixed at the two promote
    // paths: `HighestVcn` was `total_clusters - 1` while the mapping
    // pairs came from `runs`, four lines apart -- two expressions for one
    // fact, which is the shape that PR argued against. `full_allocated_length`
    // had the identical shape, `total_clusters * cluster_size` where the
    // VCN span is what `runs` covers.
    //
    // It was correct, and correct by coincidence: `plan_sparse_segments`
    // loops `while vcn < total_clusters` and emits a segment for every
    // cluster including trailing holes, so `sum(runs.length) ==
    // total_clusters` -- and both the segmenter and this call site derive
    // `total_clusters` from `data.len()` the same way. Two independent
    // derivations agreeing is exactly the standing the promote sites had
    // before the empty-value case made them disagree.
    //
    // The undefended direction was measured on #211 and is why this
    // matters: with the same off-by-one injected at the fixed sites a
    // test fails immediately, and injected here the entire library suite
    // stayed green while the record being written is one `ntfs.sys`
    // rejects with STATUS_FILE_CORRUPT_ERROR and chkdsk reports as a
    // corrupt attribute record. See #239.
    let clusters_covered: u64 = runs.iter().map(|r| r.length).sum();
    let full_allocated_length = clusters_covered * cluster_size;
    let total_allocated_length = crate::sparse::allocated_clusters(segments) * cluster_size;
    let data_size = data.len() as u64;
    let last_vcn = clusters_covered as i64 - 1;

    let new_attr_bytes = crate::record_build::build_sparse_nonresident_data_attribute_with_unit(
        None,
        attr_id,
        data_size,
        full_allocated_length,
        total_allocated_length,
        data_size, // initialized_length: holes within it read as zeros
        last_vcn,
        &mapping_pairs,
        crate::sparse::sparse_compression_unit(cluster_size),
    )?;

    // In one RMW: set FILE_ATTRIBUTE_SPARSE_FILE on $STANDARD_INFORMATION
    // (in place, no shift) then replace the resident $DATA with the new
    // non-resident sparse attribute.
    update_mft_record_io(io, rec, |record| {
        let si = attr_io::find_attribute(record, AttrType::StandardInformation, None)
            .ok_or(Error::io("$STANDARD_INFORMATION not found"))?;
        let si_val = attr_io::resident_value_start(&si)
            .ok_or(Error::io("$STANDARD_INFORMATION not resident"))?;
        // The value has to reach its own file-attributes word; see
        // `set_si_file_attributes_bit`. Without this the write landed
        // in the next attribute.
        if (si.resident_value_length.unwrap_or(0) as usize) < SI_FILE_ATTRIBUTES + 4 {
            return Err(Error::io(
                "$STANDARD_INFORMATION is too short to hold its file attributes",
            ));
        }
        let fa_off = si_val + SI_FILE_ATTRIBUTES;
        let fa = u32::from_le_bytes([
            record[fa_off],
            record[fa_off + 1],
            record[fa_off + 2],
            record[fa_off + 3],
        ]);
        record[fa_off..fa_off + 4]
            .copy_from_slice(&(fa | crate::sparse::FILE_ATTRIBUTE_SPARSE_FILE).to_le_bytes());

        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or(Error::io("$DATA vanished during RMW"))?;
        crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr_bytes)
    })
    .map_err(|e| e.context("replace $DATA"))
}

/// Replace a file's unnamed `$DATA` with `new_data`, whatever it holds now:
/// the new content and nothing of the old, at exactly `new_data.len()`
/// bytes. Returns the new size.
///
/// A resident `$DATA` goes through [`write_file_contents_io`], which keeps
/// it resident or promotes it. A non-resident one stays non-resident: it
/// is shrunk ([`truncate_io`]) or grown ([`grow_nonresident_io`]) to the new
/// length first, and the bytes are then written over it from offset 0
/// ([`write_at_io`], which moves `initialized_length` up to what it
/// wrote). The resize comes first so that a failed grow leaves the old
/// content in place rather than half of the new -- except where the new run
/// fits on the volume but its mapping pairs do not fit in the attribute,
/// and the file is emptied to grow as one run; if THAT fails too, the file
/// is left empty and the error says so. Any other failed grow (no room on
/// the volume, above all) keeps the old content.
pub fn replace_file_contents_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("replace_file_contents {file_path}"))?;
    // A FILE WITH AN $ATTRIBUTE_LIST IS REPLACED THROUGH IT.
    //
    // Its unnamed `$DATA` may be held only in an extension record, and the
    // base record's walk below called it missing, so `fs.ntfs write`
    // refused the file (#1347). The listed writer replaces it where the
    // list keeps it, as a whole rewrite does (#788).
    if listed_regular_file_io(io, rec)? {
        return write_file_contents_io(io, file_path, new_data);
    }
    let (_, record) = crate::mft_io::read_mft_record_io(io, rec)?;
    let loc = attr_io::find_attribute(&record, AttrType::Data, None)
        .ok_or_else(|| Error::io(format!("{file_path} has no unnamed $DATA")))?;
    if loc.is_resident {
        return write_file_contents_io(io, file_path, new_data);
    }
    let old = loc
        .non_resident_value_length
        .ok_or(Error::io("missing non-resident value_length"))?;
    let new = new_data.len() as u64;
    if new < old {
        truncate_io(io, file_path, new)?;
    } else if new > old {
        // In place first, which keeps the old content if it fails. A grow
        // that has to append a second run can outgrow the room the
        // attribute has for its mapping pairs; emptied first, the file
        // grows as ONE run, which needs no more room than it had. Only
        // that failure is retried: emptying the file for any other one
        // (a volume with no room, above all) would lose its content for a
        // retry that fails the same way.
        if let Err(in_place) = grow_nonresident_io(io, file_path, new) {
            if !in_place.contains(MAPPING_CAPACITY_EXCEEDED) {
                return Err(in_place.context(format!("grow to {new} bytes")));
            }
            truncate_io(io, file_path, 0)?;
            grow_nonresident_io(io, file_path, new).map_err(|e| {
                e.map_message(|m| {
                    format!(
                        "grow to {new} bytes: {in_place}; and emptied to grow as one run: {m} \
                         (the file is now empty)"
                    )
                })
            })?;
        }
    }
    write_at_io(io, file_path, 0, new_data)?;
    Ok(new)
}

/// High-level: write `new_data` as the entire content of the file.
/// Dispatches between resident rewrite and promotion-to-non-resident
/// based on whether the data still fits inside the MFT record.
///
/// The dispatcher attempts a resident write first and retries with promotion
/// only when the resident writer returns its typed capacity outcome.
pub fn write_file_contents(image: &Path, file_path: &str, new_data: &[u8]) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    write_file_contents_io(&mut io, file_path, new_data)
}

pub fn write_file_contents_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    check_quota_recharge_io(io, rec, Some(new_data.len() as u64))?;
    let written = write_file_contents_unrefreshed_io(io, file_path, new_data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    finish_data_write_io(io, rec)?;
    Ok(written)
}

/// [`write_file_contents_io`] without the refresh of the size the file's directory
/// entries carry; see [`refresh_directory_entry_sizes_io`].
fn write_file_contents_unrefreshed_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    // A $DATA THAT IS ALREADY NON-RESIDENT IS REPLACED IN PLACE.
    //
    // The resident attempt reports `NeedsPromotion` for it, and the
    // promotion refuses an attribute that is not resident: every save
    // after the first one that promoted the file failed with "$DATA is
    // already non-resident" (#470). `replace_file_contents_io` resizes it
    // and writes the new bytes over it, and never calls back here for a
    // non-resident `$DATA`.
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    let (_, record) = read_mft_record_io(io, rec)?;
    // A FILE WITH AN $ATTRIBUTE_LIST IS WRITTEN THROUGH IT.
    //
    // Windows keeps the unnamed `$DATA` in an extension record too, where
    // the base record's walk called it missing, and the base record of a
    // listed file may have no room for it to grow (#788, part of #663).
    // A directory keeps the base-record path, as `ListedFile` does not
    // move a directory's attributes.
    let is_directory =
        crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    if !is_directory && attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some() {
        refuse_metafile_io(io, rec, &format!("write {file_path}"))?;
        return write_listed_unnamed_data_io(io, rec, new_data);
    }
    if attr_io::find_attribute(&record, AttrType::Data, None).is_some_and(|loc| !loc.is_resident) {
        return replace_file_contents_io(io, file_path, new_data);
    }
    match write_resident_contents_attempt_io(io, file_path, new_data) {
        Ok(n) => Ok(n),
        // A base record too full to hold even the stream's non-resident
        // form gains a list, which moves the named streams out (#788).
        Err(ResidentWriteError::NeedsPromotion(_))
            if !is_directory && !holds_nonresident_data(&record) =>
        {
            refuse_metafile_io(io, rec, &format!("write {file_path}"))?;
            write_listed_unnamed_data_io(io, rec, new_data)
        }
        Err(ResidentWriteError::NeedsPromotion(_)) => {
            promote_resident_data_to_nonresident_io(io, file_path, new_data)?;
            Ok(new_data.len() as u64)
        }
        Err(ResidentWriteError::Other(error)) => Err(error),
    }
}

/// The most bytes an unnamed non-resident `$DATA` of one run takes: its
/// 0x40-byte header and mapping pairs of at most 18 bytes (a header byte,
/// eight of length, eight of offset, the terminator), aligned to 8.
const ONE_RUN_NONRESIDENT_DATA_MAX: usize = 0x58;

/// Whether `record` has room for its unnamed `$DATA` to be replaced by a
/// non-resident one of one run.
fn holds_nonresident_data(record: &[u8]) -> bool {
    let used = u32::from_le_bytes(record[0x18..0x1C].try_into().expect("4 bytes")) as usize;
    let allocated = u32::from_le_bytes(record[0x1C..0x20].try_into().expect("4 bytes")) as usize;
    let held = attr_io::find_attribute(record, AttrType::Data, None).map_or(0, |l| l.attr_length);
    allocated.saturating_sub(used) + held >= ONE_RUN_NONRESIDENT_DATA_MAX
}

/// Write `data` as the whole unnamed `$DATA` of the file whose base record
/// is `rec`, through the file's `$ATTRIBUTE_LIST`, which is made when the
/// file has none (#788); see [`crate::attr_list`].
///
/// As a named stream does ([`write_listed_named_stream_io`]): the stream
/// stays where it is while its record holds it, resident while it fits an
/// empty record and was not already in clusters, and otherwise goes into
/// newly allocated clusters, the old ones freed only once the records no
/// longer name them. A compressed, encrypted or sparse stream is refused
/// before anything is written, as rewriting it plain would drop what makes
/// it so.
fn write_listed_unnamed_data_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    data: &[u8],
) -> Result<u64, Error> {
    let mut file = crate::attr_list::ListedFile::open(io, rec)?;
    // A STREAM SPLIT INTO EXTENTS IS REWRITTEN WHOLE.
    //
    // A stream whose run list outgrew one record is split into extents
    // across records (#799), and `find` refused it, so a rewrite, a write
    // at an offset and a truncate of it were refused (#800). The old
    // extents' clusters are all freed once the records no longer name
    // them; every extent but the first goes with its entry, and the first
    // takes the new stream, split again if its run list needs it.
    let extents = file.extents(AttrType::Data, "")?;
    let found = extents
        .first()
        .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
    let attr = file.attribute_bytes(found);
    let at = attr_io::attr_off::FLAGS;
    let flags = u16::from_le_bytes([attr[at], attr[at + 1]]);
    if flags & attr_io::attr_flags::TRANSFORMED != 0 {
        return Err(Error::refused(format!(
            "record {rec}: its unnamed $DATA is {}, and a rewrite through the \
             $ATTRIBUTE_LIST writes it plain",
            attr_io::describe_transform_flags(flags)
        )));
    }
    let mut old_runs = Vec::new();
    for extent in &extents {
        old_runs.extend(file.runs(extent)?);
    }
    let was_nonresident = !found.loc.is_resident;
    // A STREAM IN CLUSTERS IS REWRITTEN IN THE CLUSTERS IT HAS.
    //
    // The new value went into new clusters before the old ones were freed,
    // so a write of a few bytes into a listed stream needed free space the
    // size of the whole stream, and was refused on a volume without it
    // (#1347). The clusters the stream already maps now take the new value,
    // in VCN order; the volume is asked only for the clusters it grows by,
    // and those past a shorter end are freed. A stream whose runs cannot be
    // reused as they are -- a hole among them, or extents that do not
    // cover it end to end -- is still copied whole. A failure after the
    // clusters are written leaves the records as they were, naming the same
    // clusters, which then hold the bytes written, as a write at an offset
    // into a file without a list does.
    let in_place = if was_nonresident && !data.is_empty() {
        reusable_runs(&file, &extents)?
    } else {
        None
    };
    file.remove_continuations(AttrType::Data, "")?;
    let (extents, freed) = if let Some(old) = in_place {
        match listed_rewrite_in_place_io(io, &mut file, AttrType::Data, None, &old, data) {
            Ok(done) => done,
            Err(e) => return Err(file.abandon(io, e)),
        }
    } else {
        let resident =
            crate::record_build::build_resident_unnamed_attribute(AttrType::Data as u32, 0, data)?;
        let extents = if !was_nonresident && resident.len() <= file.max_attribute_len() {
            vec![resident]
        } else {
            match listed_nonresident_attribute_io(io, &mut file, AttrType::Data, None, data) {
                Ok(extents) => extents,
                Err(e) => return Err(file.abandon(io, e)),
            }
        };
        (extents, old_runs)
    };
    if let Err(e) = place_listed_extents(io, &mut file, AttrType::Data, "", true, extents) {
        return Err(file.abandon(io, e));
    }
    file.commit(io)?;
    free_old_runs_io(io, "the unnamed $DATA", "rewritten", freed)?;
    Ok(data.len() as u64)
}

/// The runs of a non-resident attribute held in `extents`, in VCN order,
/// when they can take a new value where they are: every run maps
/// clusters, and each extent starts at the VCN the one before it ended.
/// `None` when they cannot.
fn reusable_runs(
    file: &crate::attr_list::ListedFile,
    extents: &[crate::attr_list::Found],
) -> Result<Option<Vec<DataRun>>, Error> {
    let mut runs = Vec::new();
    let mut vcn = 0u64;
    for extent in extents {
        if extent.loc.is_resident {
            return Ok(None);
        }
        let attr = file.attribute_bytes(extent);
        let Some(lowest) = attr
            .get(16..24)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        else {
            return Ok(None);
        };
        if lowest != vcn {
            return Ok(None);
        }
        let Some(mpo) = extent
            .loc
            .non_resident_mapping_pairs_offset
            .map(usize::from)
        else {
            return Ok(None);
        };
        let Some(mapping) = attr.get(mpo..) else {
            return Ok(None);
        };
        for run in data_runs::decode_runs(mapping)? {
            if run.lcn.is_none() || run.length == 0 {
                return Ok(None);
            }
            runs.push(DataRun {
                starting_vcn: vcn,
                ..run
            });
            vcn += run.length;
        }
    }
    Ok(Some(runs))
}

/// The extents that map a stream rewritten in place, and the old clusters
/// past its new end, as `(lcn, count)`.
type InPlaceRewrite = (Vec<Vec<u8>>, Vec<(u64, u64)>);

/// Write `data` into the clusters `old` maps, as far as they go, then into
/// as many new clusters as it needs past them (#1347). Returns the extents
/// that map the result and the old clusters past its end, to be freed once
/// the records no longer name them.
fn listed_rewrite_in_place_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file: &mut crate::attr_list::ListedFile,
    ty: AttrType,
    name: Option<&str>,
    old: &[DataRun],
    data: &[u8],
) -> Result<InPlaceRewrite, Error> {
    let params = *file.params();
    let size = data.len() as u64;
    let clusters = size.div_ceil(params.cluster_size);
    let mut mapped: Vec<DataRun> = Vec::with_capacity(old.len());
    let mut freed = Vec::new();
    let mut vcn = 0u64;
    for run in old {
        let lcn = run
            .lcn
            .ok_or_else(|| Error::io("a reused run maps no clusters"))?;
        let keep = run.length.min(clusters - vcn);
        if keep > 0 {
            mapped.push(DataRun {
                starting_vcn: vcn,
                length: keep,
                lcn: Some(lcn),
            });
            vcn += keep;
        }
        if keep < run.length {
            freed.push((lcn + keep, run.length - keep));
        }
    }
    if vcn < clusters {
        let more = clusters - vcn;
        let bm = bitmap::locate_bitmap_io(io)?;
        let runs = match bitmap::find_free_run_io(io, &bm, more, params.mft_lcn)? {
            Some(lcn) => vec![(lcn, more)],
            None => bitmap::find_free_runs_io(io, &bm, more, params.mft_lcn)?
                .ok_or_else(|| Error::no_space(format!("no {more} free clusters")))?,
        };
        for (lcn, count) in runs {
            bitmap::allocate_io(io, &bm, lcn, count)?;
            file.adopt_clusters(lcn, count);
            match mapped.last_mut() {
                Some(last) if last.lcn.map(|l| l + last.length) == Some(lcn) => {
                    last.length += count
                }
                _ => mapped.push(DataRun {
                    starting_vcn: vcn,
                    length: count,
                    lcn: Some(lcn),
                }),
            }
            vcn += count;
        }
    }
    let allocated = clusters * params.cluster_size;
    let mut bytes = data.to_vec();
    bytes.resize(allocated as usize, 0);
    write_runs_io(io, &params, &mapped, &bytes)?;
    let extents = split_into_extents(file, ty, name, &mapped, size, allocated)?;
    Ok((extents, freed))
}

/// Generalized non-resident promotion for any attribute type + optional
/// name. Allocates clusters, writes `new_data` (zero-padded to cluster
/// boundary), then replaces the existing resident attribute with a
/// non-resident one. If no existing attribute of that `(type, name)`
/// exists, a fresh non-resident attribute is inserted.
///
/// Used by §2.3 to grow named `$DATA`, `$REPARSE_POINT`, and `$EA`
/// past resident capacity.
pub fn promote_attribute_to_nonresident(
    image: &Path,
    file_path: &str,
    attr_type: AttrType,
    attr_name: Option<&str>,
    new_data: &[u8],
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    promote_attribute_to_nonresident_io(&mut io, file_path, attr_type, attr_name, new_data)
}

pub fn promote_attribute_to_nonresident_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    attr_type: AttrType,
    attr_name: Option<&str>,
    new_data: &[u8],
) -> Result<(), Error> {
    // A named $DATA stream is a stream the caller named; any other
    // attribute's name is the crate's own ($I30 and the like).
    if let (AttrType::Data, Some(name)) = (attr_type, attr_name) {
        validate_stream_name(name)?;
    }
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write {file_path}"))?;
    let (params, _) = read_mft_record_io(io, rec)?;
    let cluster_size = params.cluster_size;

    let new_size = new_data.len() as u64;
    let n_clusters = new_size.div_ceil(cluster_size).max(1);
    let bm = crate::bitmap::locate_bitmap_io(io)?;
    let new_lcn = crate::bitmap::find_free_run_io(io, &bm, n_clusters, params.mft_lcn)?
        .ok_or_else(|| {
            Error::no_space(format!("no contiguous free run of {n_clusters} clusters"))
        })?;
    crate::bitmap::allocate_io(io, &bm, new_lcn, n_clusters)?;
    let allocated_length = n_clusters * cluster_size;

    // EVERYTHING BELOW THE ALLOCATION IS FALLIBLE AND ROLLED BACK ONCE.
    //
    // Four of the error paths below already gave the clusters back, one
    // per hand-written `let _ = free_io(...)`. `encode_runs` and the
    // record replacement did not: both returned through `?`, leaving
    // `n_clusters` marked in use with nothing on the volume naming them.
    // Splitting at the allocation is the shape `write_sparse_file_io`
    // already moved to, and it is what makes one test of one failure
    // path exercise the rollback for every path. See #251.
    match promote_attribute_commit_io(
        io,
        &params,
        rec,
        new_data,
        new_lcn,
        n_clusters,
        allocated_length,
        attr_type,
        attr_name,
    ) {
        Ok(()) => Ok(()),
        Err(e) => Err(undo_cluster_allocation_io(
            io,
            &bm,
            &[(new_lcn, n_clusters)],
            e,
        )),
    }
}

/// The part of [`promote_attribute_to_nonresident_io`] that runs after the allocation, with every
/// failure as a `?`.
///
/// Split out so the rollback has exactly one site; see
/// `undo_cluster_allocation_io`.
#[allow(clippy::too_many_arguments)]
fn promote_attribute_commit_io<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    rec: u64,
    new_data: &[u8],
    new_lcn: u64,
    n_clusters: u64,
    allocated_length: u64,
    attr_type: AttrType,
    attr_name: Option<&str>,
) -> Result<(), Error> {
    let new_size = new_data.len() as u64;
    {
        // Checked and bounded by the volume and the device; see
        // `mft_io::cluster_span`. The LCN comes from
        // `bitmap::find_free_run_io`, which searches the range $Bitmap
        // declares for itself -- so a bitmap whose length field says the
        // volume is larger than it is hands back a cluster the volume
        // does not have, and on a file-backed image `write_all_at`
        // silently extends the file rather than failing. The caller
        // gives the allocation back on any error from here down, so a
        // rejected write does not leave the clusters marked in use.
        let disk_offset =
            crate::mft_io::cluster_span(params, new_lcn, 0, 0, allocated_length, io.size())
                .map_err(|e| e.context("write data"))?;
        io.write_all_at(disk_offset, new_data)
            .map_err(|e| format!("write data: {e}"))?;
        let pad = (allocated_length - new_size) as usize;
        if pad > 0 {
            let zeros = vec![0u8; pad];
            io.write_all_at(disk_offset + new_size, &zeros)
                .map_err(|e| format!("write zero-pad: {e}"))?;
        }
        io.sync().map_err(|e| format!("fsync data: {e}"))?;
    }

    let runs = vec![DataRun {
        starting_vcn: 0,
        length: n_clusters,
        lcn: Some(new_lcn),
    }];
    let mapping_pairs = data_runs::encode_runs(&runs)?;

    // Same derivation as `promote_resident_data_to_nonresident_io`; see
    // the note there for why it is computed from the runs.
    let clusters_covered: u64 = runs.iter().map(|r| r.length).sum();
    let last_vcn = clusters_covered as i64 - 1;

    // As in the resident write: the volume's upcase table orders a named
    // attribute among the others of its type (#467).
    let upcase = crate::upcase::UpcaseTable::load_io(io).ok();
    let replace_res = update_mft_record_io(io, rec, |record| {
        let attr_id = match attr_io::find_attribute(record, attr_type, attr_name) {
            Some(loc) => loc.attribute_id,
            None => crate::attr_resize::allocate_attribute_id(record),
        };
        let new_attr_bytes = crate::record_build::build_nonresident_attribute(
            attr_type as u32,
            attr_name,
            attr_id,
            new_size,
            allocated_length,
            new_size,
            last_vcn,
            &mapping_pairs,
        )?;
        if let Some(loc) = attr_io::find_attribute(record, attr_type, attr_name) {
            crate::attr_resize::replace_attribute(record, loc.attr_offset, &new_attr_bytes)?;
        } else {
            crate::attr_resize::insert_attribute_collated(
                record,
                &new_attr_bytes,
                upcase.as_ref(),
            )?;
        }
        Ok(())
    });
    replace_res.map_err(|e| e.context("replace attribute"))?;

    Ok(())
}

// ---------------------------------------------------------------------------
// rmdir (W3)
// ---------------------------------------------------------------------------

/// Delete an empty directory. Fails if the directory has any entries
/// (other than the implicit LAST sentinel) or if it's overflowed to
/// `$INDEX_ALLOCATION`. Returns `Ok(())` on success.
pub fn rmdir(image: &Path, dir_path: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    rmdir_io(&mut io, dir_path)
}

pub fn rmdir_io<T: BlockIo + ?Sized>(io: &mut T, dir_path: &str) -> Result<(), Error> {
    let parent_path = parent_path_of(dir_path);
    rmdir_unstamped_io(io, dir_path)?;
    let parent = resolve_path_to_record_number_io(io, &parent_path)?;
    stamp_written_io(io, parent)
}

/// [`rmdir_io`] without advancing the parent's times; see
/// [`stamp_written_io`].
fn rmdir_unstamped_io<T: BlockIo + ?Sized>(io: &mut T, dir_path: &str) -> Result<(), Error> {
    let (parent_rec, dir_rec, basename) = resolve_parent_and_child_io(io, dir_path, "rmdir")?;
    refuse_metafile_io(io, dir_rec, &format!("rmdir {dir_path}"))?;
    let (_, dir_record_bytes) = read_mft_record_io(io, dir_rec)?;
    let flags = crate::mft_io::record_flags(&dir_record_bytes);
    if flags & MFT_FLAG_DIRECTORY == 0 {
        return Err(Error::not_directory(format!(
            "rmdir: '{dir_path}' is not a directory"
        )));
    }
    remove_dir_record_io(io, parent_rec, dir_rec, &basename, dir_path)
}

/// Detach `basename` (which must reference `child_rec`) from
/// `parent_rec`'s directory index, dispatching between the resident
/// `$INDEX_ROOT` and any `$INDEX_ALLOCATION` overflow. Shared by the
/// file/dir removal helpers and the rename-with-replace path.
fn remove_parent_index_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    child_rec: u64,
    basename: &str,
) -> Result<(), Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    let ir_flags = index_io::index_root_flags(&parent_record_bytes).ok_or_else(|| {
        missing_index_root(&parent_record_bytes, "remove a name from a directory")
    })?;
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0
        && attr_io::find_attribute(&parent_record_bytes, AttrType::AttributeList, None).is_some()
        && fold_listed_directory_index_io(io, parent_rec, child_rec, basename, &upcase)?
    {
        return Ok(());
    }
    let in_root = index_io::find_index_entry(&parent_record_bytes, basename, Some(&upcase))?;
    if let Some(entry) = in_root {
        if entry.file_record_number != child_rec {
            return Err(Error::io(format!(
                "parent's $INDEX_ROOT entry for '{basename}' points at {} but resolved {child_rec}",
                entry.file_record_number
            )));
        }
        if index_io::entry_has_subnode(&parent_record_bytes, &entry) {
            return remove_interior_index_entry_io(io, parent_rec, None, basename, &upcase);
        }
        update_mft_record_io(io, parent_rec, |record| {
            let e = index_io::find_index_entry(record, basename, Some(&upcase))?
                .ok_or_else(|| Error::io("race: $INDEX_ROOT entry vanished"))?;
            index_io::remove_index_entry(record, &e, index_io::BlockKind::IndexRoot)
        })?;
    } else if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        let mut removed = false;
        for vcn in ia.tree_block_vcns(io)? {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            if let Some(entry) =
                index_io::find_entry_in_indx_block(&block, basename, Some(&upcase))?
            {
                if entry.file_record_number != child_rec {
                    return Err(Error::io(format!(
                        "INDX entry at VCN {vcn} points at {} but resolved {child_rec}",
                        entry.file_record_number
                    )));
                }
                if index_io::entry_has_subnode(&block, &entry) {
                    return remove_interior_index_entry_io(
                        io,
                        parent_rec,
                        Some(vcn),
                        basename,
                        &upcase,
                    );
                }
                idx_block::update_indx_block_io(io, &ia, vcn, |block| {
                    let e = index_io::find_entry_in_indx_block(block, basename, Some(&upcase))?
                        .ok_or_else(|| Error::io("race: INDX entry vanished"))?;
                    index_io::remove_index_entry(block, &e, index_io::BlockKind::IndexAllocation)
                })?;
                let left = idx_block::read_indx_block_io(io, &ia, vcn)?;
                if index_io::parse_indx_node_of(&left, index_io::NodeKeys::FileNames)?
                    .entries
                    .is_empty()
                {
                    refill_empty_leaf_io(io, parent_rec, vcn)?;
                }
                removed = true;
                break;
            }
        }
        if !removed {
            return Err(Error::io(format!(
                "no index entry for '{basename}' in parent record {parent_rec}"
            )));
        }
    } else {
        return Err(Error::io(format!(
            "no entry for '{basename}' in parent's $INDEX_ROOT"
        )));
    }
    Ok(())
}

/// Take an entry of an interior index node out of the parent's index
/// (#495): the node at `node_vcn`, or `$INDEX_ROOT` when that is `None`.
///
/// The entry points down to the subtree of every name below it, so it
/// cannot simply be shifted away -- that orphans the subtree, which is why
/// this was refused, and why a directory whose index had grown a level
/// could never be emptied. As a B-tree does, it is replaced by its in-order
/// neighbour: the greatest name in the subtree below it or, when that
/// subtree holds none, the least name in the subtree after it. The
/// neighbour takes the entry's place, keeping the entry's child pointer.
///
/// An index can hold empty leaves, ones an earlier release left behind and
/// ones [`refill_empty_leaf_io`] could not take out, so the neighbour is not
/// always in a leaf. It is the last (or first) entry
/// of the deepest node on the walk down that holds one, and every node
/// below that one on the walk holds nothing. Those empty nodes go with the
/// neighbour: its own child takes their place, and their blocks are freed in
/// `$Bitmap:$I30`. When neither subtree holds a name, the entry goes, with
/// the empty subtree below it.
///
/// The entry's node is written first, holding the neighbour twice for a
/// moment, so every name is still found. The neighbour's node is written
/// second, and if that fails the entry's node is put back as it was. The
/// freed blocks are cleared last, after checking they can be.
fn remove_interior_index_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    node_vcn: Option<u64>,
    basename: &str,
    upcase: &crate::upcase::UpcaseTable,
) -> Result<(), Error> {
    let wanted: Vec<u16> = basename.encode_utf16().collect();
    let is_wanted = |entry: &index_io::NodeEntry| -> Result<bool, Error> {
        let name = index_io::node_entry_name(entry)?;
        Ok(index_io::compare_names(&name, &wanted, Some(upcase)) == std::cmp::Ordering::Equal)
    };
    remove_interior_entry_of_io(
        io,
        parent_rec,
        crate::mkfs::stream::I30,
        index_io::NodeKeys::FileNames,
        node_vcn,
        &format!("'{basename}'"),
        &is_wanted,
    )
}

/// [`remove_interior_index_entry_io`] for any index of the record
/// `parent_rec`: the directory's `$I30`, or a view index such as
/// `$Extend\$ObjId:$O` (#571). `is_wanted` picks the entry out of its
/// node, and `what` names it in errors.
pub(crate) fn remove_interior_entry_of_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    index: &str,
    keys: index_io::NodeKeys,
    node_vcn: Option<u64>,
    what: &str,
    is_wanted: &dyn Fn(&index_io::NodeEntry) -> Result<bool, Error>,
) -> Result<(), Error> {
    let basename = what;
    let ia = idx_block::load_index_io(io, parent_rec, index)?;
    let (_, record) = read_mft_record_io(io, parent_rec)?;
    let (mut node, block) = match node_vcn {
        None => (
            index_io::parse_index_root_node_of(&record, index, keys)?,
            None,
        ),
        Some(vcn) => {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            (index_io::parse_indx_node_of(&block, keys)?, Some(block))
        }
    };
    let mut at = None;
    for (i, entry) in node.entries.iter().enumerate() {
        if is_wanted(entry)? {
            at = Some(i);
            break;
        }
    }
    let at = at.ok_or_else(|| Error::io(format!("the entry for {basename} vanished")))?;
    let left = node.entries[at]
        .child
        .ok_or_else(|| Error::io(format!("the entry for {basename} has no child")))?;
    let right = node
        .entries
        .get(at + 1)
        .and_then(|e| e.child)
        .or(node.last_child)
        .ok_or_else(|| Error::io(format!("the entry after {basename} has no child")))?;

    // Every node from `start` down to a leaf, always taking the last child
    // (`rightmost`) or the first.
    type Walked = Vec<(u64, Vec<u8>, index_io::IndexNode)>;
    let walk = |io: &mut T, start: u64, rightmost: bool| -> Result<Walked, Error> {
        let mut path = Vec::new();
        let mut vcn = start;
        for _ in 0..64 {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            let node = index_io::parse_indx_node_of(&block, keys)?;
            let next = if rightmost {
                node.last_child
            } else {
                node.entries
                    .first()
                    .and_then(|e| e.child)
                    .or(node.last_child)
            };
            path.push((vcn, block, node));
            match next {
                Some(next) => vcn = next,
                None => return Ok(path),
            }
        }
        Err(Error::io(format!(
            "record {parent_rec}: its index {index} is deeper than 64 levels, or has a cycle"
        )))
    };
    let vcns = |path: &[(u64, Vec<u8>, index_io::IndexNode)]| -> Vec<u64> {
        path.iter().map(|(vcn, _, _)| *vcn).collect()
    };

    // The node the neighbour leaves, as it will be written, and the empty
    // nodes freed with it.
    let mut holder: Option<(u64, Vec<u8>, index_io::IndexNode)> = None;
    let freed: Vec<u64>;
    let left_path = walk(io, left, true)?;
    if let Some(k) = left_path
        .iter()
        .rposition(|(_, _, n)| !n.entries.is_empty())
    {
        freed = vcns(&left_path[k + 1..]);
        let (vcn, bytes, mut n) = left_path.into_iter().nth(k).expect("k is on the path");
        let predecessor = n.entries.pop().expect("the node holds an entry");
        // The predecessor's own subtree takes the place of the empty nodes
        // below it; in a leaf both are nothing.
        n.last_child = predecessor.child;
        node.entries[at].key = predecessor.key;
        holder = Some((vcn, bytes, n));
    } else {
        let right_path = walk(io, right, false)?;
        if let Some(k) = right_path
            .iter()
            .rposition(|(_, _, n)| !n.entries.is_empty())
        {
            freed = vcns(&right_path[k + 1..]);
            let (vcn, bytes, mut n) = right_path.into_iter().nth(k).expect("k is on the path");
            // The successor's child is the empty chain freed with it; the
            // entry after it keeps its own.
            let successor = n.entries.remove(0);
            node.entries[at].key = successor.key;
            holder = Some((vcn, bytes, n));
        } else {
            // Neither subtree holds a name, and a node holding no entry has
            // only its last child, so the subtree below the entry is the
            // walk itself. The entry goes with it; the entry after it keeps
            // the subtree after.
            freed = vcns(&left_path);
            node.entries.remove(at);
        }
    }
    // A bitmap this cannot clear refuses the removal before anything is
    // written.
    if !freed.is_empty() {
        let (_, mut directory) = crate::read::read_directory_record_io(io, parent_rec)?;
        clear_index_block_bits_of(&mut directory, index, &ia, &freed)?;
    }

    // 1) The entry's node, holding the neighbour in the entry's place.
    match (node_vcn, &block) {
        (None, _) => update_mft_record_io(io, parent_rec, |record| {
            index_io::write_index_root_node_of(record, index, &node)
        })?,
        (Some(vcn), Some(original)) => {
            let bytes = index_io::write_indx_node(original, &node, vcn)?;
            idx_block::write_indx_block_io(io, &ia, vcn, &bytes)?;
        }
        (Some(_), None) => unreachable!("an INDX node is read with its block"),
    }
    // 2) The neighbour's node, without the neighbour. Put the entry's node
    // back if it fails.
    if let Some((vcn, bytes, n)) = &holder {
        let written = index_io::write_indx_node(bytes, n, *vcn)
            .and_then(|out| idx_block::write_indx_block_io(io, &ia, *vcn, &out));
        if let Err(e) = written {
            let undo = match (node_vcn, &block) {
                (None, _) => crate::mft_io::restore_mft_record_io(io, parent_rec, &record),
                (Some(vcn), Some(original)) => {
                    idx_block::write_indx_block_io(io, &ia, vcn, original)
                }
                (Some(_), None) => unreachable!("an INDX node is read with its block"),
            };
            return Err(match undo {
                Ok(()) => e.map_message(|m| {
                    format!("taking the neighbour of {basename} out of its node failed ({m}); the index is as it was")
                }),
                Err(ue) => e.map_message(|m| {
                    format!(
                        "taking the neighbour of {basename} out of its node failed ({m}), and \
                         putting the entry's node back failed too ({ue}): one entry is in the \
                         index twice -- run chkdsk"
                    )
                }),
            });
        }
    }
    // 3) The empty nodes no entry points to any more.
    if !freed.is_empty() {
        clear_index_block_bits_io(io, parent_rec, index, &ia, &freed).map_err(|e| {
            e.map_message(|m| {
                format!(
                    "removing {basename}: freeing {} empty index block(s) failed ({m}); they \
                     stay allocated and unreferenced -- run chkdsk",
                    freed.len()
                )
            })
        })?;
    }
    // The neighbour may have been its leaf's only name.
    if index == crate::mkfs::stream::I30 {
        if let Some((vcn, _, n)) = &holder {
            if n.entries.is_empty() && !n.is_interior() {
                refill_empty_leaf_io(io, parent_rec, *vcn)?;
            }
        }
    }
    Ok(())
}

/// Find the closest ancestor with a separator, and its child on the route
/// to the empty leaf. Every node between that ancestor and the leaf holds
/// only its LAST entry.
fn empty_index_subtree_io<T: BlockIo + ?Sized>(
    io: &mut T,
    ia: &idx_block::IndexAllocation,
    record: &[u8],
    leaf_vcn: u64,
) -> Result<Option<(Option<u64>, u64)>, Error> {
    const KEYS: index_io::NodeKeys = index_io::NodeKeys::FileNames;
    let mut pending = vec![(None, None)];
    let mut visited = std::collections::BTreeSet::new();
    while let Some((at, ancestor)) = pending.pop() {
        let node = match at {
            None => index_io::parse_index_root_node_of(record, crate::mkfs::stream::I30, KEYS)?,
            Some(vcn) => {
                if !visited.insert(vcn) {
                    return Err(Error::io(format!("directory index revisits VCN {vcn}")));
                }
                if vcn == leaf_vcn {
                    return Ok(ancestor);
                }
                let block = idx_block::read_indx_block_io(io, ia, vcn)?;
                index_io::parse_indx_node_of(&block, KEYS)?
            }
        };
        let children = node.entries.iter().filter_map(|entry| entry.child);
        for child in children.chain(node.last_child) {
            let ancestor = if node.entries.is_empty() {
                ancestor
            } else {
                Some((at, child))
            };
            pending.push((Some(child), ancestor));
        }
    }
    Ok(None)
}

/// Put names back into the leaf of `$I30` at `empty`, or take the leaf out of
/// the index: a removal has just emptied it.
///
/// Windows' `chkdsk` refuses a directory that keeps an empty leaf among its
/// names (`Error detected in index $I30`, #1396, run 45744921576), so one is
/// not left behind, as a B-tree does not leave one:
///
/// - when the node beside it holds two names or more, the parent's name
///   between them moves down into the empty node, and the neighbour's name
///   nearest to it moves up into its place;
/// - otherwise the two nodes become the neighbour, which takes the parent's
///   name between them; the parent drops that name and the empty node, whose
///   block is freed in `$Bitmap:$I30`.
///
/// Start at the highest empty node below a separator. Rebalancing there
/// moves a separator down a level, so the next rebalance is closer to the
/// empty leaf. Keep every interior child's range with its separator.
///
/// Each name is written to its new node before it leaves its old one, so
/// every name is found throughout. A parent that cannot take the change (a
/// longer name that no longer fits) keeps the empty leaf: the removal that
/// emptied it has happened, and the index still reads. A directory with an
/// `$ATTRIBUTE_LIST` or no remaining names has no rebalance here.
fn refill_empty_leaf_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    leaf_vcn: u64,
) -> Result<(), Error> {
    loop {
        let (_, record) = read_mft_record_io(io, parent_rec)?;
        if attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some() {
            return Ok(());
        }
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        let Some((parent_vcn, empty)) = empty_index_subtree_io(io, &ia, &record, leaf_vcn)? else {
            return Ok(());
        };
        if !rebalance_empty_index_node_io(io, parent_rec, &ia, &record, parent_vcn, empty)?
            || empty == leaf_vcn
        {
            return Ok(());
        }
    }
}

fn rebalance_empty_index_node_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    ia: &idx_block::IndexAllocation,
    record: &[u8],
    parent_vcn: Option<u64>,
    empty: u64,
) -> Result<bool, Error> {
    const KEYS: index_io::NodeKeys = index_io::NodeKeys::FileNames;
    let index = crate::mkfs::stream::I30;
    let (parent_at, mut parent) = match parent_vcn {
        None => (
            None,
            index_io::parse_index_root_node_of(record, index, KEYS)?,
        ),
        Some(vcn) => {
            let block = idx_block::read_indx_block_io(io, ia, vcn)?;
            let node = index_io::parse_indx_node_of(&block, KEYS)?;
            (Some((vcn, block)), node)
        }
    };
    let children: Vec<u64> = parent
        .entries
        .iter()
        .filter_map(|entry| entry.child)
        .chain(parent.last_child)
        .collect();
    let names = parent.entries.len();
    let position = children
        .iter()
        .position(|&vcn| vcn == empty)
        .ok_or_else(|| Error::io(format!("index node lost its child VCN {empty}")))?;
    if names == 0 || children.len() != names + 1 {
        return Ok(false);
    }
    let on_the_right = position < names;
    let between = if on_the_right { position } else { names - 1 };
    let beside = children[if on_the_right {
        position + 1
    } else {
        position - 1
    }];
    let empty_block = idx_block::read_indx_block_io(io, ia, empty)?;
    let mut node = index_io::parse_indx_node_of(&empty_block, KEYS)?;
    let beside_block = idx_block::read_indx_block_io(io, ia, beside)?;
    let mut neighbour = index_io::parse_indx_node_of(&beside_block, KEYS)?;
    if !node.entries.is_empty() || node.is_interior() != neighbour.is_interior() {
        return Ok(false);
    }
    let mut separator = index_io::NodeEntry {
        key: parent.entries[between].key.clone(),
        child: node.last_child,
    };

    if neighbour.entries.len() >= 2 {
        let moved = if on_the_right {
            let moved = neighbour.entries.remove(0);
            node.last_child = moved.child;
            moved
        } else {
            let moved = neighbour
                .entries
                .pop()
                .ok_or_else(|| Error::io("the neighbouring index node holds no name"))?;
            separator.child = neighbour.last_child;
            neighbour.last_child = moved.child;
            moved
        };
        node.entries.push(separator);
        parent.entries[between].key = moved.key;
        let filled = index_io::write_indx_node(&empty_block, &node, empty)?;
        let shorter = index_io::write_indx_node(&beside_block, &neighbour, beside)?;
        idx_block::write_indx_block_io(io, ia, empty, &filled)?;
        if write_index_node_io(io, parent_rec, ia, parent_at.as_ref(), &parent).is_err() {
            idx_block::write_indx_block_io(io, ia, empty, &empty_block)?;
            return Ok(false);
        }
        idx_block::write_indx_block_io(io, ia, beside, &shorter)?;
        return Ok(true);
    }

    // A bitmap this cannot clear keeps the leaf.
    let (_, mut directory) = crate::read::read_directory_record_io(io, parent_rec)?;
    if clear_index_block_bits_of(&mut directory, index, ia, &[empty]).is_err() {
        return Ok(false);
    }
    if on_the_right {
        neighbour.entries.insert(0, separator);
        parent.entries.remove(between);
    } else {
        separator.child = neighbour.last_child;
        neighbour.last_child = node.last_child;
        neighbour.entries.push(separator);
        let last = parent
            .entries
            .pop()
            .ok_or_else(|| Error::io("the parent node holds no name"))?;
        parent.last_child = last.child;
    }
    let merged = index_io::write_indx_node(&beside_block, &neighbour, beside)?;
    idx_block::write_indx_block_io(io, ia, beside, &merged)?;
    if write_index_node_io(io, parent_rec, ia, parent_at.as_ref(), &parent).is_err() {
        idx_block::write_indx_block_io(io, ia, beside, &beside_block)?;
        return Ok(false);
    }
    clear_index_block_bits_io(io, parent_rec, index, ia, &[empty])?;
    Ok(true)
}

/// Write one `$I30` node back: the block `at` names, or `$INDEX_ROOT`.
fn write_index_node_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    ia: &idx_block::IndexAllocation,
    at: Option<&(u64, Vec<u8>)>,
    node: &index_io::IndexNode,
) -> Result<(), Error> {
    match at {
        None => update_mft_record_io(io, parent_rec, |record| {
            index_io::write_index_root_node_of(record, crate::mkfs::stream::I30, node)
        }),
        Some((vcn, original)) => {
            let bytes = index_io::write_indx_node(original, node, *vcn)?;
            idx_block::write_indx_block_io(io, ia, *vcn, &bytes)
        }
    }
}

/// Where a non-resident index `$Bitmap` keeps its value on disk. Windows
/// moves `$Bitmap:$I30` out of a full base record; its value is rewritten in
/// its own clusters, and only the lengths in its header change.
struct NonresidentIndexBitmap {
    runs: Vec<DataRun>,
    allocated: u64,
    cluster_size: u64,
}

impl NonresidentIndexBitmap {
    /// The bitmap `loc` describes in `record`, or `None` if it is resident.
    fn of(
        record: &[u8],
        loc: &attr_io::AttrLocation,
        cluster_size: u64,
    ) -> Result<Option<Self>, Error> {
        if loc.is_resident {
            return Ok(None);
        }
        let attr = &record[loc.attr_offset..loc.attr_offset + loc.attr_length];
        let field = |at: usize| u64::from_le_bytes(attr[at..at + 8].try_into().unwrap());
        if field(attr_io::attr_off::NONRES_FIRST_VCN) != 0 {
            return Err(Error::refused(
                "a $Bitmap of an index split over several records is not supported",
            ));
        }
        let pairs = loc
            .non_resident_mapping_pairs_offset
            .ok_or(Error::io("index bitmap has no mapping pairs"))? as usize;
        let runs = crate::data_runs::decode_runs(&attr[pairs..])?;
        let allocated = field(attr_io::attr_off::NONRES_ALLOCATED_LENGTH);
        let mapped: u64 = runs.iter().map(|r| r.length).sum();
        if runs.iter().any(|r| r.lcn.is_none()) || mapped * cluster_size < allocated {
            return Err(Error::io("index bitmap's runs do not map its allocation"));
        }
        Ok(Some(Self {
            runs,
            allocated,
            cluster_size,
        }))
    }

    /// Refuse a value that would need more clusters than the bitmap has.
    fn check_fits(&self, length: usize, index: &str) -> Result<(), Error> {
        if length as u64 > self.allocated {
            return Err(Error::no_space(format!(
                "index capacity: $Bitmap:{index} would need more than its {} allocated bytes",
                self.allocated
            )));
        }
        Ok(())
    }

    /// Write `bytes` as the value, zeroing the rest of the allocation.
    fn write_io<T: BlockIo + ?Sized>(&self, io: &mut T, bytes: &[u8]) -> Result<(), Error> {
        let mut value = bytes.to_vec();
        value.resize(self.allocated as usize, 0);
        for (vcn, chunk) in value.chunks(self.cluster_size as usize).enumerate() {
            let lcn = crate::data_runs::vcn_to_lcn(&self.runs, vcn as u64)
                .ok_or(Error::io("index bitmap VCN is not mapped"))?;
            io.write_all_at(lcn * self.cluster_size, chunk)?;
        }
        Ok(())
    }

    /// Set the data and initialized lengths of the bitmap at `loc` in `record`.
    fn set_length(record: &mut [u8], loc: &attr_io::AttrLocation, length: usize) {
        let length = (length as u64).to_le_bytes();
        for field in [
            attr_io::attr_off::NONRES_DATA_LENGTH,
            attr_io::attr_off::NONRES_INITIALIZED_LENGTH,
        ] {
            let at = loc.attr_offset + field;
            record[at..at + 8].copy_from_slice(&length);
        }
    }
}

/// Update the bitmap where the directory's list keeps it, including an
/// extension record. Its id and list entry stay unchanged.
fn clear_index_block_bits_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent: u64,
    index: &str,
    ia: &idx_block::IndexAllocation,
    vcns: &[u64],
) -> Result<(), Error> {
    let (_, mut record) = crate::read::read_directory_record_io(io, parent)?;
    clear_index_block_bits_of(&mut record, index, ia, vcns)?;
    let loc = attr_io::find_attribute(&record, AttrType::Bitmap, Some(index))
        .ok_or_else(|| Error::io(format!("$Bitmap:{index} missing")))?;
    if let Some(bitmap) = NonresidentIndexBitmap::of(&record, &loc, ia.params.cluster_size)? {
        // The value is in the bitmap's own clusters; its length is unchanged.
        let mut bytes = ia.bitmap.clone();
        for &vcn in vcns {
            let block = vcn * ia.vcn_unit() / ia.block_size;
            if let Some(byte) = bytes.get_mut((block / 8) as usize) {
                *byte &= !(1u8 << (block % 8));
            }
        }
        bitmap.write_io(io, &bytes)?;
        return Ok(io.sync()?);
    }
    let attr = record[loc.attr_offset..loc.attr_offset + loc.attr_length].to_vec();
    let mut file = crate::attr_list::ListedFile::open(io, parent)?;
    file.replace(io, AttrType::Bitmap, index, attr)?;
    file.commit(io)
}

/// Clear the bits of the index blocks at `vcns` in the resident
/// `$Bitmap:$I30` of the directory `record`, so the blocks are free for the
/// next split. Their clusters stay in `$INDEX_ALLOCATION`, as Windows
/// leaves them.
fn clear_index_block_bits_of(
    record: &mut [u8],
    index: &str,
    ia: &idx_block::IndexAllocation,
    vcns: &[u64],
) -> Result<(), Error> {
    let bitmap = attr_io::find_attribute(record, AttrType::Bitmap, Some(index))
        .ok_or_else(|| Error::io(format!("$Bitmap:{index} missing")))?;
    if !bitmap.is_resident {
        // `clear_index_block_bits_io` writes a non-resident value itself; the
        // record does not change. Only check that each block has a bit.
        let length = bitmap.non_resident_value_length.unwrap_or(0);
        for &vcn in vcns {
            let block = vcn * ia.vcn_unit() / ia.block_size;
            if block / 8 >= length {
                return Err(Error::io(format!(
                    "index block {block} is past $Bitmap:{index}'s {length} bytes"
                )));
            }
        }
        return Ok(());
    }
    let value = bitmap.attr_offset
        + bitmap
            .resident_value_offset
            .ok_or_else(|| Error::io(format!("$Bitmap:{index} has no value offset")))?
            as usize;
    let length = bitmap.resident_value_length.unwrap_or(0) as usize;
    for &vcn in vcns {
        let block = vcn * ia.vcn_unit() / ia.block_size;
        let byte = (block / 8) as usize;
        if byte >= length {
            return Err(Error::io(format!(
                "index block {block} is past $Bitmap:{index}'s {length} bytes"
            )));
        }
        record[value + byte] &= !(1u8 << (block % 8));
    }
    Ok(())
}

/// Free an empty-directory MFT record and detach its name from
/// `parent_rec`. Shared by [`rmdir_io`] and the rename-with-replace
/// path. Emptiness (and a rejection of `$INDEX_ALLOCATION` overflow) is
/// enforced before any mutation, so a non-empty target leaves the
/// volume untouched. `display` is the name used in error messages; the
/// caller must already have verified `dir_rec` is a directory.
fn remove_dir_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    dir_rec: u64,
    basename: &str,
    display: &str,
) -> Result<(), Error> {
    let (_, dir_record_bytes) = read_mft_record_io(io, dir_rec)?;

    // Emptiness check: $INDEX_ROOT holds only its LAST sentinel, and so
    // does every allocated INDX block.
    //
    // A DIRECTORY THAT GREW INDEX BLOCKS IS EMPTY WHEN EVERY BLOCK IS. Any
    // directory with $INDEX_ALLOCATION was refused as "probably not
    // empty", so one that had ever grown past $INDEX_ROOT could not be
    // removed even once every name in it was gone (#495). Its blocks are
    // read instead, and their clusters given back once the record is.
    let ir_flags =
        index_io::index_root_flags(&dir_record_bytes).ok_or(Error::io("dir has no $INDEX_ROOT"))?;
    if index_io::index_root_has_real_entries(&dir_record_bytes)? {
        return Err(Error::not_empty(format!("rmdir: '{display}' is not empty")));
    }
    let mut index_runs: Vec<(u64, u64)> = Vec::new();
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
        let ia = idx_block::load_for_directory_io(io, dir_rec)?;
        // EVERY allocated block, not the ones the tree reaches: a block a cut left
        // allocated and unreachable may still hold names, and a directory is not
        // removed over them (fsck gives such a block back).
        for vcn in ia.allocated_block_vcns() {
            let block = idx_block::read_indx_block_io(io, &ia, vcn)?;
            let mut entries = Vec::new();
            index_io::collect_indx_block_entries(&block, &mut entries)?;
            if !entries.is_empty() {
                return Err(Error::not_empty(format!("rmdir: '{display}' is not empty")));
            }
        }
        for loc in attr_io::iter_attributes(&dir_record_bytes) {
            if loc.is_resident {
                continue;
            }
            let mpo = loc.non_resident_mapping_pairs_offset.ok_or(Error::io(
                "non-resident attribute has no mapping-pairs offset",
            ))? as usize;
            let pairs = dir_record_bytes
                .get(loc.attr_offset + mpo..loc.attr_offset + loc.attr_length)
                .ok_or_else(|| Error::io("mapping pairs run past the directory's record"))?;
            index_runs.extend(
                data_runs::decode_runs(pairs)?
                    .into_iter()
                    .filter_map(|r| r.lcn.filter(|_| r.length > 0).map(|lcn| (lcn, r.length))),
            );
        }
    }

    // A DIRECTORY WITH AN $ATTRIBUTE_LIST TAKES ITS EXTENSION RECORDS WITH
    // IT. A directory whose EAs outgrew its base record keeps them in
    // extension records (#814); retiring the base record alone left those
    // in use, owned by a record that is not, with every cluster they map.
    // They are read and decoded now, before anything is written, as
    // unlink does (#565). A non-resident attribute in a base record with
    // no index blocks, such as an `$EA` in clusters, gives its clusters
    // back too.
    let extensions = extension_records_io(io, dir_rec, &dir_record_bytes)?;
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        index_runs.extend(nonresident_runs(&dir_record_bytes)?);
    }
    for (_, record) in &extensions {
        index_runs.extend(nonresident_runs(record)?);
    }

    // A junction or a directory with an object id leaves the $Extend
    // view indexes with it (#478), and its quota charge leaves its owner
    // (#674), worked out before either is written.
    let refund = quota_refund_io(io, dir_rec, &dir_record_bytes)?;
    drop_view_index_entries_io(io, dir_rec, &dir_record_bytes)?;
    give_back_quota_io(io, refund)?;

    // Remove from parent's index. Parent's index may or may not be
    // overflowed — dispatch like unlink.
    remove_parent_index_entry_io(io, parent_rec, dir_rec, basename)?;

    // Clear IN_USE flag + free MFT bit: the base record first and its
    // extension records after it, as unlink orders them.
    for record_number in std::iter::once(dir_rec).chain(extensions.iter().map(|(n, _)| *n)) {
        update_mft_record_io(io, record_number, |record| {
            let cur = u16::from_le_bytes([record[0x16], record[0x17]]);
            let new = cur & !crate::mft_io::MFT_FLAG_IN_USE;
            record[0x16..0x18].copy_from_slice(&new.to_le_bytes());
            Ok(())
        })?;
    }
    let mbm = crate::mft_bitmap::locate_io(io)?;
    crate::mft_bitmap::free_io(io, &mbm, dir_rec)?;
    for (record_number, _) in &extensions {
        crate::mft_bitmap::free_io(io, &mbm, *record_number)?;
    }
    if !index_runs.is_empty() {
        let bm = bitmap::locate_bitmap_io(io)?;
        for (lcn, n) in index_runs {
            bitmap::free_io(io, &bm, lcn, n).map_err(|e| {
                e.map_message(|m| {
                    format!(
                        "rmdir: '{display}' was removed, but freeing its clusters \
                         [{lcn}..{}] failed ({m}): they are still marked allocated",
                        lcn + n
                    )
                })
            })?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Write resident data (W3 convenience)
// ---------------------------------------------------------------------------

/// Write `new_data` as the entire content of the file's unnamed
/// `$DATA`. Works only while the data can remain resident (fits in
/// free MFT record space). Returns bytes written on success.
///
/// For growing past the resident ceiling, W2.2 promotion is required;
/// this primitive returns an error in that case.
pub fn write_resident_contents(
    image: &Path,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    let mut io = open_for_write(image)?;
    write_resident_contents_io(&mut io, file_path, new_data)
}

pub fn write_resident_contents_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    let written = write_resident_contents_unrefreshed_io(io, file_path, new_data)?;
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    finish_data_write_io(io, rec)?;
    Ok(written)
}

/// [`write_resident_contents_io`] without the refresh of the size the file's directory
/// entries carry; see [`refresh_directory_entry_sizes_io`].
fn write_resident_contents_unrefreshed_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, Error> {
    write_resident_contents_attempt_io(io, file_path, new_data)
        .map_err(ResidentWriteError::into_error)
}

fn write_resident_contents_attempt_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    new_data: &[u8],
) -> Result<u64, ResidentWriteError> {
    let rec = resolve_path_to_record_number_io(io, file_path)?;
    refuse_metafile_io(io, rec, &format!("write {file_path}"))?;
    write_resident_value_io(io, rec, new_data)?;
    Ok(new_data.len() as u64)
}

/// Replace the value of the resident unnamed `$DATA` in the base record
/// `rec`, reporting [`ResidentWriteError::NeedsPromotion`], with nothing
/// written, when the record cannot hold it. The caller has already refused
/// a metafile.
fn write_resident_value_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    new_data: &[u8],
) -> Result<(), ResidentWriteError> {
    update_mft_record_io_typed(io, rec, |record| {
        let loc = attr_io::find_attribute(record, AttrType::Data, None)
            .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
        if !loc.is_resident {
            return Err(ResidentWriteError::NeedsPromotion(Error::io(
                "$DATA is already non-resident; use write_at + grow instead",
            )));
        }
        crate::attr_resize::set_resident_value_typed(record, loc.attr_offset, new_data)
            .map_err(ResidentWriteError::from)
    })
}

// ---------------------------------------------------------------------------
// Rename, variable-length (W3 full)
// ---------------------------------------------------------------------------

/// Rename a file to a new basename that may differ in length from the
/// current one. Same parent directory.
///
/// For same-length renames this delegates to [`rename_same_length`]
/// (which handles both `$INDEX_ROOT` and `$INDEX_ALLOCATION` parents).
/// For length changes, the parent must currently have a
/// resident-only `$INDEX_ROOT` (same MVP limitation as `create_file`).
/// Timestamps are refreshed to "now" in the updated index entry and
/// `$FILE_NAME` attribute(s), matching Windows' observable behavior.
pub fn rename(image: &Path, old_path: &str, new_basename: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    rename_io(&mut io, old_path, new_basename)
}

/// Rename a file to a new basename, atomically replacing an existing
/// destination entry in the same directory; see [`rename_replace_io`].
pub fn rename_replace(image: &Path, old_path: &str, new_basename: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    rename_replace_io(&mut io, old_path, new_basename, true)
}

pub fn rename_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    rename_replace_io(io, old_path, new_basename, false)
}

/// Like [`rename_io`], but when `replace` is true an existing
/// destination basename is atomically replaced (POSIX `rename(2)`
/// semantics): file→file frees the old file's record + clusters,
/// empty-dir→empty-dir drops the old directory, crossing the
/// file/directory boundary fails (`EISDIR`/`ENOTDIR` equivalents) and a
/// non-empty destination directory fails (`ENOTEMPTY` equivalent). With
/// `replace` false this is identical to the historical [`rename_io`]:
/// an existing destination is rejected with `"already exists"`.
///
/// The same MVP limitation as [`rename_io`] applies to the
/// variable-length path: a parent with `$INDEX_ALLOCATION` overflow is
/// not supported. For replace that constraint is checked *before* the
/// destructive removal, so the destination is never lost on an
/// unsupported parent.
pub fn rename_replace_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_basename: &str,
    replace: bool,
) -> Result<(), Error> {
    let parent_path = parent_path_of(old_path);
    rename_replace_unstamped_io(io, old_path, new_basename, replace)?;
    let parent = resolve_path_to_record_number_io(io, &parent_path)?;
    stamp_written_io(io, parent)?;
    let file = resolve_path_to_record_number_io(
        io,
        &format!("{}/{new_basename}", parent_path.trim_end_matches('/')),
    )?;
    stamp_changed_io(io, file)
}

/// Move the file or directory at `old_path` to
/// `new_parent_path/new_basename`, which may be in another directory
/// (#600, #1591).
///
/// A move within one directory is [`rename_io`]. Into another directory the
/// new name is added first, through the path [`link_io`] takes, and the old
/// one dropped after, through the path [`unlink_io`] takes for one of several
/// names. A move cut short between the two leaves the entry with both
/// names: a consistent volume, never one where an entry has no name or a
/// name its directory does not index. The moved name takes the namespace a
/// rename gives it, and a directory keeps its record and children.
///
/// A destination that is another name of the same entry changes nothing, as
/// rename(2) does; any other existing destination is refused. Refused before
/// anything is written: a directory moved into itself or below itself, a
/// metafile, a file whose name is half of a WIN32 + DOS pair, and a new
/// parent that is not a directory.
pub fn move_to(
    image: &Path,
    old_path: &str,
    new_parent_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    move_to_io(&mut io, old_path, new_parent_path, new_basename)
}

pub fn move_to_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_parent_path: &str,
    new_basename: &str,
) -> Result<(), Error> {
    validate_basename(new_basename)?;
    let (old_parent, file_rec, old_basename) = resolve_parent_and_child_io(io, old_path, "move")?;
    refuse_metafile_io(io, file_rec, &format!("move {old_path}"))?;
    let new_parent = resolve_path_to_record_number_io(io, new_parent_path)?;
    let (_, parent_record_bytes) = read_mft_record_io(io, new_parent)?;
    if crate::mft_io::record_flags(&parent_record_bytes) & MFT_FLAG_DIRECTORY == 0 {
        return Err(Error::not_directory(format!(
            "move: new parent '{new_parent_path}' is not a directory"
        )));
    }
    refuse_metafile_io(io, new_parent, &format!("move into {new_parent_path}"))?;
    if new_parent == old_parent {
        return rename_io(io, old_path, new_basename);
    }

    let (_, file_record_bytes) = read_mft_record_io(io, file_rec)?;
    let is_dir = crate::mft_io::record_flags(&file_record_bytes) & MFT_FLAG_DIRECTORY != 0;
    if is_dir {
        // A directory below itself would detach its whole subtree from the root:
        // refuse the cycle before anything is written.
        let mut ancestor = new_parent;
        let mut seen = std::collections::HashSet::new();
        loop {
            if ancestor == file_rec {
                return Err(Error::invalid(format!(
                    "move: '{old_path}' cannot move into '{new_parent_path}', which is \
                     itself or below it"
                )));
            }
            if ancestor == crate::read::ROOT_RECORD_NUMBER {
                break;
            }
            if !seen.insert(ancestor) {
                return Err(Error::io(format!(
                    "move: the parents of '{new_parent_path}' form a cycle at record \
                     {ancestor}"
                )));
            }
            ancestor = crate::read::read_parent_record(io, ancestor)?;
        }
    }
    // A long name Windows gave an 8.3 alias is two $FILE_NAMEs, WIN32 and
    // DOS, both indexed in the old directory. Moving one would leave the
    // other behind there. A WIN32 name with no alias, which Windows writes
    // with short names off, moves like any other.
    let namespace =
        file_name_namespace_io(io, file_rec, &file_record_bytes, old_parent, &old_basename)?;
    if namespace == Some(DOS_NAMESPACE)
        || has_dos_name_io(io, file_rec, &file_record_bytes, old_parent)?
    {
        return Err(Error::refused(format!(
            "move: '{old_path}' has a separate DOS 8.3 name, and a name with one is not yet \
             moved into another directory"
        )));
    }
    match find_existing_entry_record_io(io, new_parent, new_basename)? {
        Some(rec) if rec == file_rec => return Ok(()),
        Some(_) => {
            return Err(Error::exists(format!(
                "'{new_basename}' already exists in '{new_parent_path}'"
            )))
        }
        None => {}
    }
    let namespace = namespace.map_or_else(
        || crate::record_build::fn_namespace_for(new_basename),
        |old| crate::record_build::fn_namespace_after_rename(old, new_basename),
    );

    add_file_name_io(
        io,
        file_rec,
        &file_record_bytes,
        new_parent,
        &parent_record_bytes,
        new_basename,
        namespace,
    )
    .map_err(|e| e.context(format!("move {old_path}: add the new name")))?;
    if let Err(drop_old) = remove_file_record_io(io, old_parent, file_rec, &old_basename) {
        // Take the new name back out, so the failure leaves the file as it
        // was rather than with two names.
        return Err(
            match remove_file_record_io(io, new_parent, file_rec, new_basename) {
                Ok(()) => drop_old,
                Err(undo) => drop_old.map_message(|m| {
                    format!(
                        "{m}; and taking the new name back out failed too ({undo}): \
                         '{old_path}' is also named '{new_basename}' in '{new_parent_path}'"
                    )
                }),
            },
        );
    }
    stamp_written_io(io, old_parent)?;
    stamp_written_io(io, new_parent)?;
    stamp_changed_io(io, file_rec)
}

/// `$FILE_NAME.namespace` of a DOS 8.3 alias kept beside a WIN32 name.
const DOS_NAMESPACE: u8 = 2;

/// Whether the file holds a DOS 8.3 name in directory `parent_rec`, in its
/// base record or, through its `$ATTRIBUTE_LIST`, an extension record.
fn has_dos_name_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_rec: u64,
    record: &[u8],
    parent_rec: u64,
) -> Result<bool, Error> {
    let names = file_names_io(io, file_rec, record)?;
    Ok(names.iter().any(|n| {
        n.namespace == DOS_NAMESPACE && n.parent_reference & 0x0000_FFFF_FFFF_FFFF == parent_rec
    }))
}

/// [`rename_replace_io`] without advancing the times of what it changed; see
/// [`stamp_written_io`].
fn rename_replace_unstamped_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    new_basename: &str,
    replace: bool,
) -> Result<(), Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    validate_basename(new_basename)?;
    let (parent_rec, file_rec, old_basename) = resolve_parent_and_child_io(io, old_path, "rename")?;
    refuse_metafile_io(io, file_rec, &format!("rename {old_path}"))?;
    if old_basename == new_basename {
        return Ok(());
    }

    let old_u16_len = old_basename.encode_utf16().count();
    let new_u16_len = new_basename.encode_utf16().count();
    let same_length = old_u16_len == new_u16_len;

    // Replace mode: atomically clear any existing destination first, so
    // the collision checks on both rename paths below see a clean slot.
    // POSIX type rules + the variable-length overflow constraint are
    // enforced here before anything is removed. A destination that is
    // just another hard link to the source is a terminal no-op.
    if replace
        && matches!(
            replace_existing_dest_io(io, parent_rec, file_rec, new_basename, same_length)?,
            ReplaceDisposition::NoopSameRecord
        )
    {
        return Ok(());
    }

    if same_length {
        return rename_same_length_unstamped_io(io, old_path, new_basename);
    }

    let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    let ir_flags = index_io::index_root_flags(&parent_record_bytes)
        .ok_or_else(|| missing_index_root(&parent_record_bytes, "add a name to a directory"))?;
    // A PARENT WITH INDX BLOCKS takes the entry out and inserts the new one
    // wherever it sorts, through the same index paths create and unlink
    // use. It was refused outright, and the root of every new volume has
    // INDX blocks, so no file there could be renamed to a name of another
    // length (#474).
    let indexed = ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0;
    if indexed {
        // A different length cannot collate equal to the old name, so any
        // entry under the new name is another file's, or another link's.
        if index_entry_io(io, parent_rec, None, ir_flags, new_basename, &upcase)?.is_some() {
            return Err(Error::exists(format!("'{new_basename}' already exists")));
        }
    }
    // As in rename_same_length_io: the file's own ENTRY is not a clash.
    // Identify it by its offset, not by the record number it references:
    // two hard links in one directory legitimately point at the same MFT
    // record, but they are still distinct index entries. Treating every
    // entry for `file_rec` as the source allowed a variable-length rename
    // onto the file's other hard link and inserted a duplicate collation
    // key into $I30.
    if !indexed {
        let own_entry =
            index_io::find_index_entry(&parent_record_bytes, &old_basename, Some(&upcase))?
                .ok_or_else(|| Error::not_found(format!("old entry '{old_basename}' not found")))?;
        if let Some(clash) =
            index_io::find_index_entry(&parent_record_bytes, new_basename, Some(&upcase))?
        {
            if clash.record_offset != own_entry.record_offset {
                return Err(Error::exists(format!("'{new_basename}' already exists")));
            }
        }
    }

    let (_, file_record_bytes) = read_mft_record_io(io, file_rec)?;
    let file_seq = u16::from_le_bytes([file_record_bytes[0x10], file_record_bytes[0x11]]);
    let parent_seq = crate::mft_io::record_sequence(&parent_record_bytes);
    let file_reference = crate::record_build::encode_file_reference(file_rec, file_seq);
    let parent_reference = crate::record_build::encode_file_reference(parent_rec, parent_seq);

    let nt_time = crate::record_build::nt_time_now();
    let is_dir = crate::mft_io::record_flags(&file_record_bytes) & MFT_FLAG_DIRECTORY != 0;

    let mut new_entry_bytes = index_io::build_file_name_index_entry(
        file_reference,
        parent_reference,
        new_basename,
        nt_time,
        is_dir,
    )?;
    // The entry carries the namespace the record's renamed $FILE_NAME
    // takes. The builder derives one from the name alone, which disagrees
    // with the record for one half of a WIN32 + DOS pair (#492). The name
    // may be held in an extension record, so it is looked for there too
    // (#785).
    if let Some(old) =
        file_name_namespace_io(io, file_rec, &file_record_bytes, parent_rec, &old_basename)?
    {
        index_io::set_entry_namespace(
            &mut new_entry_bytes,
            crate::record_build::fn_namespace_after_rename(old, new_basename),
        )?;
    }
    // The file's sizes and attributes go with its entry to the new name.
    let (node, entry) = index_entry_io(
        io,
        parent_rec,
        Some(file_rec),
        ir_flags,
        &old_basename,
        &upcase,
    )?
    .ok_or_else(|| {
        Error::not_found(format!(
            "no index entry for '{old_basename}' in parent record {parent_rec}"
        ))
    })?;
    index_io::keep_duplicated_sizes(
        &mut new_entry_bytes,
        &node[entry.record_offset..entry.record_offset + entry.length],
    )?;

    if indexed {
        let (node, entry) = index_entry_io(
            io,
            parent_rec,
            Some(file_rec),
            ir_flags,
            &old_basename,
            &upcase,
        )?
        .ok_or_else(|| {
            Error::not_found(format!(
                "no index entry for '{old_basename}' in parent record {parent_rec}"
            ))
        })?;
        let old_entry = node[entry.record_offset..entry.record_offset + entry.length].to_vec();
        return move_index_entry_io(
            io,
            parent_rec,
            file_rec,
            &old_basename,
            new_basename,
            &old_entry,
            &new_entry_bytes,
            |io| {
                rename_file_name_io(
                    io,
                    file_rec,
                    parent_rec,
                    &old_basename,
                    |record| {
                        replace_file_name_with_new_name(
                            record,
                            &old_basename,
                            new_basename,
                            parent_reference,
                            nt_time,
                            is_dir,
                        )
                    },
                    |namespace| {
                        renamed_file_name_attribute(
                            parent_reference,
                            new_basename,
                            nt_time,
                            is_dir,
                            namespace,
                        )
                    },
                )
            },
        );
    }

    // A rename is two record writes with no journal between them, and
    // each one is durable on its own. So step 1 has to be undoable:
    // otherwise a failure in step 2 leaves the parent index naming the
    // new basename while the file's own $FILE_NAME still says the old
    // one — a torn rename, which chkdsk reports and this crate would
    // have produced silently.
    //
    // `parent_record_bytes` was read above and nothing has written to
    // the parent since, so it is the pre-step-1 state.

    // 1) Swap the parent's $INDEX_ROOT entry. The table loaded at the
    // top of this function serves both halves: the lookup that finds
    // the old entry and the collated insert of the new one, which had
    // been loading it a second time.
    update_mft_record_io(io, parent_rec, |record| {
        let old_entry = index_io::find_index_entry(record, &old_basename, Some(&upcase))?
            .ok_or_else(|| Error::not_found(format!("old entry '{old_basename}' not found")))?;
        index_io::remove_index_entry(record, &old_entry, index_io::BlockKind::IndexRoot)?;
        index_io::insert_entry_into_index_root_with_collation(
            record,
            &new_entry_bytes,
            new_basename,
            Some(&upcase),
        )
    })?;

    // 2) Update the file's own $FILE_NAME attribute(s).
    if let Err(step_two) = rename_file_name_io(
        io,
        file_rec,
        parent_rec,
        &old_basename,
        |record| {
            replace_file_name_with_new_name(
                record,
                &old_basename,
                new_basename,
                parent_reference,
                nt_time,
                is_dir,
            )
        },
        |namespace| {
            renamed_file_name_attribute(parent_reference, new_basename, nt_time, is_dir, namespace)
        },
    ) {
        // Put the index back, so the failure leaves the volume as it
        // was rather than half-renamed.
        return Err(
            match crate::mft_io::restore_mft_record_io(io, parent_rec, &parent_record_bytes) {
                Ok(()) => step_two,
                // Both the rename and its undo failed. The volume IS
                // torn now, and no further write here can be trusted to
                // fix it, so the error says exactly what is on disk
                // rather than reporting only the first failure.
                Err(rollback) => step_two.map_message(|m| {
                    format!(
                        "{m}; and rolling the index entry back failed too ({rollback}): \
                         directory '{new_basename}' entry stands while the file's $FILE_NAME \
                         still reads '{old_basename}' — run chkdsk"
                    )
                }),
            },
        );
    }

    Ok(())
}

/// Look up `name` in `parent_rec`'s directory index (resident
/// `$INDEX_ROOT` first, then any `$INDEX_ALLOCATION` overflow) and
/// return the referenced MFT record number, or `None` if absent.
fn find_existing_entry_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    name: &str,
) -> Result<Option<u64>, Error> {
    // The directory index is ordered by COLLATION_FILE_NAME, so a
    // lookup in it has to fold case the same way the insert did;
    // see `index_io::find_index_entry`.
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
    if let Some(e) = index_io::find_index_entry(&parent_record_bytes, name, Some(&upcase))? {
        return Ok(Some(e.file_record_number));
    }
    let ir_flags = index_io::index_root_flags(&parent_record_bytes)
        .ok_or_else(|| missing_index_root(&parent_record_bytes, "add a name to a directory"))?;
    if ir_flags & index_io::IH_FLAG_HAS_SUBNODES != 0 {
        let ia = idx_block::load_for_directory_io(io, parent_rec)?;
        for vcn in ia.tree_block_vcns(io)? {
            let blk = idx_block::read_indx_block_io(io, &ia, vcn)?;
            if let Some(e) = index_io::find_entry_in_indx_block(&blk, name, Some(&upcase))? {
                return Ok(Some(e.file_record_number));
            }
        }
    }
    Ok(None)
}

/// Outcome of [`replace_existing_dest_io`], telling the caller how to
/// proceed with the actual rename.
enum ReplaceDisposition {
    /// `new_basename` was free — the rename creates it as a new entry.
    NoDestination,
    /// An existing destination was removed — the rename can now proceed
    /// into the cleared slot.
    RemovedDestination,
    /// `new_basename` is another hard link to the *source* record, so
    /// POSIX `rename(2)` is a terminal no-op. The caller must return
    /// success immediately without touching the index — otherwise the
    /// rename's duplicate-name check would (wrongly) report
    /// `"already exists"`.
    NoopSameRecord,
}

/// The replace half of [`rename_replace_io`]: if `new_basename` already
/// exists in `parent_rec`, validate POSIX type compatibility against the
/// source (`src_rec`) and then remove the existing destination — freeing
/// its record + clusters for a file, or dropping it like `rmdir` for an
/// empty directory. Returns [`ReplaceDisposition::NoDestination`] when
/// the destination doesn't exist.
///
/// All read-only validation (type rules; the variable-length
/// `$INDEX_ALLOCATION`-overflow constraint) happens before the
/// destructive removal, so a rejected replace leaves the volume
/// untouched.
fn replace_existing_dest_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    src_rec: u64,
    new_basename: &str,
    same_length: bool,
) -> Result<ReplaceDisposition, Error> {
    let Some(dest_rec) = find_existing_entry_record_io(io, parent_rec, new_basename)? else {
        return Ok(ReplaceDisposition::NoDestination);
    };

    // Renaming a name onto one of its own hard links is a POSIX no-op;
    // dropping the shared record here would be wrong, and the rename must
    // not proceed (its duplicate-name check would reject `new_basename`).
    if dest_rec == src_rec {
        return Ok(ReplaceDisposition::NoopSameRecord);
    }

    refuse_metafile_io(io, dest_rec, "rename over")?;
    let (_, src_bytes) = read_mft_record_io(io, src_rec)?;
    let src_is_dir = crate::mft_io::record_flags(&src_bytes) & MFT_FLAG_DIRECTORY != 0;
    let (_, dest_bytes) = read_mft_record_io(io, dest_rec)?;
    let dest_is_dir = crate::mft_io::record_flags(&dest_bytes) & MFT_FLAG_DIRECTORY != 0;

    // POSIX rename(2) forbids crossing the file/directory boundary:
    // EISDIR / ENOTDIR respectively.
    if !src_is_dir && dest_is_dir {
        return Err(Error::is_directory(format!(
            "rename: cannot replace '{new_basename}': destination is a directory"
        )));
    }
    if src_is_dir && !dest_is_dir {
        return Err(Error::not_directory(format!(
            "rename: cannot replace '{new_basename}' with a directory: \
             destination is not a directory"
        )));
    }

    // The variable-length rename that follows requires a resident-only
    // parent index. Reject an overflowed parent here, BEFORE removing the
    // destination, so an unsupported parent never loses the dest.
    if !same_length {
        let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;
        let pir = index_io::index_root_flags(&parent_record_bytes)
            .ok_or_else(|| missing_index_root(&parent_record_bytes, "rename within a directory"))?;
        if pir & index_io::IH_FLAG_HAS_SUBNODES != 0 {
            return Err(Error::io("variable-length rename MVP: parent has $INDEX_ALLOCATION overflow — not yet supported"));
        }
    }

    if dest_is_dir {
        remove_dir_record_io(io, parent_rec, dest_rec, new_basename, new_basename)?;
    } else {
        remove_file_record_io(io, parent_rec, dest_rec, new_basename)?;
    }
    Ok(ReplaceDisposition::RemovedDestination)
}

/// The namespace of `record`'s `$FILE_NAME` called `name` in directory
/// `parent_rec`, if it has one.
fn file_name_namespace(record: &[u8], parent_rec: u64, name: &str) -> Option<u8> {
    find_file_name_by_name(record, parent_rec, name).map(|(_, namespace)| namespace)
}

/// The namespace of the file's `$FILE_NAME` called `name` in directory
/// `parent_rec`, read from `record`, its base record, or from the extension
/// record that holds it when the file has an `$ATTRIBUTE_LIST` (#785).
fn file_name_namespace_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_rec: u64,
    record: &[u8],
    parent_rec: u64,
    name: &str,
) -> Result<Option<u8>, Error> {
    if let Some(namespace) = file_name_namespace(record, parent_rec, name) {
        return Ok(Some(namespace));
    }
    if attr_io::find_attribute(record, AttrType::AttributeList, None).is_none() {
        return Ok(None);
    }
    let listed = crate::attr_list::ListedFile::open(io, file_rec)?;
    Ok(listed.file_name_namespace(parent_rec, name))
}

/// The first `$FILE_NAME` in `record` whose name is `name` and whose parent
/// is directory record `parent_rec`, and its namespace. A file with hard
/// links can be called `name` in two directories, so the name alone does
/// not say which `$FILE_NAME` is meant (#1495).
pub(crate) fn find_file_name_by_name(
    record: &[u8],
    parent_rec: u64,
    name: &str,
) -> Option<(attr_io::AttrLocation, u8)> {
    let wanted: Vec<u16> = name.encode_utf16().collect();
    attr_io::iter_attributes(record)
        .filter(|loc| loc.type_code == AttrType::FileName as u32)
        .find_map(|loc| {
            let value = loc.attr_offset + loc.resident_value_offset? as usize;
            let len = loc.resident_value_length? as usize;
            let parent = u64::from_le_bytes(record.get(value..value + 8)?.try_into().ok()?);
            let name_length = *record.get(value + 0x40)? as usize;
            if parent & 0x0000_FFFF_FFFF_FFFF != parent_rec
                || len < 0x42 + name_length * 2
                || name_length != wanted.len()
            {
                return None;
            }
            let cur: Vec<u16> = record
                .get(value + 0x42..value + 0x42 + name_length * 2)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let namespace = record[value + 0x41];
            (cur == wanted).then_some((loc, namespace))
        })
}

/// Rename the file's own `$FILE_NAME` named `old` in directory `parent_rec`
/// with `rename`. A file with an `$ATTRIBUTE_LIST` may hold the name in an
/// extension record, so its rename goes through the list, and a name that
/// no longer fits its record is `moved` through it (#780).
fn rename_file_name_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_rec: u64,
    parent_rec: u64,
    old: &str,
    rename: impl Fn(&mut [u8]) -> Result<(), Error>,
    moved: impl Fn(u8) -> Result<Vec<u8>, Error>,
) -> Result<(), Error> {
    let (_, record) = read_mft_record_io(io, file_rec)?;
    if attr_io::find_attribute(&record, AttrType::AttributeList, None).is_none() {
        return update_mft_record_io(io, file_rec, rename);
    }
    let mut listed = crate::attr_list::ListedFile::open(io, file_rec)?;
    if let Err(e) = listed.rename_file_name(io, parent_rec, old, rename, moved) {
        return Err(listed.abandon(io, e));
    }
    listed.commit(io)
}

/// A same-length rename never grows a `$FILE_NAME`, so it has nothing to
/// move.
fn nothing_to_move(_: u8) -> Result<Vec<u8>, Error> {
    Err(Error::io("a same-length rename has no $FILE_NAME to move"))
}

/// The whole `$FILE_NAME` attribute a rename to `new_name` moves through
/// the list: the value [`replace_file_name_with_new_name`] writes.
fn renamed_file_name_attribute(
    parent_reference: u64,
    new_name: &str,
    nt_time: u64,
    is_dir: bool,
    old_namespace: u8,
) -> Result<Vec<u8>, Error> {
    let mut attr = crate::record_build::build_file_name_attribute(
        0,
        parent_reference,
        new_name,
        nt_time,
        is_dir,
    )?;
    let new_utf16: Vec<u16> = new_name.encode_utf16().collect();
    let namespace = crate::record_build::fn_namespace_after_rename(old_namespace, new_name);
    let value = build_file_name_value(parent_reference, &new_utf16, nt_time, is_dir, namespace);
    let offset = u16::from_le_bytes([attr[0x14], attr[0x15]]) as usize;
    if attr.len() < offset + value.len() {
        return Err(Error::io("a built $FILE_NAME is shorter than its value"));
    }
    attr[offset..offset + value.len()].copy_from_slice(&value);
    Ok(attr)
}

fn replace_file_name_with_new_name(
    record: &mut [u8],
    old_name: &str,
    new_name: &str,
    parent_reference: u64,
    nt_time: u64,
    is_dir: bool,
) -> Result<(), Error> {
    let old_utf16: Vec<u16> = old_name.encode_utf16().collect();
    let new_utf16: Vec<u16> = new_name.encode_utf16().collect();
    if new_utf16.is_empty() || new_utf16.len() > 255 {
        return Err(Error::invalid("invalid new name length"));
    }

    loop {
        let mut target: Option<(usize, u8)> = None;
        for loc in attr_io::iter_attributes(record) {
            if loc.type_code != attr_io::AttrType::FileName as u32 {
                continue;
            }
            let val_off = match loc.resident_value_offset {
                Some(v) => v as usize,
                None => continue,
            };
            let data_start = loc.attr_offset + val_off;
            // Only the name in this directory: a hard link can have the
            // same name in another one, and renaming that too wrote this
            // directory over its parent (#1495).
            let parent = u64::from_le_bytes(
                record[data_start..data_start + 8]
                    .try_into()
                    .expect("eight bytes"),
            );
            if parent & 0x0000_FFFF_FFFF_FFFF != parent_reference & 0x0000_FFFF_FFFF_FFFF {
                continue;
            }
            let name_length_byte = record[data_start + 0x40] as usize;
            if name_length_byte != old_utf16.len() {
                continue;
            }
            let name_start = data_start + 0x42;
            let cur: Vec<u16> = record[name_start..name_start + name_length_byte * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            if cur == old_utf16 {
                let ns = record[data_start + 0x41];
                target = Some((loc.attr_offset, ns));
                break;
            }
        }
        let Some((attr_offset, namespace)) = target else {
            break;
        };
        // The new name's namespace, not the old one's (#492).
        let namespace = crate::record_build::fn_namespace_after_rename(namespace, new_name);
        let value = build_file_name_value(parent_reference, &new_utf16, nt_time, is_dir, namespace);
        crate::attr_resize::set_resident_value(record, attr_offset, &value)?;
    }
    Ok(())
}

fn build_file_name_value(
    parent_reference: u64,
    name_utf16: &[u16],
    nt_time: u64,
    is_dir: bool,
    namespace: u8,
) -> Vec<u8> {
    let v_len = 0x42 + name_utf16.len() * 2;
    let mut v = vec![0u8; v_len];
    v[0..8].copy_from_slice(&parent_reference.to_le_bytes());
    v[8..16].copy_from_slice(&nt_time.to_le_bytes());
    v[16..24].copy_from_slice(&nt_time.to_le_bytes());
    v[24..32].copy_from_slice(&nt_time.to_le_bytes());
    v[32..40].copy_from_slice(&nt_time.to_le_bytes());
    v[40..48].copy_from_slice(&0u64.to_le_bytes());
    v[48..56].copy_from_slice(&0u64.to_le_bytes());
    let fa: u32 = if is_dir { 0x10000000 | 0x20 } else { 0x20 };
    v[56..60].copy_from_slice(&fa.to_le_bytes());
    v[60..64].copy_from_slice(&0u32.to_le_bytes());
    v[0x40] = name_utf16.len() as u8;
    v[0x41] = namespace;
    for (i, c) in name_utf16.iter().enumerate() {
        let off = 0x42 + i * 2;
        v[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }
    v
}

/// Delete a regular file:
/// 1. Remove the parent dir's index entry for the file.
/// 2. Free the file's data-run clusters via `truncate` to zero.
/// 3. Clear the IN_USE flag in the file's MFT record.
/// 4. Flip the file's bit in `$MFT:$Bitmap` to free.
///
/// Refuses directories: those are removed with [`rmdir`].
///
/// Order matters: step 1 makes the file unreachable by name, then
/// steps 2-4 free the backing storage. A crash between 1 and 4 leaks
/// an MFT record + clusters (recoverable by scan); a reversed order
/// could leave the file name pointing at a freed+reallocated record.
pub fn unlink(image: &Path, file_path: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    unlink_io(&mut io, file_path)
}

pub fn unlink_io<T: BlockIo + ?Sized>(io: &mut T, file_path: &str) -> Result<(), Error> {
    let parent_path = parent_path_of(file_path);
    unlink_unstamped_io(io, file_path)?;
    let parent = resolve_path_to_record_number_io(io, &parent_path)?;
    stamp_written_io(io, parent)
}

/// [`unlink_io`] without advancing the parent's times; see
/// [`stamp_written_io`].
fn unlink_unstamped_io<T: BlockIo + ?Sized>(io: &mut T, file_path: &str) -> Result<(), Error> {
    let (parent_rec, file_rec, basename) = resolve_parent_and_child_io(io, file_path, "unlink")?;
    refuse_metafile_io(io, file_rec, &format!("unlink {file_path}"))?;

    // Refuse directory targets.
    let (_, file_record_bytes) = read_mft_record_io(io, file_rec)?;
    let flags = crate::mft_io::record_flags(&file_record_bytes);
    if flags & MFT_FLAG_DIRECTORY != 0 {
        return Err(Error::is_directory(format!(
            "unlink: '{file_path}' is a directory — use rmdir"
        )));
    }

    remove_file_record_io(io, parent_rec, file_rec, &basename)
}

/// The `$Bitmap` clusters backing **every** non-resident attribute in
/// `record`, as `(lcn, count)` runs — the unnamed `$DATA`, any named
/// `$DATA` streams, and any attribute promoted to non-resident. Resident
/// attributes own no clusters (their value lives inside the MFT record).
/// Sparse holes (`lcn == None`) hold no allocation and are skipped.
///
/// Used by the file-delete path: freeing only the unnamed `$DATA` (as it
/// historically did) leaked the runs of named streams / promoted
/// attributes on every last-link delete. The caller decodes every record
/// of the file, base and extension records alike (#565), before it frees
/// any of them, so a malformed mapping is found before anything is
/// written rather than half way through.
fn nonresident_runs(record: &[u8]) -> Result<Vec<(u64, u64)>, Error> {
    let mut to_free: Vec<(u64, u64)> = Vec::new();
    for loc in attr_io::iter_attributes(record) {
        if loc.is_resident {
            continue;
        }
        let Some(mapping_offset) = loc.non_resident_mapping_pairs_offset else {
            continue;
        };
        let mapping_start = loc.attr_offset + mapping_offset as usize;
        let mapping_end = loc.attr_offset + loc.attr_length;
        if mapping_start >= mapping_end || mapping_end > record.len() {
            continue;
        }
        for run in data_runs::decode_runs(&record[mapping_start..mapping_end])? {
            if let (Some(lcn), len) = (run.lcn, run.length) {
                if len > 0 {
                    to_free.push((lcn, len));
                }
            }
        }
    }
    Ok(to_free)
}

/// Free `(lcn, count)` runs in `$Bitmap`.
fn free_runs_io<T: BlockIo + ?Sized>(io: &mut T, runs: &[(u64, u64)]) -> Result<(), Error> {
    if runs.is_empty() {
        return Ok(());
    }
    let bm = bitmap::locate_bitmap_io(io)?;
    for &(lcn, n) in runs {
        bitmap::free_io(io, &bm, lcn, n)
            .map_err(|e| e.context(format!("free clusters [{lcn}..{}]", lcn + n)))?;
    }
    Ok(())
}

/// The extension records `base`'s `$ATTRIBUTE_LIST` names, by number, each
/// checked to be in use and to name `base` as its base record (#565).
/// Empty when the record has no list.
///
/// ntfs-3g and Windows move attributes out of a full base record into
/// extension records and list where each went. Retiring the base record
/// alone leaves those records in use, owned by a record that is not, and
/// every cluster their attributes map allocated: the orphaned segments
/// chkdsk reports. A record the list names that is free, or that belongs
/// to another file, is a list this driver does not understand, and the
/// unlink is refused before anything is written.
fn extension_records_io<T: BlockIo + ?Sized>(
    io: &mut T,
    base: u64,
    base_record: &[u8],
) -> Result<Vec<(u64, Vec<u8>)>, Error> {
    if attr_io::find_attribute(base_record, AttrType::AttributeList, None).is_none() {
        return Ok(Vec::new());
    }
    let list = crate::read::read_attribute_value(io, base, AttrType::AttributeList, None)?;
    let numbers: std::collections::BTreeSet<u64> = crate::read::parse_attribute_list(&list)?
        .into_iter()
        .map(|e| e.record_number)
        .filter(|&r| r != base)
        .collect();
    let mut records = Vec::with_capacity(numbers.len());
    for n in numbers {
        let (_, record) = read_mft_record_io(io, n)?;
        if crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
            return Err(Error::io(format!(
                "unlink: the $ATTRIBUTE_LIST of record {base} names record {n}, which is not \
                 in use"
            )));
        }
        let owner = u64::from_le_bytes(record[0x20..0x28].try_into().expect("8 bytes"))
            & 0x0000_FFFF_FFFF_FFFF;
        if owner != base {
            return Err(Error::io(format!(
                "unlink: the $ATTRIBUTE_LIST of record {base} names record {n}, whose base \
                 record is {owner}"
            )));
        }
        records.push((n, record));
    }
    Ok(records)
}

/// Free a regular-file MFT record and detach `basename` (which must
/// reference `file_rec`) from `parent_rec`. Shared by [`unlink_io`] and
/// the rename-with-replace path. Honors hard links: when more than one
/// name remains only the named link is dropped and storage is preserved;
/// the record + clusters are freed only when the last link goes away.
/// The caller must already have verified `file_rec` is NOT a directory.
fn remove_file_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_rec: u64,
    file_rec: u64,
    basename: &str,
) -> Result<(), Error> {
    let (_, file_record_bytes) = read_mft_record_io(io, file_rec)?;

    // 1) Remove the parent's index entry. Dispatch on IR flags.
    let (_, parent_record_bytes) = read_mft_record_io(io, parent_rec)?;

    // Pre-flight for the multi-link path (step 1b below): the file-record
    // mutation there must be able to locate the matching $FILE_NAME. Verify
    // that NOW, before the destructive parent-index removal — otherwise a
    // failure in step 1b would leave the parent entry gone while the file
    // record still holds the name and an unchanged hard_link_count (an
    // orphaned, chkdsk-flagged inconsistency). On the happy path this is a
    // pure read; on-disk behaviour is unchanged.
    let hard_link_count = u16::from_le_bytes([file_record_bytes[0x12], file_record_bytes[0x13]]);
    let parent_seq = crate::mft_io::record_sequence(&parent_record_bytes);
    let parent_reference = crate::record_build::encode_file_reference(parent_rec, parent_seq);
    // Dropping one of several names of a file that carries an
    // $ATTRIBUTE_LIST takes the $FILE_NAME out of whichever record holds
    // it, with its list entry (#778). It is planned in memory now, so a
    // name or a list this cannot follow refuses the unlink before the
    // parent's index entry goes.
    let listed = if hard_link_count > 1
        && attr_io::find_attribute(&file_record_bytes, AttrType::AttributeList, None).is_some()
    {
        let mut listed = crate::attr_list::ListedFile::open(io, file_rec)?;
        listed.remove_file_name(parent_reference, basename)?;
        Some(listed)
    } else {
        None
    };
    if hard_link_count > 1
        && listed.is_none()
        && find_file_name_attr(&file_record_bytes, parent_reference, basename).is_none()
    {
        return Err(Error::io(format!(
            "unlink: no $FILE_NAME for '{basename}' under parent {parent_rec}"
        )));
    }

    // The last name takes the whole file with it: its extension records
    // and every cluster any of its records maps (#565). All of them are
    // read and decoded now, before the parent's index entry goes, so a
    // list or a mapping this cannot follow refuses the unlink with
    // nothing written.
    let (extensions, runs) = if hard_link_count > 1 {
        (Vec::new(), Vec::new())
    } else {
        let extensions = extension_records_io(io, file_rec, &file_record_bytes)?;
        let mut runs = nonresident_runs(&file_record_bytes)?;
        for (_, record) in &extensions {
            runs.extend(nonresident_runs(record)?);
        }
        (extensions, runs)
    };

    // The last name takes the file's entries in the $Extend view indexes
    // with it (#478), and its quota charge off its owner (#674). Tried
    // before anything is written, so an index this cannot change refuses
    // the unlink with nothing written.
    if hard_link_count <= 1 {
        let refund = quota_refund_io(io, file_rec, &file_record_bytes)?;
        drop_view_index_entries_io(io, file_rec, &file_record_bytes)?;
        give_back_quota_io(io, refund)?;
    }

    remove_parent_index_entry_io(io, parent_rec, file_rec, basename)?;

    // 1b) If the file has multiple hard links, removing one name must NOT
    //     free the record or its clusters — only drop the matching
    //     $FILE_NAME attribute and decrement hard_link_count. Storage is
    //     freed only when the LAST link goes away (the count==1 path below).
    //     `hard_link_count` / `parent_reference` were computed (and the
    //     $FILE_NAME presence verified) in the pre-flight above.
    if let Some(listed) = listed {
        return listed.commit(io);
    }
    if hard_link_count > 1 {
        update_mft_record_io(io, file_rec, |record| {
            let loc = find_file_name_attr(record, parent_reference, basename).ok_or_else(|| {
                format!("unlink: no $FILE_NAME for '{basename}' under parent {parent_rec}")
            })?;
            let bytes_used =
                u32::from_le_bytes([record[0x18], record[0x19], record[0x1A], record[0x1B]])
                    as usize;
            record.copy_within(
                loc.attr_offset + loc.attr_length..bytes_used,
                loc.attr_offset,
            );
            for byte in &mut record[bytes_used - loc.attr_length..bytes_used] {
                *byte = 0;
            }
            let new_bu = (bytes_used - loc.attr_length) as u32;
            record[0x18..0x1C].copy_from_slice(&new_bu.to_le_bytes());
            let cur = u16::from_le_bytes([record[0x12], record[0x13]]);
            record[0x12..0x14].copy_from_slice(&cur.saturating_sub(1).to_le_bytes());
            Ok(())
        })?;
        return Ok(());
    }

    // 2) RETIRE THE RECORD FIRST, THEN FREE THE CLUSTERS. This is the
    //    ordering `truncate` documents, and this path used to run it
    //    backwards (#141).
    //
    //    Freeing first opens a window where the record is still IN_USE,
    //    its mapping pairs still name a set of clusters, and `$Bitmap`
    //    says those clusters are free. A crash there -- power loss, the
    //    device pulled, an I/O error in the next step -- leaves a live
    //    file pointing at free space, and the next `create_file`, `grow`
    //    or `promote` is handed those very clusters by
    //    `bitmap::find_free_run_io` and writes over the surviving file's
    //    contents. Two files, the same LCNs.
    //
    //    This way round the worst case is the one truncate's comment
    //    describes: clusters still marked allocated that nothing owns.
    //    Wasted space, recoverable by a scan, and nothing is overwritten.
    //
    //    The base record goes first and its extension records after it: a
    //    crash between them leaves extension records whose base is free,
    //    which chkdsk deletes, rather than a live base record naming
    //    extension records that are not.
    for record_number in std::iter::once(file_rec).chain(extensions.iter().map(|(n, _)| *n)) {
        update_mft_record_io(io, record_number, |record| {
            let flags_off = 0x16;
            let cur = u16::from_le_bytes([record[flags_off], record[flags_off + 1]]);
            let new = cur & !crate::mft_io::MFT_FLAG_IN_USE;
            record[flags_off..flags_off + 2].copy_from_slice(&new.to_le_bytes());
            Ok(())
        })?;
    }

    // 3) Free the clusters of EVERY non-resident attribute, not just the
    //    unnamed $DATA: named non-resident $DATA streams and any attribute
    //    promoted to non-resident own clusters in $Bitmap too, in the base
    //    record and in every extension record. Freeing only the unnamed
    //    $DATA (as this path used to) leaked theirs on every last-link
    //    delete. Resident attributes live inside the MFT record and are
    //    reclaimed when its bit is freed below.
    //
    //    Decoded from the copies taken BEFORE the flags were cleared, so
    //    the mapping pairs are the ones the file had.
    free_runs_io(io, &runs)?;

    // 4) Free the MFT record bits.
    let mbm = mft_bitmap::locate_io(io)?;
    mft_bitmap::free_io(io, &mbm, file_rec)?;
    for (record_number, _) in &extensions {
        mft_bitmap::free_io(io, &mbm, *record_number)?;
    }

    Ok(())
}

/// POSIX-style `remove`: dispatch by type. Directories go through
/// [`rmdir_io`] (which enforces emptiness), regular files through
/// [`unlink_io`]. Both `unlink` and `rmdir` deliberately refuse the
/// other's type; this is the single entrypoint that routes correctly.
pub fn remove(image: &Path, path: &str) -> Result<(), Error> {
    let mut io = open_for_write(image)?;
    remove_io(&mut io, path)
}

pub fn remove_io<T: BlockIo + ?Sized>(io: &mut T, path: &str) -> Result<(), Error> {
    let (_, rec, _) = resolve_parent_and_child_io(io, path, "remove")?;
    refuse_metafile_io(io, rec, &format!("remove {path}"))?;
    let (_, record_bytes) = read_mft_record_io(io, rec)?;
    if crate::mft_io::record_flags(&record_bytes) & MFT_FLAG_DIRECTORY != 0 {
        rmdir_io(io, path)
    } else {
        unlink_io(io, path)
    }
}

/// Resolve `old_path` to `(parent_record_number, file_record_number, basename)`.
#[allow(dead_code)]
fn resolve_parent_and_child(image: &Path, old_path: &str) -> Result<(u64, u64, String), Error> {
    let mut io = PathIo::open_ro(image)?;
    resolve_parent_and_child_io(&mut io, old_path, "rename")
}

///
/// `what` names the operation, for the refusal of the root: it has no
/// entry in a parent to rename or remove, and the message used to say
/// "cannot rename root" whichever operation it was (#501).
fn resolve_parent_and_child_io<T: BlockIo + ?Sized>(
    io: &mut T,
    old_path: &str,
    what: &str,
) -> Result<(u64, u64, String), Error> {
    let p = old_path.trim_start_matches('/');
    if p.is_empty() {
        return Err(Error::refused(format!(
            "{what}: '/' is the root directory, which has no entry in a parent directory"
        )));
    }
    let (parent_path, basename) = match p.rsplit_once('/') {
        Some((par, base)) => (par, base),
        None => ("", p),
    };
    let parent_full = format!("/{parent_path}");
    let parent_rec = resolve_path_to_record_number_io(io, &parent_full)?;
    let file_rec = resolve_path_to_record_number_io(io, old_path)?;
    // THE NAME AS STORED, NOT AS SPELLED.
    //
    // Resolution matches each component case-insensitively, as the index
    // collates, and every caller then looks the record's `$FILE_NAME` up by
    // the name returned here, case-sensitively. Returning the caller's
    // spelling renamed `FILE.TXT` through `/d/file.txt` in the index and
    // left the record's `$FILE_NAME` saying `FILE.TXT`, a file ntfs3 cannot
    // open, and made a case-only rename spelled like its target a no-op
    // (#491).
    let stored = stored_file_name_io(io, file_rec, parent_rec, basename)?;
    Ok((
        parent_rec,
        file_rec,
        stored.unwrap_or_else(|| basename.to_string()),
    ))
}

/// The spelling `file_rec`'s `$FILE_NAME` under `parent_rec` stores for
/// `name`: the one whose name collates equal to `name` under `$UpCase`.
fn stored_file_name_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_rec: u64,
    parent_rec: u64,
    name: &str,
) -> Result<Option<String>, Error> {
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    let (_, record) = read_mft_record_io(io, file_rec)?;
    let wanted: Vec<u16> = name.encode_utf16().collect();
    let stored = attr_io::iter_attributes(&record)
        .filter(|loc| loc.type_code == AttrType::FileName as u32)
        .find_map(|loc| {
            let value = loc.attr_offset + loc.resident_value_offset? as usize;
            let len = loc.resident_value_length? as usize;
            let parent = u64::from_le_bytes(record.get(value..value + 8)?.try_into().ok()?);
            let name_length = *record.get(value + 0x40)? as usize;
            if parent & 0x0000_FFFF_FFFF_FFFF != parent_rec || len < 0x42 + name_length * 2 {
                return None;
            }
            let stored: Vec<u16> = record
                .get(value + 0x42..value + 0x42 + name_length * 2)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            (upcase.cmp_names(&stored, &wanted) == std::cmp::Ordering::Equal)
                .then(|| String::from_utf16(&stored).ok())
                .flatten()
        });
    Ok(stored)
}

/// Walk `file_path` natively and return the target's MFT record number.
pub fn resolve_path_to_record_number(path: &Path, file_path: &str) -> Result<u64, Error> {
    let mut io = PathIo::open_ro(path)?;
    resolve_path_to_record_number_io(&mut io, file_path)
}

/// `BlockIo`-based equivalent of [`resolve_path_to_record_number`]. Used
/// by the handle-based mutator path so a single `BlockIo` services both
/// the resolve and any subsequent writes.
pub fn resolve_path_to_record_number_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<u64, Error> {
    // Native read layer: resolves `.`/`..` and matches names case-insensitively
    // via the on-disk `$UpCase` table (COLLATION_FILE_NAME), same as the
    // upstream finder did — no dependency on the `ntfs` crate.
    crate::read::resolve_path(io, file_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr_io::attr_off;
    use crate::block_io::BlockIo;
    use crate::data_runs::DataRun;
    use crate::mkfs::format_filesystem;

    // --- BlockIo harness for I/O tests ---------------------------------------
    //
    // Each test's volume lives in a sparse file on disk (`ScratchVolume`),
    // never in memory: a test reads back only the records and regions it
    // checks.
    use crate::test_image::ScratchVolume;

    struct RejectsWritesWithPromotionWords {
        inner: ScratchVolume,
        writes_attempted: usize,
    }

    impl RejectsWritesWithPromotionWords {
        fn new(inner: ScratchVolume) -> Self {
            Self {
                inner,
                writes_attempted: 0,
            }
        }
    }

    impl BlockIo for RejectsWritesWithPromotionWords {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            self.inner.read_exact_at(offset, buf)
        }

        fn write_all_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<(), String> {
            self.writes_attempted += 1;
            Err("injected non-resident capacity transport failure".to_string())
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    fn fresh_vol() -> ScratchVolume {
        // 16 MiB: mkfs places $MFTMirr at cluster_count/2 and requires the
        // primary metadata region (boot + 64-cluster $MFT + ~3.78 MiB
        // $LogFile + $UpCase + …) to end before that midpoint. With
        // mft_record_size = 4096 the region ends near LCN 1049, so the
        // midpoint must exceed it: 8 MiB (midpoint 1024) is too small and
        // mkfs returns "volume too small for chosen layout"; 16 MiB
        // (midpoint 2048) clears it with margin. Kept as small as
        // correctness allows so parallel runs under llvm-cov don't
        // exhaust the disk.
        const SIZE: u64 = 16 * 1024 * 1024;
        let mut dev = ScratchVolume::new("write-test", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some("WRTEST"),
            Some(0xAABB_CCDD),
        )
        .expect("format_filesystem");
        dev
    }

    // --- create_file_io -------------------------------------------------------

    #[test]
    fn new_children_inherit_their_parents_inheritable_aces_through_secure() {
        use crate::descriptor_edit::{plan_io, write_io, Edit, ACCESS_ALLOWED};
        use crate::security_descriptor::{OwnedAcl, SecurityDescriptor};

        const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        let plan = plan_io(
            &mut dev,
            "/d",
            &[Edit::InsertDaclAce {
                index: 0,
                ace_type: ACCESS_ALLOWED,
                flags: 0x3,
                mask: 0x2,
                sid: EVERYONE.to_vec(),
            }],
        )
        .expect("plan inheritable ACE");
        write_io(&mut dev, "/d", &plan).expect("write inheritable ACE");
        let parent_id = read_security_id_io(&mut dev, "/d").unwrap().unwrap();
        let parent_bytes = crate::sds::file_descriptor_io(&mut dev, "/d").unwrap();

        create_file_io(&mut dev, "/d", "f").expect("create /d/f");
        mkdir_io(&mut dev, "/d", "sub").expect("mkdir /d/sub");
        for (path, expected_flags) in [("/d/f", 0x10u8), ("/d/sub", 0x13u8)] {
            let child_id = read_security_id_io(&mut dev, path).unwrap().unwrap();
            assert_ne!(
                child_id, parent_id,
                "{path} gets its own inherited descriptor"
            );
            let bytes = crate::sds::file_descriptor_io(&mut dev, path).unwrap();
            assert_ne!(
                bytes, parent_bytes,
                "{path} does not reuse the parent descriptor"
            );
            let sd = SecurityDescriptor::parse(&bytes).expect("child descriptor parses");
            let aces = OwnedAcl::from_acl(sd.dacl().expect("child DACL")).aces;
            assert_eq!(
                aces.len(),
                1,
                "{path} inherits only the parent's inheritable ACE"
            );
            assert_eq!(
                aces[0].flags, expected_flags,
                "{path} propagated inheritance flags"
            );
            assert_eq!(
                match aces[0].body {
                    crate::security_descriptor::AceBody::Fields { mask, .. } => mask,
                    crate::security_descriptor::AceBody::Raw(_) => panic!("decoded ACE"),
                },
                0x2,
                "{path} keeps the inherited right"
            );
        }
    }

    #[test]
    fn new_children_inherit_their_parents_default_posix_acl() {
        use crate::unix_metadata::{
            decode_posix_acl, encode_posix_acl, inherit_posix_acl, PosixAclEntry, ACL_GROUP,
            ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER, ACL_USER_OBJ, POSIX_ACL_ACCESS,
            POSIX_ACL_DEFAULT, POSIX_ACL_UNDEFINED_ID,
        };
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        let default = vec![
            PosixAclEntry {
                tag: ACL_USER_OBJ,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_USER,
                perm: 6,
                id: 1000,
            },
            PosixAclEntry {
                tag: ACL_GROUP_OBJ,
                perm: 5,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_GROUP,
                perm: 4,
                id: 100,
            },
            PosixAclEntry {
                tag: ACL_MASK,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_OTHER,
                perm: 4,
                id: POSIX_ACL_UNDEFINED_ID,
            },
        ];
        let bytes = encode_posix_acl(&default).unwrap();
        write_ea_io(&mut dev, "/d", POSIX_ACL_DEFAULT, &bytes, 0).unwrap();

        create_file_io(&mut dev, "/d", "f").unwrap();
        mkdir_io(&mut dev, "/d", "sub").unwrap();
        fn eas_of<T: BlockIo + ?Sized>(
            dev: &mut T,
            path: &str,
            name: &[u8],
        ) -> Option<Vec<PosixAclEntry>> {
            list_eas_io(dev, path)
                .unwrap()
                .into_iter()
                .find(|ea| ea.name.eq_ignore_ascii_case(name))
                .map(|ea| decode_posix_acl(&ea.value).expect("stored ACL decodes"))
        }
        let expected_file = inherit_posix_acl(&default, 0o666).unwrap();
        assert_eq!(
            eas_of(&mut dev, "/d/f", POSIX_ACL_ACCESS),
            Some(expected_file),
            "a new file gets the default ACL masked by its creation mode"
        );
        assert_eq!(
            eas_of(&mut dev, "/d/f", POSIX_ACL_DEFAULT),
            None,
            "a new file has no default ACL"
        );
        let expected_dir = inherit_posix_acl(&default, 0o777).unwrap();
        assert_eq!(
            eas_of(&mut dev, "/d/sub", POSIX_ACL_ACCESS),
            Some(expected_dir),
            "a new directory gets the default ACL masked by its creation mode"
        );
        assert_eq!(
            eas_of(&mut dev, "/d/sub", POSIX_ACL_DEFAULT),
            Some(default),
            "a new directory keeps its parent's default ACL as its own"
        );
    }

    #[test]
    fn new_children_mask_their_inherited_posix_acl_by_the_requested_creation_mode() {
        use crate::unix_metadata::{
            decode_posix_acl, encode_posix_acl, inherit_posix_acl, PosixAclEntry, ACL_GROUP,
            ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER, ACL_USER_OBJ, POSIX_ACL_ACCESS,
            POSIX_ACL_DEFAULT, POSIX_ACL_UNDEFINED_ID,
        };
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        let default = vec![
            PosixAclEntry {
                tag: ACL_USER_OBJ,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_USER,
                perm: 6,
                id: 1000,
            },
            PosixAclEntry {
                tag: ACL_GROUP_OBJ,
                perm: 5,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_GROUP,
                perm: 4,
                id: 100,
            },
            PosixAclEntry {
                tag: ACL_MASK,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_OTHER,
                perm: 4,
                id: POSIX_ACL_UNDEFINED_ID,
            },
        ];
        let bytes = encode_posix_acl(&default).unwrap();
        write_ea_io(&mut dev, "/d", POSIX_ACL_DEFAULT, &bytes, 0).unwrap();

        create_file_mode_io(&mut dev, "/d", "f", 0o600).unwrap();
        mkdir_mode_io(&mut dev, "/d", "sub", 0o750).unwrap();
        fn eas_of<T: BlockIo + ?Sized>(
            dev: &mut T,
            path: &str,
            name: &[u8],
        ) -> Option<Vec<PosixAclEntry>> {
            list_eas_io(dev, path)
                .unwrap()
                .into_iter()
                .find(|ea| ea.name.eq_ignore_ascii_case(name))
                .map(|ea| decode_posix_acl(&ea.value).expect("stored ACL decodes"))
        }
        assert_eq!(
            eas_of(&mut dev, "/d/f", POSIX_ACL_ACCESS),
            Some(inherit_posix_acl(&default, 0o600).unwrap()),
            "a new file masks its inherited ACL by the requested creation mode"
        );
        assert_eq!(
            eas_of(&mut dev, "/d/sub", POSIX_ACL_ACCESS),
            Some(inherit_posix_acl(&default, 0o750).unwrap()),
            "a new directory masks its inherited ACL by the requested creation mode"
        );
        assert_eq!(
            eas_of(&mut dev, "/d/sub", POSIX_ACL_DEFAULT),
            Some(default),
            "a new directory keeps its parent's default ACL as its own"
        );
        let before = dev.snapshot();
        let err = create_file_mode_io(&mut dev, "/d", "bad", 0o040_644).unwrap_err();
        assert!(err.contains("mode"), "{err}");
        dev.assert_unchanged(&before, "refused file mode changed the volume");
        let err = mkdir_mode_io(&mut dev, "/d", "bad-dir", 0o100_755).unwrap_err();
        assert!(err.contains("mode"), "{err}");
        dev.assert_unchanged(&before, "refused directory mode changed the volume");
    }

    #[test]
    fn new_special_files_mask_their_inherited_posix_acl_by_their_mode() {
        use crate::unix_metadata::{
            decode_posix_acl, encode_posix_acl, inherit_posix_acl, PosixAclEntry, SpecialKind,
            ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER, ACL_USER_OBJ,
            POSIX_ACL_ACCESS, POSIX_ACL_DEFAULT, POSIX_ACL_UNDEFINED_ID,
        };
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        let default = vec![
            PosixAclEntry {
                tag: ACL_USER_OBJ,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_USER,
                perm: 6,
                id: 1000,
            },
            PosixAclEntry {
                tag: ACL_GROUP_OBJ,
                perm: 5,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_GROUP,
                perm: 4,
                id: 100,
            },
            PosixAclEntry {
                tag: ACL_MASK,
                perm: 7,
                id: POSIX_ACL_UNDEFINED_ID,
            },
            PosixAclEntry {
                tag: ACL_OTHER,
                perm: 4,
                id: POSIX_ACL_UNDEFINED_ID,
            },
        ];
        write_ea_io(
            &mut dev,
            "/d",
            POSIX_ACL_DEFAULT,
            &encode_posix_acl(&default).unwrap(),
            0,
        )
        .unwrap();

        create_special_io(&mut dev, "/d", "fifo", SpecialKind::Fifo, 0, 0, 0o640).unwrap();
        let stored = list_eas_io(&mut dev, "/d/fifo")
            .unwrap()
            .into_iter()
            .find(|ea| ea.name.eq_ignore_ascii_case(POSIX_ACL_ACCESS))
            .map(|ea| decode_posix_acl(&ea.value).expect("stored ACL decodes"));
        assert_eq!(
            stored,
            Some(inherit_posix_acl(&default, 0o640).unwrap()),
            "a new special file masks its inherited ACL by its requested mode"
        );
        assert!(
            !list_eas_io(&mut dev, "/d/fifo")
                .unwrap()
                .iter()
                .any(|ea| ea.name.eq_ignore_ascii_case(POSIX_ACL_DEFAULT)),
            "a special file keeps no default ACL of its own"
        );
    }

    #[test]
    fn creation_refuses_an_undefined_parent_security_id_without_writing() {
        let mut dev = fresh_vol();
        update_mft_record_io(&mut dev, 5, |record| {
            let off = si_security_id_offset(record)?;
            record[off..off + 4].copy_from_slice(&0x200u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "file").unwrap_err();
        assert!(err.contains("parent security id 0x200"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");
        let err = mkdir_io(&mut dev, "/", "directory").unwrap_err();
        assert!(err.contains("parent security id 0x200"), "{err}");
        dev.assert_unchanged(&before, "refused mkdir changed the volume");
    }

    #[test]
    fn an_unsupported_quota_record_version_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let root = u64::from(crate::mkfs::rec::ROOT);
        update_mft_record_io(&mut dev, root, |record| {
            let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                .expect("root $STANDARD_INFORMATION");
            let start = attr_io::resident_value_start(&loc).expect("resident");
            record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4]
                .copy_from_slice(&0x100u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &key)
            .unwrap()
            .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        // A version this crate does not know how to charge and refund under.
        control[0..4].copy_from_slice(&3u32.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &key, &control).unwrap();
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "new-owner.bin")
            .expect_err("an unsupported $Q record version must be refused");
        assert!(err.contains("version"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");
    }

    #[test]
    fn an_unsupported_owner_quota_record_version_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let root = u64::from(crate::mkfs::rec::ROOT);
        update_mft_record_io(&mut dev, root, |record| {
            let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                .expect("root $STANDARD_INFORMATION");
            let start = attr_io::resident_value_start(&loc).expect("resident");
            record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4]
                .copy_from_slice(&0x100u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "first.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        // A version this crate does not know how to charge and refund under.
        q[0..4].copy_from_slice(&3u32.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "second.bin")
            .expect_err("an unsupported owner $Q record version must be refused");
        assert!(err.contains("version"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");
    }

    #[test]
    fn a_named_stream_growing_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let data = vec![0x33u8; 8192];
        let err = write_named_stream_io(&mut dev, "/limited.bin", "s1", &data)
            .expect_err("growing a named stream past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused named stream write changed the volume");
    }

    #[test]
    fn a_resident_named_stream_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let data = vec![0x33u8; 100];
        let err = write_named_stream_resident_io(&mut dev, "/limited.bin", "s1", &data)
            .expect_err("a resident named stream past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(
            &before,
            "refused resident named stream write changed the volume",
        );
    }

    #[test]
    fn creation_over_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let root = u64::from(crate::mkfs::rec::ROOT);
        update_mft_record_io(&mut dev, root, |record| {
            let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                .expect("root $STANDARD_INFORMATION");
            let start = attr_io::resident_value_start(&loc).expect("resident");
            record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4]
                .copy_from_slice(&0x100u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let set_control_flags = |dev: &mut ScratchVolume, flags: u32| {
            let key = QUOTA_CONTROL_OWNER.to_le_bytes();
            let mut data = view_index::data_io(dev, quota_rec, view_index::QUOTA_INDEX, &key)
                .unwrap()
                .unwrap();
            data[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            view_index::put_io(dev, quota_rec, view_index::QUOTA_INDEX, &key, &data).unwrap();
        };
        let set_hard_limit = |dev: &mut ScratchVolume, limit: u64| {
            let key = 0x100u32.to_le_bytes();
            let mut data = view_index::data_io(dev, quota_rec, view_index::QUOTA_INDEX, &key)
                .unwrap()
                .unwrap();
            data[0x20..0x28].copy_from_slice(&limit.to_le_bytes());
            view_index::put_io(dev, quota_rec, view_index::QUOTA_INDEX, &key, &data).unwrap();
        };
        let owner_usage = |dev: &mut ScratchVolume| {
            let key = 0x100u32.to_le_bytes();
            let data = view_index::data_io(dev, quota_rec, view_index::QUOTA_INDEX, &key)
                .unwrap()
                .unwrap();
            u64::from_le_bytes(
                data[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                    .try_into()
                    .unwrap(),
            )
        };
        let (params, _) = read_mft_record_io(&mut dev, root).unwrap();
        let record_size = params.file_record_size;

        set_control_flags(&mut dev, QUOTA_FLAG_TRACKING_ENABLED | 0x20);
        set_hard_limit(&mut dev, record_size - 1);
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "over.txt").expect_err("over the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");
        let err = mkdir_io(&mut dev, "/", "over-dir").expect_err("over the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        dev.assert_unchanged(&before, "refused mkdir changed the volume");

        set_hard_limit(&mut dev, 2 * record_size);
        create_file_io(&mut dev, "/", "at-one").unwrap();
        mkdir_io(&mut dev, "/", "at-two").unwrap();
        assert_eq!(owner_usage(&mut dev), 2 * record_size);
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "at-three").expect_err("over the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");

        // Tracking without enforcement keeps charging past the limit.
        set_control_flags(&mut dev, QUOTA_FLAG_TRACKING_ENABLED);
        set_hard_limit(&mut dev, 0);
        create_file_io(&mut dev, "/", "tracked-only").unwrap();
        assert_eq!(owner_usage(&mut dev), 3 * record_size);
    }

    #[test]
    fn a_write_that_grows_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let root = u64::from(crate::mkfs::rec::ROOT);
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let first = vec![0x11u8; 4096];
        write_file_contents_io(&mut dev, "/limited.bin", &first).unwrap();
        let (params, _) = read_mft_record_io(&mut dev, root).unwrap();
        let record_size = params.file_record_size;
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            used,
            record_size + 4096,
            "first write is charged its allocation"
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let second = vec![0x22u8; 8192];
        let err = write_file_contents_io(&mut dev, "/limited.bin", &second)
            .expect_err("growing past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused growth changed the volume");
    }

    #[test]
    fn a_listed_file_growing_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        for i in 0..48 {
            let name = format!("s{i:02}");
            write_named_stream_io(&mut dev, "/limited.bin", &name, &[i as u8; 120]).unwrap();
        }
        let rec = resolve_path_to_record_number_io(&mut dev, "/limited.bin").unwrap();
        let (_, base) = read_mft_record_io(&mut dev, rec).unwrap();
        assert!(
            attr_io::find_attribute(&base, AttrType::AttributeList, None).is_some(),
            "the fixture file has an $ATTRIBUTE_LIST"
        );
        let first = vec![0x11u8; 4096];
        write_file_contents_io(&mut dev, "/limited.bin", &first).unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let second = vec![0x22u8; 8192];
        let err = write_file_contents_io(&mut dev, "/limited.bin", &second)
            .expect_err("growing a listed file past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused listed growth changed the volume");
    }

    #[test]
    fn growing_a_nonresident_file_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let first = vec![0x11u8; 4096];
        write_file_contents_io(&mut dev, "/limited.bin", &first).unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let err = grow_nonresident_io(&mut dev, "/limited.bin", 8192)
            .expect_err("growing past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused grow changed the volume");
    }

    #[test]
    fn promoting_a_resident_file_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8].copy_from_slice(&used.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let data = vec![0x33u8; 4096];
        let err = promote_resident_data_to_nonresident_io(&mut dev, "/limited.bin", &data)
            .expect_err("promoting past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused promotion changed the volume");
    }

    #[test]
    fn writing_a_sparse_file_past_an_enforced_hard_limit_is_refused_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&(QUOTA_FLAG_TRACKING_ENABLED | 0x20).to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "limited.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = u64::from_le_bytes(
            q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8]
                .try_into()
                .unwrap(),
        );
        // One cluster past the file's record: the 8192-byte sparse write
        // allocates one whole 16-cluster sparse unit (64 KiB), which is what
        // Windows charges it.
        q[QUOTA_DATA_HARD_LIMIT..QUOTA_DATA_HARD_LIMIT + 8]
            .copy_from_slice(&(used + 4096).to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let mut data = vec![0u8; 8192];
        data[..4096].fill(0x33);
        let err = write_sparse_file_io(&mut dev, "/limited.bin", &data)
            .expect_err("a sparse write past the hard limit");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert!(err.contains("hard limit"), "{err}");
        dev.assert_unchanged(&before, "refused sparse write changed the volume");
    }

    #[test]
    fn crossing_the_warning_limit_records_and_clears_the_exceeded_time() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "warned.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let field = |data: &[u8], at: usize| -> u64 {
            u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
        };
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = field(&q, QUOTA_DATA_BYTES_USED);
        q[0x18..0x20].copy_from_slice(&used.to_le_bytes());
        q[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();

        let first = vec![0x11u8; 4096];
        write_file_contents_io(&mut dev, "/warned.bin", &first).unwrap();
        let q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        assert!(
            field(&q, 0x28) != 0,
            "going past the warning limit records its exceeded time"
        );

        unlink_io(&mut dev, "/warned.bin").unwrap();
        let q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        assert_eq!(
            field(&q, 0x28),
            0,
            "falling back below the warning limit clears its exceeded time"
        );
    }

    #[test]
    fn crossing_the_warning_limit_marks_the_owner_reached_and_clears_it() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "warned.bin").unwrap();
        let owner_key = 0x100u32.to_le_bytes();
        let field = |data: &[u8], at: usize| -> u64 {
            u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
        };
        let flags = |data: &[u8]| -> u32 {
            u32::from_le_bytes(
                data[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
                    .try_into()
                    .unwrap(),
            )
        };
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        let used = field(&q, QUOTA_DATA_BYTES_USED);
        q[0x18..0x20].copy_from_slice(&used.to_le_bytes());
        q[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
        q[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4].copy_from_slice(&1u32.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();

        let first = vec![0x11u8; 4096];
        write_file_contents_io(&mut dev, "/warned.bin", &first).unwrap();
        let q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        assert_eq!(
            flags(&q) & 0x2,
            0x2,
            "going past the warning limit sets the owner's limit-reached flag"
        );

        unlink_io(&mut dev, "/warned.bin").unwrap();
        let q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        assert_eq!(
            flags(&q) & 0x2,
            0,
            "falling back below the warning limit clears the limit-reached flag"
        );
        assert_eq!(
            flags(&q) & 0x1,
            0x1,
            "clearing the limit-reached flag keeps the owner's default-limits flag"
        );
    }

    #[test]
    fn deleting_a_named_stream_refuses_an_undercharged_owner_without_writing() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "charged.bin").unwrap();
        write_named_stream_io(&mut dev, "/charged.bin", "s1", &[0x5Au8; 8192]).unwrap();
        // Leave Administrators (owner 0x100) charged less than the file.
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8].copy_from_slice(&0u64.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let err = delete_named_stream_io(&mut dev, "/charged.bin", "s1")
            .expect_err("an undercharged owner must refuse the delete");
        assert!(
            err.contains("less than"),
            "an undercharged owner is refused: {err}"
        );
        dev.assert_unchanged(&before, "refused named stream delete changed the volume");
    }

    #[test]
    fn deleting_a_file_refuses_a_per_file_charge_that_drifted_within_a_matching_total() {
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        let first = create_file_io(&mut dev, "/", "overstated.bin").unwrap();
        let second = create_file_io(&mut dev, "/", "understated.bin").unwrap();
        let (params, _) = read_mft_record_io(&mut dev, first).unwrap();
        let record_size = params.file_record_size;
        let set_charge = |dev: &mut ScratchVolume, rec: u64, charge: u64| {
            update_mft_record_io(dev, rec, |record| {
                let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                    .ok_or_else(|| Error::io("no $STANDARD_INFORMATION to charge"))?;
                let start = attr_io::resident_value_start(&loc).unwrap();
                record[start + SI_QUOTA..start + SI_QUOTA + 8]
                    .copy_from_slice(&charge.to_le_bytes());
                Ok(())
            })
            .unwrap();
        };
        // Move the charge between the two files without moving the owner's
        // total, so the total still matches Windows' count while each file's
        // $STANDARD_INFORMATION charge is wrong.
        set_charge(&mut dev, first, 2 * record_size);
        set_charge(&mut dev, second, 0);
        let before = dev.snapshot();
        let err = unlink_io(&mut dev, "/overstated.bin")
            .expect_err("a file whose recorded charge drifted must refuse deletion");
        assert!(
            err.contains("drifted") || err.contains("costs"),
            "the drifted per-file charge is named: {err}"
        );
        dev.assert_unchanged(&before, "refused deletion changed the volume");
    }

    #[test]
    fn a_created_file_is_charged_to_its_descriptors_owner_sid_and_new_owners_are_indexed() {
        use crate::descriptor_edit::{plan_io, write_io, Edit};
        use crate::quota::{self, QuotaRecord};

        const NETWORK_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
        let mut dev = fresh_vol();
        let root = u64::from(crate::mkfs::rec::ROOT);
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let mut control = view_index::data_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &QUOTA_CONTROL_OWNER.to_le_bytes(),
        )
        .unwrap()
        .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &QUOTA_CONTROL_OWNER.to_le_bytes(),
            &control,
        )
        .unwrap();
        let (params, _) = read_mft_record_io(&mut dev, root).unwrap();
        let record_size = params.file_record_size;

        let known = create_file_io(&mut dev, "/", "known.txt").unwrap();
        let (_, known_record) = read_mft_record_io(&mut dev, known).unwrap();
        assert_eq!(
            quota_charge_of(&known_record),
            Some((0x100, record_size)),
            "the known owner SID is charged its mapped owner id"
        );

        let plan = plan_io(&mut dev, "/", &[Edit::SetOwner(NETWORK_SERVICE.to_vec())])
            .expect("plan setting the root owner to NETWORK SERVICE");
        write_io(&mut dev, "/", &plan).expect("write the root owner");
        let plan = plan_io(
            &mut dev,
            "/known.txt",
            &[Edit::SetOwner(NETWORK_SERVICE.to_vec())],
        )
        .expect("plan setting the known file owner to NETWORK SERVICE");
        write_io(&mut dev, "/known.txt", &plan).expect("write the known file owner");
        let after_owner = quota::tables_io(&mut dev).unwrap();
        let known_used = after_owner
            .records
            .iter()
            .find(|(id, _)| *id == 0x100)
            .expect("Administrators keeps its $Q entry")
            .1
            .bytes_used;
        assert_eq!(
            known_used, 0,
            "changing the file owner moved its charge off Administrators"
        );
        let moved = &after_owner
            .records
            .iter()
            .find(|(id, _)| *id == 0x101)
            .expect("the new owner gets its $Q entry when the file owner changes")
            .1;
        assert_eq!(moved.bytes_used, record_size, "the file's charge moved");
        assert_eq!(moved.sid.as_deref(), Some(&NETWORK_SERVICE[..]));

        let stranger = create_file_io(&mut dev, "/", "stranger.txt").unwrap();
        let (_, stranger_record) = read_mft_record_io(&mut dev, stranger).unwrap();
        assert_eq!(
            quota_charge_of(&stranger_record),
            Some((0x101, record_size)),
            "the new owner SID gets the next owner id and its record charge"
        );

        let tables = quota::tables_io(&mut dev).unwrap();
        let mapped = tables
            .owners
            .iter()
            .find(|o| o.sid == NETWORK_SERVICE)
            .expect("$O maps the new owner SID");
        assert_eq!(mapped.owner_id, 0x101, "the new owner id");
        assert!(
            tables
                .owners
                .iter()
                .any(|o| o.sid == ADMINISTRATORS && o.owner_id == 0x100),
            "the known owner SID stays mapped"
        );
        let (_, q) = tables
            .records
            .iter()
            .find(|(id, _)| *id == 0x101)
            .expect("$Q holds the new owner id");
        assert_eq!(q.sid.as_deref(), Some(&NETWORK_SERVICE[..]));
        assert_eq!(q.bytes_used, 2 * record_size);
        assert_eq!(q.flags, 1);
        let control = QuotaRecord::parse(&control).unwrap();
        assert_eq!(q.version, control.version);
        assert_eq!(q.warning_limit, control.warning_limit);
        assert_eq!(q.hard_limit, control.hard_limit);
    }

    #[test]
    fn a_new_owners_quota_entry_records_when_it_was_created() {
        use crate::descriptor_edit::{plan, plan_io, write_io, Edit};
        use crate::quota;

        const NETWORK_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "known.txt").unwrap();

        // An owner change to a SID the volume does not map yet adds its
        // $Q entry, as Windows does when a file's owner changes to a new
        // SID (quota-new-owner.txt of the Windows run records the new
        // owner's change time as when the entry was added).
        let before = crate::record_build::nt_time_now();
        let edit = plan_io(
            &mut dev,
            "/known.txt",
            &[Edit::SetOwner(NETWORK_SERVICE.to_vec())],
        )
        .expect("plan setting the owner to NETWORK SERVICE");
        write_io(&mut dev, "/known.txt", &edit).expect("write the owner change");
        let after = crate::record_build::nt_time_now();
        let tables = quota::tables_io(&mut dev).unwrap();
        let changed = tables
            .records
            .iter()
            .find(|(id, _)| *id == 0x101)
            .expect("$Q holds the new owner id")
            .1
            .clone();
        assert!(
            (before..=after).contains(&changed.change_time),
            "the new $Q entry's change time {} was not when it was created ({}..={})",
            changed.change_time,
            before,
            after
        );

        // A create whose descriptor names a SID the volume does not map
        // yet adds its $O and $Q entries with the same creation time.
        let bytes = crate::sds::file_descriptor_io(&mut dev, "/").unwrap();
        let edited = plan(&bytes, &[Edit::SetOwner(SYSTEM.to_vec())]).expect("plan the root owner");
        let id = crate::sds::add_io(&mut dev, edited.after()).unwrap();
        set_security_id_io(&mut dev, "/", id).unwrap();
        let before = crate::record_build::nt_time_now();
        create_file_io(&mut dev, "/", "new.txt").unwrap();
        let after = crate::record_build::nt_time_now();
        let tables = quota::tables_io(&mut dev).unwrap();
        let created = tables
            .records
            .iter()
            .find(|(id, _)| *id == 0x102)
            .expect("$Q holds the created file's new owner")
            .1
            .clone();
        assert!(
            (before..=after).contains(&created.change_time),
            "the created file's new owner change time {} was not when it was created ({}..={})",
            created.change_time,
            before,
            after
        );
    }

    #[test]
    fn a_refused_create_does_not_add_a_quota_owner_mapping() {
        use crate::descriptor_edit::{plan, Edit};
        use crate::quota;

        const NETWORK_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "taken").unwrap();

        // Give the root a new owner SID without moving its quota charge, so
        // NETWORK SERVICE is not mapped in $O yet.
        let bytes = crate::sds::file_descriptor_io(&mut dev, "/").unwrap();
        let edited =
            plan(&bytes, &[Edit::SetOwner(NETWORK_SERVICE.to_vec())]).expect("plan the root owner");
        let id = crate::sds::add_io(&mut dev, edited.after()).unwrap();
        set_security_id_io(&mut dev, "/", id).unwrap();
        let before_tables = quota::tables_io(&mut dev).unwrap();
        assert!(
            before_tables
                .owners
                .iter()
                .all(|o| o.sid != NETWORK_SERVICE),
            "NETWORK SERVICE is not mapped before the refused create"
        );
        let before = dev.snapshot();
        let err = create_file_io(&mut dev, "/", "taken").expect_err("taken exists");
        assert!(err.contains("already exists"), "{err}");
        dev.assert_unchanged(&before, "refused create changed the volume");
        let err = mkdir_io(&mut dev, "/", "taken").expect_err("taken exists");
        assert!(err.contains("already exists"), "{err}");
        dev.assert_unchanged(&before, "refused mkdir changed the volume");

        let tables = quota::tables_io(&mut dev).unwrap();
        assert!(
            tables.owners.iter().all(|o| o.sid != NETWORK_SERVICE),
            "a refused create mapped NETWORK SERVICE in $O"
        );
        assert_eq!(
            tables.records.len(),
            2,
            "a refused create added a $Q record: {:?}",
            tables.records.iter().map(|(id, _)| *id).collect::<Vec<_>>()
        );
        assert_eq!(
            tables
                .records
                .iter()
                .find(|(id, _)| *id == 0x100)
                .expect("Administrators keeps its $Q entry")
                .1
                .bytes_used,
            before_tables
                .records
                .iter()
                .find(|(id, _)| *id == 0x100)
                .expect("Administrators had a $Q entry")
                .1
                .bytes_used,
            "the known owner's usage changed"
        );
    }

    #[test]
    fn an_owner_change_refuses_an_undercharged_old_owner_without_writing() {
        const NETWORK_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        create_file_io(&mut dev, "/", "undercharged.bin").unwrap();
        // Leave Administrators (owner 0x100) charged less than the file.
        let owner_key = 0x100u32.to_le_bytes();
        let mut q = view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key)
            .unwrap()
            .unwrap();
        q[QUOTA_DATA_BYTES_USED..QUOTA_DATA_BYTES_USED + 8].copy_from_slice(&0u64.to_le_bytes());
        view_index::put_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &owner_key, &q).unwrap();
        let before = dev.snapshot();
        let err = match plan_quota_owner_change_io(&mut dev, "/undercharged.bin", &NETWORK_SERVICE)
        {
            Ok(_) => panic!("an undercharged old owner was not refused"),
            Err(e) => e,
        };
        assert!(
            err.contains("less than"),
            "an undercharged old owner is refused: {err}"
        );
        dev.assert_unchanged(&before, "refused owner change changed the volume");
    }

    #[test]
    fn an_owner_change_refuses_a_per_file_charge_that_drifted_within_a_matching_total() {
        const NETWORK_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        let mut dev = fresh_vol();
        let quota_rec = resolve_path_to_record_number_io(&mut dev, view_index::QUOTA_PATH).unwrap();
        let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
        let mut control =
            view_index::data_io(&mut dev, quota_rec, view_index::QUOTA_INDEX, &control_key)
                .unwrap()
                .unwrap();
        control[QUOTA_DATA_FLAGS..QUOTA_DATA_FLAGS + 4]
            .copy_from_slice(&QUOTA_FLAG_TRACKING_ENABLED.to_le_bytes());
        view_index::put_io(
            &mut dev,
            quota_rec,
            view_index::QUOTA_INDEX,
            &control_key,
            &control,
        )
        .unwrap();
        let first = create_file_io(&mut dev, "/", "overstated.bin").unwrap();
        let second = create_file_io(&mut dev, "/", "understated.bin").unwrap();
        let (params, _) = read_mft_record_io(&mut dev, first).unwrap();
        let record_size = params.file_record_size;
        let set_charge = |dev: &mut ScratchVolume, rec: u64, charge: u64| {
            update_mft_record_io(dev, rec, |record| {
                let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                    .ok_or_else(|| Error::io("no $STANDARD_INFORMATION to charge"))?;
                let start = attr_io::resident_value_start(&loc).unwrap();
                record[start + SI_QUOTA..start + SI_QUOTA + 8]
                    .copy_from_slice(&charge.to_le_bytes());
                Ok(())
            })
            .unwrap();
        };
        set_charge(&mut dev, first, 2 * record_size);
        set_charge(&mut dev, second, 0);
        let before = dev.snapshot();
        let err = match plan_quota_owner_change_io(&mut dev, "/overstated.bin", &NETWORK_SERVICE) {
            Ok(_) => panic!("a file whose recorded charge drifted must refuse the owner change"),
            Err(e) => e,
        };
        assert!(
            err.contains("drifted") || err.contains("costs"),
            "the drifted per-file charge is named: {err}"
        );
        dev.assert_unchanged(&before, "refused owner change changed the volume");
    }

    #[test]
    fn a_leaf_split_refuses_a_split_index_bitmap_without_writing() {
        const INDEX: &str = "$I30";
        let mut dev = fresh_vol();
        let directory = mkdir_io(&mut dev, "/", "d").unwrap();
        let suffix = "x".repeat(200);
        for i in 0..8 {
            create_file_io(&mut dev, "/d", &format!("f_{i:04}_{suffix}")).unwrap();
        }
        let index = idx_block::load_for_directory_io(&mut dev, directory).unwrap();
        assert_eq!(index.tree_block_vcns(&mut dev).unwrap(), [0]);

        let cluster_size = index.params.cluster_size;
        let logical_size = index.bitmap.len() as u64;
        // Give the bitmap two allocated clusters while keeping its logical
        // value at eight bytes. The continuation maps preallocated space.
        let mut value = index.bitmap.clone();
        value.resize(cluster_size as usize + 1, 0);
        promote_attribute_to_nonresident_io(&mut dev, "/d", AttrType::Bitmap, Some(INDEX), &value)
            .unwrap();
        let mut first_lcn = None;
        update_mft_record_io(&mut dev, directory, |record| {
            let loc = attr_io::find_attribute(record, AttrType::Bitmap, Some(INDEX)).unwrap();
            let bitmap = NonresidentIndexBitmap::of(record, &loc, cluster_size)?.unwrap();
            assert_eq!(bitmap.allocated, 2 * cluster_size);
            assert_eq!(bitmap.runs.len(), 1);
            first_lcn = bitmap.runs[0].lcn;
            NonresidentIndexBitmap::set_length(record, &loc, index.bitmap.len());
            Ok(())
        })
        .unwrap();
        let first_lcn = first_lcn.unwrap();

        let next = format!("f_0008_{suffix}");
        let mut control = ScratchVolume::copy_of("whole-index-bitmap", dev.path());
        create_file_io(&mut control, "/d", &next).expect("the unsplit bitmap can grow");
        let grown = idx_block::load_for_directory_io(&mut control, directory).unwrap();
        assert!(
            grown.data_length > index.data_length,
            "the insert splits the leaf"
        );

        let make_extent = |lcn, last_vcn, allocated, size| {
            let mapping = crate::data_runs::encode_runs(&[DataRun {
                starting_vcn: 0,
                length: 1,
                lcn: Some(lcn),
            }])
            .unwrap();
            crate::record_build::build_nonresident_attribute(
                AttrType::Bitmap as u32,
                Some(INDEX),
                0,
                size,
                allocated,
                size,
                last_vcn,
                &mapping,
            )
            .unwrap()
        };
        let mut file = crate::attr_list::ListedFile::open(&mut dev, directory).unwrap();
        let head = make_extent(first_lcn, 0, 2 * cluster_size, logical_size);
        file.replace(&mut dev, AttrType::Bitmap, INDEX, head)
            .unwrap();
        let mut tail = make_extent(first_lcn + 1, 1, 0, 0);
        let start = attr_off::NONRES_FIRST_VCN;
        tail[start..start + 8].copy_from_slice(&1u64.to_le_bytes());
        let (_, record) = read_mft_record_io(&mut dev, directory).unwrap();
        let id = attr_io::find_attribute(&record, AttrType::Bitmap, Some(INDEX))
            .unwrap()
            .attribute_id;
        file.add_extent(&mut dev, tail, id).unwrap();
        file.commit(&mut dev).unwrap();

        let list =
            crate::read::read_attribute_value(&mut dev, directory, AttrType::AttributeList, None)
                .unwrap();
        let extents: Vec<_> = crate::read::parse_attribute_list(&list)
            .unwrap()
            .into_iter()
            .filter(|entry| {
                entry.type_code == AttrType::Bitmap as u32 && entry.name.as_deref() == Some(INDEX)
            })
            .collect();
        assert_eq!(extents.len(), 2);
        assert_eq!((extents[0].starting_vcn, extents[1].starting_vcn), (0, 1));
        assert_ne!(extents[0].record_number, extents[1].record_number);
        assert_eq!(
            crate::read::read_attribute_value(&mut dev, directory, AttrType::Bitmap, Some(INDEX))
                .unwrap(),
            index.bitmap
        );

        let before = dev.snapshot();
        let result = create_file_io(&mut dev, "/d", &next);
        dev.assert_unchanged(&before, "a leaf split with a split index bitmap");
        let error = result.expect_err("the writer cannot update a split bitmap");
        assert!(
            error.contains("index bitmap's runs do not map its allocation"),
            "{error}"
        );
    }

    #[test]
    fn a_leaf_split_refuses_an_exhausted_index_bitmap_without_writing() {
        use crate::mft_io;

        const SIZE: u64 = 256 << 20;
        const CLUSTER: u32 = 512;
        const MAX_FILES: u64 = 18_000;
        let mut dev = ScratchVolume::new("exhausted-index-bitmap", SIZE);
        format_filesystem(&mut dev, SIZE, CLUSTER, 4096, None, Some(1604)).unwrap();
        let directory = mkdir_io(&mut dev, "/", "d").unwrap();
        let (params, parent) = read_mft_record_io(&mut dev, directory).unwrap();
        let parent_ref =
            crate::record_build::encode_file_reference(directory, mft_io::record_sequence(&parent));
        let security_id = inherited_security_id_io(&mut dev, "/d").unwrap();

        // Give the MFT bitmap room for the fixture's records before
        // filling the MFT. The directory's bitmap gets only one cluster.
        let (_, record_zero) = read_mft_record_io(&mut dev, 0).unwrap();
        let loc = attr_io::find_attribute(&record_zero, AttrType::Bitmap, None).unwrap();
        let old = NonresidentIndexBitmap::of(&record_zero, &loc, params.cluster_size)
            .unwrap()
            .unwrap();
        let mut bytes =
            crate::read::read_attribute_value(&mut dev, 0, AttrType::Bitmap, None).unwrap();
        let capacity = (MAX_FILES + 128)
            .div_ceil(8)
            .next_multiple_of(params.cluster_size);
        bytes.resize(capacity as usize, 0);
        let count = capacity / params.cluster_size;
        let volume_bitmap = crate::bitmap::locate_bitmap_io(&mut dev).unwrap();
        let lcn = crate::bitmap::find_free_run_io(&mut dev, &volume_bitmap, count, params.mft_lcn)
            .unwrap()
            .unwrap();
        crate::bitmap::allocate_io(&mut dev, &volume_bitmap, lcn, count).unwrap();
        promote_attribute_commit_io(
            &mut dev,
            &params,
            0,
            &bytes,
            lcn,
            count,
            capacity,
            AttrType::Bitmap,
            None,
        )
        .unwrap();
        for run in old.runs {
            crate::bitmap::free_io(&mut dev, &volume_bitmap, run.lcn.unwrap(), run.length).unwrap();
        }

        // Pre-grow the MFT so it does not fragment the directory's index
        // allocation when the fixture inserts its names.
        let mut reserved = Vec::new();
        let mut hint = 24;
        for _ in 0..MAX_FILES {
            let (bitmap, record) =
                crate::mft_bitmap::find_or_grow_free_record_io(&mut dev, hint).unwrap();
            crate::mft_bitmap::allocate_io(&mut dev, &bitmap, record).unwrap();
            reserved.push(record);
            hint = record + 1;
        }
        let bitmap = crate::mft_bitmap::locate_io(&mut dev).unwrap();
        for &record in &reserved {
            crate::mft_bitmap::free_io(&mut dev, &bitmap, record).unwrap();
        }

        let suffix = "x".repeat(230);
        let name = |i| format!("f_{i:05}_{suffix}");
        for i in 0..8 {
            create_file_io(&mut dev, "/d", &name(i)).unwrap();
        }
        let initial = idx_block::load_for_directory_io(&mut dev, directory).unwrap();
        promote_attribute_to_nonresident_io(
            &mut dev,
            "/d",
            AttrType::Bitmap,
            Some("$I30"),
            &initial.bitmap,
        )
        .unwrap();
        let upcase = crate::upcase::UpcaseTable::load_io(&mut dev).unwrap();
        let time = crate::record_build::nt_time_now();
        for (i, &record) in reserved.iter().enumerate().skip(8) {
            let basename = name(i);
            let seq = mft_io::next_sequence_for_allocation_io(&mut dev, &params, record).unwrap();
            let reference = crate::record_build::encode_file_reference(record, seq);
            let entry = index_io::build_file_name_index_entry(
                reference, parent_ref, &basename, time, false,
            )
            .unwrap();
            let order = FileNameOrder {
                basename: &basename,
                upcase: Some(&upcase),
            };
            // Fixture names are unique by construction. Follow the normal
            // insertion path but avoid a duplicate-name scan for every name.
            if let Err(error) = insert_routed_entry_io(&mut dev, directory, &entry, &order, true) {
                assert!(
                    error.contains("would need more than its 512 allocated bytes"),
                    "after {i} files: {error}"
                );
                let index = idx_block::load_for_directory_io(&mut dev, directory).unwrap();
                assert_eq!(index.bitmap.len(), CLUSTER as usize);
                let reachable = index.tree_block_vcns(&mut dev).unwrap();
                assert_eq!(reachable, index.allocated_block_vcns());
                assert_eq!(reachable.len() + 1, index.bitmap.len() * 8);
                let before = dev.snapshot();
                let result = create_file_io(&mut dev, "/d", &basename);
                dev.assert_unchanged(&before, "a leaf split with an exhausted index bitmap");
                let error = result.expect_err("the public write must refuse the exhausted bitmap");
                assert_eq!(error.kind(), crate::error::Kind::NoSpace);
                assert!(
                    error.contains("would need more than its 512 allocated bytes"),
                    "{error}"
                );
                return;
            }
            let mut record_bytes = crate::record_build::build_regular_file_record(
                params.file_record_size as usize,
                record as u32,
                seq,
                parent_ref,
                &basename,
                time,
                params.bytes_per_sector,
            )
            .unwrap();
            assign_new_record_security_id(&mut record_bytes, security_id).unwrap();
            mft_io::apply_fixup_on_write(&mut record_bytes, params.bytes_per_sector).unwrap();
            crate::mft_bitmap::allocate_io(&mut dev, &bitmap, record).unwrap();
            let offset = mft_io::mft_record_offset_io(&mut dev, &params, record).unwrap();
            dev.write_all_at(offset, &record_bytes).unwrap();
            insert_routed_entry_io(&mut dev, directory, &entry, &order, false).unwrap();
        }
        panic!("the fixture did not exhaust a one-cluster index bitmap");
    }

    // ---------------------------------------------------------------
    // A non-resident header has to agree with its own run list
    // ---------------------------------------------------------------

    /// `(HighestVcn, AllocatedLength, clusters the run list covers)` for
    /// the unnamed `$DATA` of `rec`, read back off the volume.
    fn nonresident_data_header(dev: &mut ScratchVolume, rec: u64) -> (i64, u64, u64) {
        nonresident_header(dev, rec, None)
    }

    fn nonresident_header(
        dev: &mut ScratchVolume,
        rec: u64,
        name: Option<&str>,
    ) -> (i64, u64, u64) {
        let (_params, record) = crate::mft_io::read_mft_record_io(dev, rec).expect("read record");
        let loc = attr_io::find_attribute(&record, AttrType::Data, name).expect("$DATA");
        assert!(!loc.is_resident, "the attribute must have been promoted");
        let a = loc.attr_offset;
        let last_vcn = i64::from_le_bytes(record[a + 24..a + 32].try_into().unwrap());
        let allocated = u64::from_le_bytes(record[a + 40..a + 48].try_into().unwrap());
        let mpo = loc
            .non_resident_mapping_pairs_offset
            .expect("mapping pairs offset") as usize;
        let runs = crate::data_runs::decode_runs(&record[a + mpo..a + loc.attr_length])
            .expect("decode runs");
        let covered: u64 = runs.iter().map(|r| r.length).sum();
        (last_vcn, allocated, covered)
    }

    /// THE HEADER MUST NOT CONTRADICT ITSELF.
    ///
    /// Promoting an EMPTY value allocated a cluster, emitted a run list
    /// covering it, set `AllocatedLength` to one cluster — and wrote
    /// `HighestVcn = -1`, which is the encoding for "this attribute maps
    /// no clusters". `ntfs.sys` validates the two against each other and
    /// fails the mismatch with STATUS_FILE_CORRUPT_ERROR.
    #[test]
    fn promoting_an_empty_value_leaves_a_header_that_agrees_with_its_run_list() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "empty.txt").expect("create");
        let rec = resolve_path_to_record_number_io(&mut dev, "/empty.txt").expect("resolve");

        promote_resident_data_to_nonresident_io(&mut dev, "/empty.txt", &[]).expect("promote");

        let (last_vcn, allocated, covered) = nonresident_data_header(&mut dev, rec);
        assert!(
            covered > 0,
            "the promote allocated a cluster, so the run list covers one"
        );
        assert_eq!(
            last_vcn + 1,
            covered as i64,
            "HighestVcn says the attribute maps {} clusters, the run list covers {covered}",
            last_vcn + 1
        );
        assert_eq!(
            allocated,
            covered * 4096,
            "AllocatedLength must match the clusters the run list covers"
        );
    }

    /// THE SECOND PROMOTE ENTRY POINT, which carries an identical copy
    /// of the same arithmetic. A fix applied to one and not the other
    /// would leave named streams — alternate data streams — writing the
    /// contradictory header while the unnamed `$DATA` stopped.
    #[test]
    fn the_named_stream_promote_agrees_with_its_run_list_too() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").expect("create");
        let rec = resolve_path_to_record_number_io(&mut dev, "/ads.txt").expect("resolve");

        promote_attribute_to_nonresident_io(
            &mut dev,
            "/ads.txt",
            AttrType::Data,
            Some("meta"),
            &[],
        )
        .expect("promote the named stream");

        let (last_vcn, allocated, covered) = nonresident_header(&mut dev, rec, Some("meta"));
        assert!(covered > 0, "the promote allocated a cluster");
        assert_eq!(
            last_vcn + 1,
            covered as i64,
            "HighestVcn says the stream maps {} clusters, the run list covers {covered}",
            last_vcn + 1
        );
        assert_eq!(allocated, covered * 4096);
    }

    /// The same invariant for a non-empty value, so the fix cannot be
    /// "always say one cluster".
    #[test]
    fn promoting_a_multi_cluster_value_agrees_with_its_run_list_too() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "big.txt").expect("create");
        let rec = resolve_path_to_record_number_io(&mut dev, "/big.txt").expect("resolve");

        // Three clusters and a bit, so the run list covers four.
        let data = vec![0xA5u8; 3 * 4096 + 17];
        promote_resident_data_to_nonresident_io(&mut dev, "/big.txt", &data).expect("promote");

        let (last_vcn, allocated, covered) = nonresident_data_header(&mut dev, rec);
        assert_eq!(covered, 4, "3 clusters and 17 bytes needs four");
        assert_eq!(
            last_vcn + 1,
            covered as i64,
            "HighestVcn must equal the clusters the run list covers, minus one"
        );
        assert_eq!(allocated, covered * 4096);
    }

    /// `(HighestVcn, AllocatedLength, clusters covered)` for a SPARSE
    /// `$DATA`, whose `AllocatedLength` is the full VCN span including
    /// holes — which is why it is the field the run list has to agree
    /// with, and `total_allocated` (0x40) is not.
    fn sparse_data_header(dev: &mut ScratchVolume, rec: u64) -> (i64, u64, u64) {
        nonresident_data_header(dev, rec)
    }

    /// THE THIRD SITE, and the one the suite could not see.
    ///
    /// `write_sparse_file_inner` built the same non-resident header the
    /// two promote paths do, and derived `HighestVcn` the way they used
    /// to: `total_clusters - 1`, four lines below mapping pairs that came
    /// from `runs`. `full_allocated_length` had the identical shape.
    ///
    /// It was correct, and correct by coincidence of two independent
    /// derivations agreeing — `plan_sparse_segments` emits a segment per
    /// cluster including trailing holes, and both it and the call site
    /// computed the count from `data.len()`. That is the standing the
    /// promote sites had before the empty-value case made them disagree,
    /// and it was measured on #211 that the same off-by-one injected here
    /// left the whole library suite green.
    ///
    /// Three shapes, because a sparse file's run list is where a count
    /// and a span are most likely to part company: a leading hole, a
    /// trailing hole, and a hole in the middle. See #239.
    #[test]
    fn a_sparse_write_leaves_a_header_that_agrees_with_its_run_list() {
        let cs = 4096usize;
        for (what, data) in [
            ("a trailing hole", {
                let mut d = vec![0u8; 4 * cs];
                d[..cs].fill(0xAA);
                d
            }),
            ("a leading hole", {
                let mut d = vec![0u8; 4 * cs];
                d[3 * cs..].fill(0xBB);
                d
            }),
            ("a hole in the middle", {
                let mut d = vec![0u8; 5 * cs];
                d[..cs].fill(0xCC);
                d[4 * cs..].fill(0xDD);
                d
            }),
            ("a partial last cluster", {
                let mut d = vec![0u8; 3 * cs + 17];
                d[..cs].fill(0xEE);
                d[3 * cs..].fill(0xFF);
                d
            }),
        ] {
            let mut dev = fresh_vol();
            create_file_io(&mut dev, "/", "s.bin").expect("create");
            let rec = resolve_path_to_record_number_io(&mut dev, "/s.bin").expect("resolve");
            write_sparse_file_io(&mut dev, "/s.bin", &data)
                .unwrap_or_else(|e| panic!("sparse write with {what}: {e}"));

            let (last_vcn, allocated, covered) = sparse_data_header(&mut dev, rec);
            // Windows covers the file rounded up to a whole 16-cluster
            // sparse unit at 4 KiB clusters (#512).
            let expected = (data.len() as u64).div_ceil(16 * cs as u64) * 16;
            assert_eq!(
                covered, expected,
                "{what}: the run list must cover every cluster of the file, holes \
                 included"
            );
            assert_eq!(
                last_vcn + 1,
                covered as i64,
                "{what}: HighestVcn says the attribute maps {} clusters, the run list \
                 covers {covered}",
                last_vcn + 1
            );
            assert_eq!(
                allocated,
                covered * cs as u64,
                "{what}: AllocatedLength is the full VCN span, so it must match the \
                 clusters the run list covers"
            );
        }
    }

    /// `$I30`'s allocated-block bitmap does not encode enough information for
    /// selecting among multiple leaves. The former implementation chose the
    /// first block with room, which could be the wrong leaf (or an interior
    /// node) and never maintained the parent routing entries. Until W3.2
    /// implements the complete B+tree operation, that shape must be rejected;
    /// a single fitting leaf remains a valid insertion target.
    ///
    /// This synthetic directory has two allocated blocks, including an
    /// interior block with room, so it proves the refusal is based on the
    /// overflow shape rather than on the particular block contents.
    #[test]
    fn a_create_refuses_index_allocation_without_changing_the_index() {
        const BS: usize = 4096;
        const ROOT: u64 = 5;
        let mut dev = fresh_vol();

        // Two free clusters to hold the index blocks.
        let bm = crate::bitmap::locate_bitmap_io(&mut dev).expect("volume bitmap");
        let lcn = crate::bitmap::find_free_run_io(&mut dev, &bm, 2, 0)
            .expect("scan")
            .expect("two free clusters");
        crate::bitmap::allocate_io(&mut dev, &bm, lcn, 2).expect("allocate");

        // Turn the root into a directory with an overflowed index.
        let mapping = crate::data_runs::encode_runs(&[DataRun {
            starting_vcn: 0,
            length: 2,
            lcn: Some(lcn),
        }])
        .expect("encode runs");
        update_mft_record_io(&mut dev, ROOT, |rec| {
            let ir =
                attr_io::find_attribute(rec, AttrType::IndexRoot, Some(crate::mkfs::stream::I30))
                    .ok_or("no $INDEX_ROOT")?;
            let voff = ir.resident_value_offset.ok_or("no value offset")? as usize;
            // INDEX_HEADER sits 16 bytes into the $INDEX_ROOT value; its
            // flags byte is 0x0C into that.
            rec[ir.attr_offset + voff + 16 + 0x0C] |= index_io::IH_FLAG_HAS_SUBNODES;

            let id = crate::attr_resize::allocate_attribute_id(rec);
            let ia = crate::record_build::build_nonresident_attribute(
                AttrType::IndexAllocation as u32,
                Some(crate::mkfs::stream::I30),
                id,
                (2 * BS) as u64,
                (2 * BS) as u64,
                (2 * BS) as u64,
                1,
                &mapping,
            )?;
            crate::attr_resize::insert_attribute_sorted(rec, &ia)?;

            let id = crate::attr_resize::allocate_attribute_id(rec);
            let bitmap = named_resident_attribute(
                AttrType::Bitmap as u32,
                crate::mkfs::stream::I30,
                id,
                &[0b0000_0011],
            );
            crate::attr_resize::insert_attribute_sorted(rec, &bitmap)?;
            Ok(())
        })
        .expect("give the root an $INDEX_ALLOCATION");

        // Write the two blocks: VCN 0 interior, VCN 1 leaf. Both empty
        // apart from their sentinel, so both have room — exactly the shape
        // that the old free-space scan mishandled.
        let params = crate::mft_io::read_boot_params_io(&mut dev).expect("boot params");
        for (i, interior) in [true, false].into_iter().enumerate() {
            let mut block = empty_indx_block(BS, interior);
            crate::mft_io::apply_fixup_on_write_magic(&mut block, params.bytes_per_sector, b"INDX")
                .expect("fixup");
            dev.write_all_at((lcn + i as u64) * BS as u64, &block)
                .expect("write indx block");
        }

        let (_, before_root) = crate::mft_io::read_mft_record_io(&mut dev, ROOT).expect("root");
        let ia = crate::idx_block::load_for_directory_io(&mut dev, ROOT).expect("load $I30");
        let before_blocks: Vec<Vec<u8>> = ia
            .allocated_block_vcns()
            .into_iter()
            .map(|vcn| crate::idx_block::read_indx_block_io(&mut dev, &ia, vcn).expect("read"))
            .collect();

        let err = create_file_io(&mut dev, "/", "target.txt")
            .expect_err("overflowed parents need the unimplemented B+tree operation");
        assert!(err.contains("index"));

        let (_, after_root) = crate::mft_io::read_mft_record_io(&mut dev, ROOT).expect("root");
        assert_eq!(
            after_root, before_root,
            "the parent record must not be mutated"
        );
        let after_blocks: Vec<Vec<u8>> = ia
            .allocated_block_vcns()
            .into_iter()
            .map(|vcn| crate::idx_block::read_indx_block_io(&mut dev, &ia, vcn).expect("read"))
            .collect();
        assert_eq!(after_blocks, before_blocks, "no INDX block may be written");
        assert_eq!(
            ia.allocated_block_vcns().len(),
            2,
            "the fixture must present two blocks for the walk to choose between"
        );
        for block in after_blocks {
            assert!(
                index_io::find_entry_in_indx_block(&block, "target.txt", None)
                    .expect("search block")
                    .is_none(),
                "the rejected entry must not appear on disk"
            );
        }
    }

    #[test]
    fn insertion_follows_root_key_to_the_correct_leaf() {
        const BS: usize = 4096;
        let mut dev = fresh_vol();
        let parent = mkdir_io(&mut dev, "/", "routed").expect("directory");
        let bm = crate::bitmap::locate_bitmap_io(&mut dev).expect("bitmap");
        let lcn = crate::bitmap::find_free_run_io(&mut dev, &bm, 2, 0)
            .expect("scan")
            .expect("two clusters");
        crate::bitmap::allocate_io(&mut dev, &bm, lcn, 2).expect("allocate");
        let mapping = crate::data_runs::encode_runs(&[DataRun {
            starting_vcn: 0,
            length: 2,
            lcn: Some(lcn),
        }])
        .expect("runs");

        update_mft_record_io(&mut dev, parent, |rec| {
            let ir =
                attr_io::find_attribute(rec, AttrType::IndexRoot, Some(crate::mkfs::stream::I30))
                    .ok_or("no root")?;
            let mut separator =
                index_io::build_file_name_index_entry(100, parent, "m.txt", 0, false)?;
            let key_len = separator.len() + 8;
            separator.resize(key_len, 0);
            separator[8..10].copy_from_slice(&(key_len as u16).to_le_bytes());
            separator[12..14].copy_from_slice(&1u16.to_le_bytes());
            let mut last = vec![0u8; 24];
            last[8..10].copy_from_slice(&24u16.to_le_bytes());
            last[12..14].copy_from_slice(&3u16.to_le_bytes());
            last[16..24].copy_from_slice(&1u64.to_le_bytes());
            let value_len = 32 + separator.len() + last.len();
            crate::attr_resize::resize_resident_value(rec, ir.attr_offset, value_len as u32)?;
            let ir =
                attr_io::find_attribute(rec, AttrType::IndexRoot, Some(crate::mkfs::stream::I30))
                    .ok_or("resized root missing")?;
            let start =
                ir.attr_offset + ir.resident_value_offset.ok_or("no value offset")? as usize;
            let ih = start + 16;
            let total = (16 + separator.len() + last.len()) as u32;
            rec[ih..ih + 4].copy_from_slice(&16u32.to_le_bytes());
            rec[ih + 4..ih + 8].copy_from_slice(&total.to_le_bytes());
            rec[ih + 8..ih + 12].copy_from_slice(&total.to_le_bytes());
            rec[ih + 12] = index_io::IH_FLAG_HAS_SUBNODES;
            rec[ih + 16..ih + 16 + separator.len()].copy_from_slice(&separator);
            rec[ih + 16 + separator.len()..ih + 16 + separator.len() + last.len()]
                .copy_from_slice(&last);

            let id = crate::attr_resize::allocate_attribute_id(rec);
            let ia = crate::record_build::build_nonresident_attribute(
                AttrType::IndexAllocation as u32,
                Some(crate::mkfs::stream::I30),
                id,
                (2 * BS) as u64,
                (2 * BS) as u64,
                (2 * BS) as u64,
                1,
                &mapping,
            )?;
            crate::attr_resize::insert_attribute_sorted(rec, &ia)?;
            let id = crate::attr_resize::allocate_attribute_id(rec);
            let bitmap = named_resident_attribute(
                AttrType::Bitmap as u32,
                crate::mkfs::stream::I30,
                id,
                &[0b11],
            );
            crate::attr_resize::insert_attribute_sorted(rec, &bitmap)
        })
        .expect("routed index");

        let params = crate::mft_io::read_boot_params_io(&mut dev).expect("boot");
        for i in 0..2 {
            let mut block = empty_indx_block(BS, false);
            crate::mft_io::apply_fixup_on_write_magic(&mut block, params.bytes_per_sector, b"INDX")
                .expect("fixup");
            dev.write_all_at((lcn + i) * BS as u64, &block)
                .expect("block");
        }

        for (name, expected_vcn) in [("z.txt", 1), ("a.txt", 0)] {
            let entry =
                index_io::build_file_name_index_entry(101, parent, name, 0, false).expect("entry");
            insert_entry_in_parent_io(&mut dev, parent, true, &entry, name).expect("insert");
            let ia = idx_block::load_for_directory_io(&mut dev, parent).expect("allocation");
            for vcn in 0..2 {
                let block = idx_block::read_indx_block_io(&mut dev, &ia, vcn).expect("block");
                assert_eq!(
                    index_io::find_entry_in_indx_block(&block, name, None)
                        .expect("lookup")
                        .is_some(),
                    vcn == expected_vcn,
                    "{name} in wrong leaf {vcn}"
                );
            }
        }

        // Fill the chosen leaf. The other leaf still has room, but inserting
        // here must split the chosen leaf and add a root separator.
        let ia = idx_block::load_for_directory_io(&mut dev, parent).expect("allocation");
        idx_block::update_indx_block_io(&mut dev, &ia, 0, |block| {
            let ih = idx_block::INDX_INDEX_HEADER_OFFSET;
            let total = block[ih + 4..ih + 8].to_vec();
            block[ih + 8..ih + 12].copy_from_slice(&total);
            Ok(())
        })
        .expect("mark selected leaf full");
        let before_other = idx_block::read_indx_block_io(&mut dev, &ia, 1).expect("other leaf");
        let entry =
            index_io::build_file_name_index_entry(102, parent, "b.txt", 0, false).expect("entry");
        insert_entry_in_parent_io(&mut dev, parent, true, &entry, "b.txt")
            .expect("a full routed leaf splits");
        let ia_after = idx_block::load_for_directory_io(&mut dev, parent).expect("allocation");
        assert_eq!(ia_after.allocated_block_vcns().len(), 3);
        let (_, root_after) = read_mft_record_io(&mut dev, parent).expect("parent");
        assert!(
            index_io::find_index_entry(&root_after, "b.txt", None)
                .expect("root lookup")
                .is_some(),
            "split separator must be present in the parent"
        );
        let after_other = idx_block::read_indx_block_io(&mut dev, &ia, 1).expect("other leaf");
        assert_eq!(
            before_other, after_other,
            "free space in other leaf is irrelevant"
        );
        // A longer key sorts into the same constrained leaf but cannot fit
        // even after a split. Preflight must refuse it without writing.
        let oversized_name = format!("0{}", "x".repeat(100));
        let before = dev.snapshot();
        let error = create_file_io(&mut dev, "/routed", &oversized_name)
            .expect_err("preflight must reject an impossible split");
        assert!(error.contains("split leaf does not fit"), "{error}");
        dev.assert_unchanged(&before, "failed create changed the volume");
        let error = mkdir_io(&mut dev, "/routed", &oversized_name)
            .expect_err("preflight must reject an impossible split");
        assert!(error.contains("split leaf does not fit"), "{error}");
        dev.assert_unchanged(&before, "failed mkdir changed the volume");
    }

    /// A resident attribute of any type with a stream name.
    /// `record_build::build_named_resident_data_attribute` is the same
    /// shape but hard-codes `$DATA`.
    fn named_resident_attribute(
        attr_type: u32,
        stream_name: &str,
        attr_id: u16,
        value: &[u8],
    ) -> Vec<u8> {
        let name: Vec<u16> = stream_name.encode_utf16().collect();
        let header_size = 24usize;
        let name_offset = header_size;
        let value_offset = crate::record_build::align8(name_offset + name.len() * 2);
        let attr_length = crate::record_build::align8(value_offset + value.len());
        let mut buf = vec![0u8; attr_length];
        buf[0..4].copy_from_slice(&attr_type.to_le_bytes());
        buf[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
        buf[9] = name.len() as u8;
        buf[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
        buf[14..16].copy_from_slice(&attr_id.to_le_bytes());
        buf[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        buf[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
        for (i, c) in name.iter().enumerate() {
            buf[name_offset + i * 2..name_offset + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
        buf[value_offset..value_offset + value.len()].copy_from_slice(value);
        buf
    }

    /// An INDX block holding only its end-of-entries sentinel. An
    /// interior node's entries are eight bytes longer, because each ends
    /// in the VCN of the child below it.
    fn empty_indx_block(block_size: usize, interior: bool) -> Vec<u8> {
        const IH: usize = 0x18;
        let mut b = vec![0u8; block_size];
        b[0..4].copy_from_slice(b"INDX");
        // Update sequence array: one entry per sector, plus the number.
        let usa_count = (block_size / 512) as u16 + 1;
        b[0x04..0x06].copy_from_slice(&0x28u16.to_le_bytes());
        b[0x06..0x08].copy_from_slice(&usa_count.to_le_bytes());
        b[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes()); // sequence number
                                                            // The sentinel is placed past the USA so the fixup array and the
                                                            // entries do not overlap.
        let first_entry_rel = 0x28usize;
        let last_len = if interior { 0x18 } else { 0x10 };
        b[IH..IH + 4].copy_from_slice(&(first_entry_rel as u32).to_le_bytes());
        b[IH + 4..IH + 8].copy_from_slice(&((first_entry_rel + last_len) as u32).to_le_bytes());
        b[IH + 8..IH + 12].copy_from_slice(&((block_size - IH) as u32).to_le_bytes());
        b[IH + 0x0C] = u8::from(interior);
        let last = IH + first_entry_rel;
        b[last + 0x08..last + 0x0A].copy_from_slice(&(last_len as u16).to_le_bytes());
        b[last + 0x0C..last + 0x0E].copy_from_slice(&0x02u16.to_le_bytes()); // LAST
        b
    }

    /// An INDX block's header and the length and flags of each entry, for a
    /// failure to show.
    fn node_shape(block: &[u8]) -> String {
        let word = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap()) as usize;
        let (first, used) = (word(0x18), word(0x1C));
        let mut at = 0x18 + first;
        let mut entries = Vec::new();
        while at + 16 <= (0x18 + used).min(block.len()) {
            let length = usize::from(u16::from_le_bytes([block[at + 8], block[at + 9]]));
            entries.push((length, block[at + 12]));
            if length == 0 {
                break;
            }
            at += length;
        }
        format!(
            "vcn field {}, node flags {}, first {first}, used {used}, entries {entries:?}",
            u64::from_le_bytes(block[0x10..0x18].try_into().unwrap()),
            block[0x24]
        )
    }

    /// Every block the tree of `dir` reaches holds a name or routes to one,
    /// and `$Bitmap:$I30` marks exactly those blocks.
    fn assert_every_leaf_holds_a_name<T: BlockIo + ?Sized>(io: &mut T, dir: u64, when: &str) {
        const KEYS: crate::index_io::NodeKeys = crate::index_io::NodeKeys::FileNames;
        let (_, record) = crate::mft_io::read_mft_record_io(io, dir).unwrap();
        let ia = crate::idx_block::load_for_directory_io(io, dir).unwrap();
        let mut open = vec![crate::index_io::parse_index_root_node_of(
            &record,
            crate::mkfs::stream::I30,
            KEYS,
        )
        .unwrap()];
        let mut reached = Vec::new();
        while let Some(node) = open.pop() {
            for vcn in node
                .entries
                .iter()
                .filter_map(|e| e.child)
                .chain(node.last_child)
            {
                let block = crate::idx_block::read_indx_block_io(io, &ia, vcn).unwrap();
                let child = crate::index_io::parse_indx_node_of(&block, KEYS)
                    .unwrap_or_else(|e| panic!("{when}: VCN {vcn}: {e}: {}", node_shape(&block)));
                assert!(
                    child.is_interior() || !child.entries.is_empty(),
                    "{when}: the leaf at VCN {vcn} holds no name"
                );
                reached.push(vcn);
                open.push(child);
            }
        }
        assert!(
            reached.len() > 2,
            "{when}: the directory has no index tree to judge"
        );
        reached.sort_unstable();
        assert_eq!(
            reached,
            ia.allocated_block_vcns(),
            "{when}: $Bitmap:$I30 marks other blocks than the tree reaches"
        );
    }

    /// Runs of neighbouring names removed and renamed away empty whole
    /// leaves; none stays empty in the index (#1396).
    #[test]
    fn removing_a_run_of_names_leaves_no_empty_index_leaf() {
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        for i in 0..300 {
            create_file_io(&mut dev, "/d", &format!("f{i:03}")).unwrap();
        }
        let d = crate::read::resolve_path(&mut dev, "/d").unwrap();
        assert_every_leaf_holds_a_name(&mut dev, d, "after creating");
        for i in 100..180 {
            unlink_io(&mut dev, &format!("/d/f{i:03}"))
                .unwrap_or_else(|e| panic!("unlink f{i:03}: {e}"));
            assert_every_leaf_holds_a_name(&mut dev, d, &format!("after unlinking f{i:03}"));
        }
        for i in 200..260 {
            rename_io(&mut dev, &format!("/d/f{i:03}"), &format!("z{i:03}"))
                .unwrap_or_else(|e| panic!("rename f{i:03}: {e}"));
            assert_every_leaf_holds_a_name(&mut dev, d, &format!("after renaming f{i:03}"));
        }
        // The first names, whose leaf is first in its parent, and the last.
        for i in 0..60 {
            unlink_io(&mut dev, &format!("/d/f{i:03}"))
                .unwrap_or_else(|e| panic!("unlink f{i:03}: {e}"));
        }
        for i in (200..260).rev() {
            unlink_io(&mut dev, &format!("/d/z{i:03}"))
                .unwrap_or_else(|e| panic!("unlink z{i:03}: {e}"));
        }
        assert_every_leaf_holds_a_name(&mut dev, d, "at the end");
        for i in 0..300 {
            let kept = (60..100).contains(&i) || (180..200).contains(&i) || i >= 260;
            assert_eq!(
                crate::read::resolve_path(&mut dev, &format!("/d/f{i:03}")).is_ok(),
                kept,
                "f{i:03}"
            );
        }
    }

    /// A name an interior node holds is renamed into a leaf without the
    /// child VCN it had there, at the same length and at another (#1396).
    #[test]
    fn renaming_a_separator_leaves_its_child_vcn_behind() {
        const KEYS: crate::index_io::NodeKeys = crate::index_io::NodeKeys::FileNames;
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "d").unwrap();
        for i in 0..300 {
            create_file_io(&mut dev, "/d", &format!("f{i:03}")).unwrap();
        }
        let d = crate::read::resolve_path(&mut dev, "/d").unwrap();
        for (round, new) in ["z", "zz-longer-"].into_iter().enumerate() {
            let (_, record) = crate::mft_io::read_mft_record_io(&mut dev, d).unwrap();
            let root =
                crate::index_io::parse_index_root_node_of(&record, crate::mkfs::stream::I30, KEYS)
                    .unwrap();
            let separator = root
                .entries
                .iter()
                .map(|entry| crate::index_io::node_entry_name(entry).unwrap())
                .map(|name| String::from_utf16(&name).unwrap())
                .find(|name| name.starts_with('f'))
                .expect("the root holds a separator");
            let renamed = format!("{new}{}", &separator[1..]);
            rename_io(&mut dev, &format!("/d/{separator}"), &renamed)
                .unwrap_or_else(|e| panic!("rename {separator}: {e}"));
            assert_every_leaf_holds_a_name(&mut dev, d, &format!("after rename {round}"));
            assert!(crate::read::resolve_path(&mut dev, &format!("/d/{renamed}")).is_ok());
            assert!(crate::read::resolve_path(&mut dev, &format!("/d/{separator}")).is_err());
        }
    }

    /// A rename to another length keeps the sizes the directory entry holds,
    /// which Windows lists the file's length from, in a resident index and in
    /// one with blocks (#1396).
    #[test]
    fn a_rename_to_another_length_keeps_the_entry_sizes() {
        for others in [0, 300] {
            let mut dev = fresh_vol();
            mkdir_io(&mut dev, "/", "d").unwrap();
            for i in 0..others {
                create_file_io(&mut dev, "/d", &format!("f{i:03}")).unwrap();
            }
            create_file_io(&mut dev, "/d", "a.bin").unwrap();
            write_at_io(&mut dev, "/d/a.bin", 0, &[7; 5000]).unwrap();
            let d = crate::read::resolve_path(&mut dev, "/d").unwrap();
            let upcase = crate::upcase::UpcaseTable::load_io(&mut dev).unwrap();
            let sizes = |name: &str, dev: &mut ScratchVolume| {
                let (_, record) = crate::mft_io::read_mft_record_io(dev, d).unwrap();
                let flags = crate::index_io::index_root_flags(&record).unwrap();
                let (node, entry) = index_entry_io(dev, d, None, flags, name, &upcase)
                    .unwrap()
                    .unwrap_or_else(|| panic!("no entry for {name}"));
                // Allocated size, data size and flags, in the entry's key.
                let at = entry.record_offset + 0x10 + 0x28;
                node[at..at + 0x18].to_vec()
            };
            let before = sizes("a.bin", &mut dev);
            assert_eq!(
                u64::from_le_bytes(before[8..16].try_into().unwrap()),
                5000,
                "{others} other files"
            );
            rename_io(&mut dev, "/d/a.bin", "a-longer-name.bin").unwrap();
            assert_eq!(
                sizes("a-longer-name.bin", &mut dev),
                before,
                "{others} other files"
            );
        }
    }

    #[test]
    fn create_file_io_accepts_a_resident_index() {
        let mut dev = fresh_vol();
        let rec_num = create_file_io(&mut dev, "/", "hello.txt").unwrap();
        assert!(rec_num >= 24, "user files start at record 24+");
        // Find it back in the root index.
        let (_, root_rec) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        let loc = crate::index_io::find_index_entry(&root_rec, "hello.txt", None).unwrap();
        assert!(loc.is_some(), "file must appear in root $INDEX_ROOT");
    }

    /// A full `$MFT` is a capacity boundary, not an end-of-volume error.
    /// The next create must extend `$MFT`, expose new record bits through
    /// `$MFT:$Bitmap`, and consume exactly one of those new slots.
    #[test]
    fn create_file_grows_a_full_mft_and_updates_free_record_accounting() {
        let mut dev = fresh_vol();
        let bm = crate::mft_bitmap::locate_io(&mut dev).unwrap();
        let old_total = bm.total_bits();
        for record in 0..old_total {
            if !crate::mft_bitmap::is_allocated_io(&mut dev, &bm, record).unwrap() {
                crate::mft_bitmap::allocate_io(&mut dev, &bm, record).unwrap();
            }
        }
        assert_eq!(crate::mft_bitmap::count_free_io(&mut dev, &bm).unwrap(), 0);

        let record = create_file_io(&mut dev, "/", "after-full.txt")
            .expect("a full MFT must grow for the next file");

        let grown = crate::mft_bitmap::locate_io(&mut dev).unwrap();
        assert!(grown.total_bits() > old_total, "the MFT bitmap must grow");
        assert!(
            record >= old_total,
            "the new file must use the grown extent"
        );
        assert!(crate::mft_bitmap::is_allocated_io(&mut dev, &grown, record).unwrap());
        assert_eq!(
            crate::mft_bitmap::count_free_io(&mut dev, &grown).unwrap(),
            grown.total_bits() - old_total - 1,
            "growth adds free records and the create consumes exactly one"
        );
        let (_, root) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        assert!(
            crate::index_io::find_index_entry(&root, "after-full.txt", None)
                .unwrap()
                .is_some()
        );

        unlink_io(&mut dev, "/after-full.txt").expect("the grown record must be freeable");
        let after_free = crate::mft_bitmap::locate_io(&mut dev).unwrap();
        assert_eq!(
            crate::mft_bitmap::count_free_io(&mut dev, &after_free).unwrap(),
            after_free.total_bits() - old_total,
            "freeing the file must return its grown MFT record"
        );
    }

    #[test]
    fn create_file_io_duplicate_fails() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "dup.txt").unwrap();
        assert!(create_file_io(&mut dev, "/", "dup.txt").is_err());
    }

    #[test]
    fn create_file_io_invalid_basename_fails() {
        let mut dev = fresh_vol();
        assert!(create_file_io(&mut dev, "/", "").is_err());
        assert!(create_file_io(&mut dev, "/", ".").is_err());
        assert!(create_file_io(&mut dev, "/", "a/b").is_err());
    }

    // --- mkdir_io -------------------------------------------------------------

    #[test]
    fn mkdir_io_creates_directory() {
        let mut dev = fresh_vol();
        let rec_num = mkdir_io(&mut dev, "/", "mydir").unwrap();
        assert!(rec_num >= 24);
        let (_, root_rec) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        let loc = crate::index_io::find_index_entry(&root_rec, "mydir", None).unwrap();
        assert!(loc.is_some());
    }

    #[test]
    fn mkdir_io_duplicate_fails() {
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "sub").unwrap();
        assert!(mkdir_io(&mut dev, "/", "sub").is_err());
    }

    #[test]
    fn mkdir_io_nested_directory() {
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "parent").unwrap();
        let rec_num = mkdir_io(&mut dev, "/parent", "child").unwrap();
        assert!(rec_num >= 24);
    }

    // --- write_at_io: empty data is always a no-op ----------------------------

    #[test]
    fn write_at_io_empty_data_returns_zero() {
        let mut dev = fresh_vol();
        let n = write_at_io(&mut dev, "/", 0, &[]).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn write_at_io_empty_data_to_a_missing_path_is_refused() {
        // A write of nothing still names a file, and a file that is not
        // there cannot be written, even with nothing (#1168).
        let mut dev = fresh_vol();
        let err = write_at_io(&mut dev, "/missing", 0, &[]).unwrap_err();
        assert_eq!(err.kind(), crate::error::Kind::NotFound, "{err}");
    }

    // --- truncate grow (extend) — C2 ------------------------------------------

    #[test]
    fn truncate_grow_extends_nonresident_file() {
        // C2: truncate to a larger size now routes to the grow path.
        let mut dev = fresh_vol();
        let rec = create_file_io(&mut dev, "/", "grow.bin").unwrap();
        // Promote to non-resident with an initial 4096 bytes.
        promote_resident_data_to_nonresident_io(&mut dev, "/grow.bin", &[0xABu8; 4096]).unwrap();
        // Extend to 12288 via truncate (was "grow not yet implemented").
        let new_size = truncate_by_record_number_io(&mut dev, rec, 12_288).unwrap();
        assert_eq!(new_size, 12_288);
        // Re-read the $DATA attribute: still non-resident, logical size grew.
        let descs = read_attributes_io(&mut dev, "/grow.bin").unwrap();
        let data = descs
            .iter()
            .find(|d| d.type_code == AttrType::Data as u32 && d.name.is_empty())
            .expect("unnamed $DATA");
        assert!(!data.is_resident);
        assert_eq!(data.value_length, 12_288);

        // Zero-fill invariant: grow leaves initialized_length at the old
        // value so a spec-conformant reader zero-fills the new tail. Read
        // the content back through the upstream `ntfs` parser (which honours
        // initialized_length) over the in-memory image and confirm the
        // original 4096 bytes survive and [4096, 12288) reads as zeros.
        {
            use ntfs::NtfsReadSeek;
            let mut cur = std::io::BufReader::new(std::fs::File::open(dev.path()).unwrap());
            let mut ntfs = ntfs::Ntfs::new(&mut cur).expect("parse ntfs");
            ntfs.read_upcase_table(&mut cur).expect("upcase");
            let root = ntfs.root_directory(&mut cur).expect("root");
            let idx = root.directory_index(&mut cur).expect("idx");
            let mut finder = idx.finder();
            let entry =
                ntfs::indexes::NtfsFileNameIndex::find(&mut finder, &ntfs, &mut cur, "grow.bin")
                    .expect("present")
                    .expect("find ok");
            let file = entry.to_file(&ntfs, &mut cur).expect("to_file");
            let mut attrs = file.attributes();
            let mut content: Option<Vec<u8>> = None;
            while let Some(item) = attrs.next(&mut cur) {
                let item = item.expect("item");
                let a = item.to_attribute().expect("attr");
                if a.ty().ok() != Some(ntfs::NtfsAttributeType::Data) {
                    continue;
                }
                if !a.name().map(|n| n.is_empty()).unwrap_or(true) {
                    continue; // skip named streams
                }
                let mut v = a.value(&mut cur).expect("value");
                let mut buf = vec![0u8; v.len() as usize];
                let mut off = 0usize;
                while off < buf.len() {
                    let n = v.read(&mut cur, &mut buf[off..]).expect("read");
                    if n == 0 {
                        break;
                    }
                    off += n;
                }
                content = Some(buf);
                break;
            }
            let content = content.expect("unnamed $DATA content");
            assert_eq!(content.len(), 12_288);
            assert!(
                content[..4096].iter().all(|&b| b == 0xAB),
                "original 4096 bytes must survive the grow"
            );
            assert!(
                content[4096..].iter().all(|&b| b == 0),
                "grown tail [4096, 12288) must read back as zeros (initialized_length honoured)"
            );
        }
    }

    #[test]
    fn truncate_grow_to_same_size_is_noop() {
        let mut dev = fresh_vol();
        let rec = create_file_io(&mut dev, "/", "same.bin").unwrap();
        promote_resident_data_to_nonresident_io(&mut dev, "/same.bin", &[0u8; 4096]).unwrap();
        assert_eq!(
            truncate_by_record_number_io(&mut dev, rec, 4096).unwrap(),
            4096
        );
    }

    // --- delete frees ALL non-resident attribute clusters ---------------------

    #[test]
    fn delete_frees_named_nonresident_stream_clusters() {
        // Regression: unlink/rename-replace used to free only the unnamed
        // $DATA, leaking the clusters of named non-resident streams (and any
        // promoted non-resident attribute) on every last-link delete.
        let mut dev = fresh_vol();
        let bm = bitmap::locate_bitmap_io(&mut dev).unwrap();
        let free_before = bitmap::count_free_io(&mut dev, &bm).unwrap();

        create_file_io(&mut dev, "/", "f.bin").unwrap();
        // 16 KiB forces the named stream non-resident → real cluster runs.
        write_named_stream_io(&mut dev, "/f.bin", "big", &[0xCDu8; 16_384]).unwrap();

        let free_after_create = bitmap::count_free_io(&mut dev, &bm).unwrap();
        assert!(
            free_after_create < free_before,
            "named non-resident stream should have allocated clusters \
             (before={free_before}, after={free_after_create})"
        );

        unlink_io(&mut dev, "/f.bin").unwrap();

        let free_after_delete = bitmap::count_free_io(&mut dev, &bm).unwrap();
        assert_eq!(
            free_after_delete, free_before,
            "delete must reclaim ALL clusters incl. the named non-resident \
             stream's (before={free_before}, after_delete={free_after_delete})"
        );
    }

    // --- set_times_by_record_number_io ----------------------------------------

    #[test]
    fn set_times_updates_standard_information() {
        let mut dev = fresh_vol();
        let rec = create_file_io(&mut dev, "/", "times.txt").unwrap();
        let ts: u64 = 132_000_000_000_000;
        let times = FileTimes {
            creation: Some(ts),
            modification: Some(ts),
            mft_record_modification: Some(ts),
            access: Some(ts),
        };
        set_times_by_record_number_io(&mut dev, rec, times).unwrap();
        let si = read_si_full_io(&mut dev, "/times.txt").unwrap();
        assert_eq!(si.creation_time, ts);
        assert_eq!(si.modification_time, ts);
    }

    // --- set_security_id_io / read_security_id_io -----------------------------

    #[test]
    fn set_and_read_security_id_roundtrip() {
        let mut dev = fresh_vol();
        let rec = create_file_io(&mut dev, "/", "sec.txt").unwrap();
        // 0x100 is the id format_filesystem gives its one descriptor.
        set_security_id_io(&mut dev, "/sec.txt", 0x100).unwrap();
        let id = read_security_id_io(&mut dev, "/sec.txt").unwrap();
        assert_eq!(id, Some(0x100));
        let _ = rec; // ensure rec is used
    }

    // --- set_file_attributes_by_record_number_io ------------------------------

    #[test]
    fn set_file_attributes_sets_hidden_bit() {
        let mut dev = fresh_vol();
        let rec = create_file_io(&mut dev, "/", "attr.txt").unwrap();
        set_file_attributes_by_record_number_io(
            &mut dev,
            rec,
            FileAttributesChange {
                add: file_attr::HIDDEN,
                remove: 0,
            },
        )
        .unwrap();
        let si = read_si_full_io(&mut dev, "/attr.txt").unwrap();
        assert_eq!(si.file_attributes & file_attr::HIDDEN, file_attr::HIDDEN);
    }

    // --- write_ea_io / list_eas_io --------------------------------------------

    #[test]
    fn write_and_list_eas_roundtrip() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ea.txt").unwrap();
        write_ea_io(
            &mut dev,
            "/ea.txt",
            b"TestKey",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            0,
        )
        .unwrap();
        let eas = list_eas_io(&mut dev, "/ea.txt").unwrap();
        assert_eq!(eas.len(), 1);
        assert_eq!(
            eas[0].name, b"TESTKEY",
            "stored upper-cased, as Windows does"
        );
        assert_eq!(eas[0].value, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn write_ea_multiple_keys() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "multiea.txt").unwrap();
        write_ea_io(&mut dev, "/multiea.txt", b"Key1", b"val1", 0).unwrap();
        write_ea_io(&mut dev, "/multiea.txt", b"Key2", b"val2", 0).unwrap();
        let keys = list_ea_keys_io(&mut dev, "/multiea.txt").unwrap();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn remove_ea_removes_entry() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "rmea.txt").unwrap();
        write_ea_io(&mut dev, "/rmea.txt", b"Del", b"x", 0).unwrap();
        write_ea_io(&mut dev, "/rmea.txt", b"Keep", b"y", 0).unwrap();
        remove_ea_io(&mut dev, "/rmea.txt", b"Del").unwrap();
        let eas = list_eas_io(&mut dev, "/rmea.txt").unwrap();
        assert_eq!(eas.len(), 1);
        assert_eq!(eas[0].name, b"KEEP", "stored upper-cased, as Windows does");
    }

    // --- rename_same_length_io ------------------------------------------------

    #[test]
    fn rename_same_length_renames_file() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "abc.txt").unwrap();
        rename_same_length_io(&mut dev, "/abc.txt", "xyz.txt").unwrap();
        let (_, root) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        assert!(crate::index_io::find_index_entry(&root, "abc.txt", None)
            .unwrap()
            .is_none());
        assert!(crate::index_io::find_index_entry(&root, "xyz.txt", None)
            .unwrap()
            .is_some());
    }

    // --- a failed sparse write leaks no clusters ------------------------------

    /// A `write_sparse_file` that fails part-way frees everything it
    /// took.
    ///
    /// The allocation loop rolls back on ten separate error paths, each
    /// spelled `free_all(io, &allocated); return Err(...)`. **None of
    /// them had a test**: removing any one of the ten left the whole
    /// suite green, which is exactly why forgetting an eleventh would
    /// be invisible.
    ///
    /// No fault injection here. The volume is filled until the second
    /// data segment cannot find a run, which is the failure the loop is
    /// written for.
    #[test]
    fn a_sparse_write_that_runs_out_of_space_frees_what_it_took() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "sparse.bin").unwrap();

        let bm = crate::bitmap::locate_bitmap_io(&mut dev).unwrap();
        let free_before = crate::bitmap::count_free_io(&mut dev, &bm).unwrap();
        assert!(free_before > 0, "the fixture must have free space");

        let params = crate::mft_io::read_boot_params_io(&mut dev).unwrap();
        let cluster = params.cluster_size;
        let unit = crate::sparse::sparse_unit_clusters(cluster);
        // Reserve one whole sparse unit while exhausting the rest. With
        // fewer free clusters the first allocation would fail, proving
        // nothing about rollback of an earlier successful allocation.
        let keep = crate::bitmap::find_free_run_io(&mut dev, &bm, unit, params.mft_lcn)
            .unwrap()
            .expect("the fixture has a contiguous sparse unit");
        crate::bitmap::allocate_io(&mut dev, &bm, keep, unit).unwrap();
        // Free space is not one run — metadata is scattered through it —
        // so take it in whatever chunks are available.
        let mut take = 64u64;
        while crate::bitmap::count_free_io(&mut dev, &bm).unwrap() > 0 {
            match crate::bitmap::find_free_run_io(&mut dev, &bm, take, 0) {
                Ok(Some(lcn)) => crate::bitmap::allocate_io(&mut dev, &bm, lcn, take).unwrap(),
                _ if take > 1 => take /= 2,
                other => panic!("free clusters cannot be exhausted: {other:?}"),
            }
        }
        crate::bitmap::free_io(&mut dev, &bm, keep, unit).unwrap();
        let free_at_start = crate::bitmap::count_free_io(&mut dev, &bm).unwrap();
        assert_eq!(free_at_start, unit, "exactly one sparse unit remains");
        assert_eq!(
            crate::bitmap::find_free_run_io(&mut dev, &bm, unit, params.mft_lcn).unwrap(),
            Some(keep),
            "the first segment must fit"
        );

        // Two data segments either side of a hole. The first fits in
        // what is left; the pair does not.
        let seg = (cluster * unit) as usize;
        let mut data = vec![0xAAu8; seg];
        data.extend(std::iter::repeat_n(0u8, seg)); // one whole unit is a hole
        data.extend(std::iter::repeat_n(0xBBu8, seg));

        // Observe the bitmap during writes as well as afterwards: a
        // refusal before any allocation must not satisfy this test.
        struct SparseAllocationProbe<'a> {
            inner: ScratchVolume,
            bitmap: &'a crate::bitmap::BitmapLocation,
            minimum_free: u64,
        }
        impl BlockIo for SparseAllocationProbe<'_> {
            fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
                self.inner.read_exact_at(offset, buf)
            }
            fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
                self.inner.write_all_at(offset, buf)?;
                let free = crate::bitmap::count_free_io(&mut self.inner, self.bitmap)
                    .map_err(|e| e.to_string())?;
                self.minimum_free = self.minimum_free.min(free);
                Ok(())
            }
            fn size(&self) -> u64 {
                self.inner.size()
            }
        }
        let mut dev = SparseAllocationProbe {
            inner: dev,
            bitmap: &bm,
            minimum_free: free_at_start,
        };

        let err = write_sparse_file_io(&mut dev, "/sparse.bin", &data)
            .expect_err("the volume is too full for both segments");
        assert_eq!(err.kind(), crate::error::Kind::NoSpace, "{err}");
        assert_eq!(
            dev.minimum_free, 0,
            "the first unit must actually be allocated before the second is refused"
        );

        let free_after = crate::bitmap::count_free_io(&mut dev, &bm).unwrap();
        assert_eq!(
            free_after, free_at_start,
            "a failed sparse write must free every cluster it took — \
             leaked clusters are unreachable until chkdsk finds them"
        );
    }

    // --- rename_replace_io: the two-step rename is undoable --------------------

    /// A device that refuses writes to one MFT record.
    ///
    /// A variable-length rename is two record writes with no journal
    /// between them: the parent's index, then the file's own
    /// `$FILE_NAME`. There is no way to make the second fail from the
    /// outside without failing the I/O, so the test fails it here.
    struct FailsWritesToRecord {
        inner: ScratchVolume,
        /// Byte range of the record whose writes are refused.
        deny: std::ops::Range<u64>,
    }

    impl FailsWritesToRecord {
        /// Deny writes to `record_number`, taking the geometry from the
        /// formatted volume rather than assuming it.
        fn new(mut inner: ScratchVolume, record_number: u64) -> Self {
            let params = crate::mft_io::read_boot_params_io(&mut inner).expect("boot params");
            let at = crate::mft_io::mft_record_offset(&params, record_number);
            let size = params.file_record_size;
            FailsWritesToRecord {
                inner,
                deny: at..at + size,
            }
        }
    }

    impl FailsWritesToRecord {
        /// The volume underneath, once the injected failure has done
        /// its job. Everything the failing run wrote is in it.
        fn into_inner(self) -> ScratchVolume {
            self.inner
        }
    }

    impl BlockIo for FailsWritesToRecord {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            self.inner.read_exact_at(offset, buf)
        }
        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
            if self.deny.contains(&offset) {
                return Err("injected write failure".to_string());
            }
            self.inner.write_all_at(offset, buf)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    /// The one that matters: step 1 must not stand when step 2 fails.
    ///
    /// Without the rollback the parent index names the NEW basename
    /// while the file's `$FILE_NAME` still reads the old one — a torn
    /// rename, produced silently, and the kind of inconsistency chkdsk
    /// reports rather than one this crate would ever notice itself.
    #[test]
    fn a_failed_rename_leaves_the_directory_naming_the_old_file() {
        let mut vol = fresh_vol();
        let file_rec = create_file_io(&mut vol, "/", "before.txt").unwrap();

        // A length change, so the variable-length two-step path runs
        // rather than the same-length one.
        let mut dev = FailsWritesToRecord::new(vol, file_rec);
        let err = rename_io(&mut dev, "/before.txt", "after-a-much-longer-name.txt")
            .expect_err("the rename must fail when its second step does");
        assert!(
            err.contains("injected write failure"),
            "the failure should name its cause, got: {err}"
        );

        let (_, root) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        assert!(
            crate::index_io::find_index_entry(&root, "before.txt", None)
                .unwrap()
                .is_some(),
            "the old name must be back in the directory index"
        );
        assert!(
            crate::index_io::find_index_entry(&root, "after-a-much-longer-name.txt", None)
                .unwrap()
                .is_none(),
            "the new name must not be left in the directory index"
        );
    }

    /// The rollback is reported, not swallowed.
    ///
    /// A caller that gets `Ok` back from a failed rename would carry on
    /// as though it had happened.
    #[test]
    fn a_rolled_back_rename_still_reports_failure() {
        let mut vol = fresh_vol();
        let file_rec = create_file_io(&mut vol, "/", "keep.txt").unwrap();
        let mut dev = FailsWritesToRecord::new(vol, file_rec);
        assert!(rename_io(&mut dev, "/keep.txt", "a-different-length.txt").is_err());
    }

    /// And the successful path is unaffected.
    #[test]
    fn a_variable_length_rename_still_works() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "short.txt").unwrap();
        rename_io(&mut dev, "/short.txt", "considerably-longer.txt").unwrap();
        let (_, root) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        assert!(crate::index_io::find_index_entry(&root, "short.txt", None)
            .unwrap()
            .is_none());
        assert!(
            crate::index_io::find_index_entry(&root, "considerably-longer.txt", None)
                .unwrap()
                .is_some()
        );
    }

    // --- create_file_io: the new record is undone when the parent will not take it ---

    /// The MFT record is given back when the directory insert fails.
    ///
    /// `create_file_io` does two things that outlive a failure: it takes
    /// an MFT record from `$MFT:$Bitmap`, and it writes that record with
    /// `IN_USE` set. If the parent's index will not take the new entry,
    /// both have to be undone — otherwise the volume carries a record
    /// that is allocated and marked in use but that no directory names,
    /// which is the "orphan file record" chkdsk reports.
    ///
    /// Failing the parent's write is the only way to reach that path
    /// without failing earlier: the new record's own write has already
    /// succeeded by then. Record 5 is the root directory.
    #[test]
    fn a_failed_directory_insert_gives_the_mft_record_back() {
        let mut vol = fresh_vol();
        // Where the next create would land, before anything is taken.
        let mbm = crate::mft_bitmap::locate_io(&mut vol).unwrap();
        let expected = crate::mft_bitmap::find_free_record_io(&mut vol, &mbm, 24)
            .unwrap()
            .expect("a fresh volume has free MFT records");

        let mut dev = FailsWritesToRecord::new(vol, 5);
        let err = create_file_io(&mut dev, "/", "orphan.txt")
            .expect_err("the create must fail when the directory insert does");
        assert!(
            err.contains("insert index entry"),
            "the failure should name the step that failed, got: {err}"
        );

        assert!(
            !crate::mft_bitmap::is_allocated_io(&mut dev, &mbm, expected).unwrap(),
            "the MFT record must be freed — a record left allocated but \
             named by no directory is an orphan chkdsk has to find"
        );
    }

    /// The freed record is genuinely reusable afterwards.
    ///
    /// Checking the bitmap bit says the byte changed; this says the
    /// allocator agrees, which is the property that actually matters.
    #[test]
    fn the_record_a_failed_create_gave_back_is_used_by_the_next_one() {
        let mut vol = fresh_vol();
        let mbm = crate::mft_bitmap::locate_io(&mut vol).unwrap();
        let expected = crate::mft_bitmap::find_free_record_io(&mut vol, &mbm, 24)
            .unwrap()
            .unwrap();

        let mut dev = FailsWritesToRecord::new(vol, 5);
        assert!(create_file_io(&mut dev, "/", "orphan.txt").is_err());

        // The same volume, carried forward, without the injected
        // failure — so the next create sees exactly what the failed one
        // left behind.
        let mut vol = dev.into_inner();
        let got = create_file_io(&mut vol, "/", "real.txt").unwrap();
        assert_eq!(
            got, expected,
            "the next create should land on the record the failed one released"
        );
    }

    /// `IN_USE` is cleared on the record the failed create wrote.
    ///
    /// Read raw rather than through `read_mft_record_io`, which refuses
    /// a record whose `IN_USE` is clear — the exact state being checked.
    #[test]
    fn a_failed_create_clears_in_use_on_the_record_it_wrote() {
        let mut vol = fresh_vol();
        let mbm = crate::mft_bitmap::locate_io(&mut vol).unwrap();
        let rec = crate::mft_bitmap::find_free_record_io(&mut vol, &mbm, 24)
            .unwrap()
            .unwrap();
        let params = crate::mft_io::read_boot_params_io(&mut vol).unwrap();
        let at = crate::mft_io::mft_record_offset(&params, rec);

        let mut dev = FailsWritesToRecord::new(vol, 5);
        assert!(create_file_io(&mut dev, "/", "orphan.txt").is_err());

        let mut raw = vec![0u8; params.file_record_size as usize];
        dev.read_exact_at(at, &mut raw).unwrap();
        let flags = u16::from_le_bytes([raw[0x16], raw[0x17]]);
        assert_eq!(
            flags & crate::mft_io::MFT_FLAG_IN_USE,
            0,
            "IN_USE must be clear on a record whose create was rolled back"
        );
    }

    /// The directory is not left naming a file that does not exist.
    #[test]
    fn a_failed_create_leaves_no_entry_in_the_parent() {
        let vol = fresh_vol();
        let mut dev = FailsWritesToRecord::new(vol, 5);
        assert!(create_file_io(&mut dev, "/", "orphan.txt").is_err());

        // Reads pass through, so these are the bytes that landed.
        let (_, root) = crate::mft_io::read_mft_record_io(&mut dev, 5).unwrap();
        assert!(
            crate::index_io::find_index_entry(&root, "orphan.txt", None)
                .unwrap()
                .is_none(),
            "the parent must not name a file whose creation failed"
        );
    }

    fn run(starting_vcn: u64, length: u64, lcn: u64) -> DataRun {
        DataRun {
            starting_vcn,
            length,
            lcn: Some(lcn),
        }
    }

    // --- find_run_for_vcn -----------------------------------------------------

    #[test]
    fn find_run_for_vcn_returns_matching_run() {
        let runs = vec![run(0, 4, 100), run(4, 8, 200)];
        let r = find_run_for_vcn(&runs, 5).unwrap();
        assert_eq!(r.starting_vcn, 4);
        assert_eq!(r.lcn, Some(200));
    }

    #[test]
    fn find_run_for_vcn_returns_none_when_past_end() {
        let runs = vec![run(0, 4, 100)];
        assert!(find_run_for_vcn(&runs, 4).is_none());
        assert!(find_run_for_vcn(&runs, 100).is_none());
    }

    #[test]
    fn find_run_for_vcn_returns_none_on_empty_list() {
        assert!(find_run_for_vcn(&[], 0).is_none());
    }

    // --- bytes_to_run_end -----------------------------------------------------

    #[test]
    fn bytes_to_run_end_measures_from_the_offset_to_the_run_end() {
        // Run covers VCN 0..4 at 4 KiB clusters: 16384 bytes. A write
        // sitting 100 bytes in has 16284 left before it leaves the run.
        assert_eq!(bytes_to_run_end(&run(0, 4, 100), 4096, 100), Ok(16284));
        // A run that does not start at VCN 0 is bounded by its own end,
        // not by its length.
        assert_eq!(bytes_to_run_end(&run(4, 4, 100), 4096, 16384), Ok(16384));
    }

    /// The multiply is the one a decoded run list can actually reach:
    /// `decode_runs` bounds the accumulated `starting_vcn` but not
    /// `length`, so a single run of 2^52 clusters at a 4 KiB cluster size
    /// leaves the 64-bit byte space. Inline and unchecked this panicked
    /// in debug and wrapped to a low `run_end_offset` in release, where
    /// the following subtraction underflowed to a huge bound and stopped
    /// constraining the write to the run. See #243.
    #[test]
    fn a_run_too_long_to_address_is_refused_not_wrapped() {
        let err = bytes_to_run_end(&run(0, 1 << 52, 100), 4096, 0).unwrap_err();
        assert!(
            err.contains("past the addressable end"),
            "expected the byte-space refusal, got: {err}"
        );
        // 64 KiB clusters make it reachable from a much shorter run.
        assert!(bytes_to_run_end(&run(0, 1 << 48, 100), 65536, 0).is_err());
        // The same product one cluster below the limit is fine, so the
        // refusal is the overflow and not a blanket ceiling.
        assert!(bytes_to_run_end(&run(0, (u64::MAX / 4096) - 1, 100), 4096, 0).is_ok());
    }

    #[test]
    fn a_run_whose_vcn_range_overflows_is_refused() {
        let err = bytes_to_run_end(&run(u64::MAX - 1, 4, 100), 4096, 0).unwrap_err();
        assert!(
            err.contains("overflows the VCN space"),
            "expected the VCN-space refusal, got: {err}"
        );
    }

    /// `run_end_offset - file_offset` was bare too. A `file_offset` at or
    /// past the run's end byte is not a run the loop should have picked,
    /// and both answers are wrong in a way the loop cannot survive:
    /// underflow gives an unbounded chunk, and an exact zero gives a
    /// `chunk` of 0 that never advances the cursor.
    #[test]
    fn an_offset_outside_the_run_is_refused_rather_than_underflowing() {
        // Exactly on the run's end byte: a chunk of zero, which would spin.
        let err = bytes_to_run_end(&run(0, 4, 100), 4096, 16384).unwrap_err();
        assert!(
            err.contains("not inside the run"),
            "expected the offset refusal, got: {err}"
        );
        // Past it: the subtraction that used to underflow.
        assert!(bytes_to_run_end(&run(0, 4, 100), 4096, 16385).is_err());
        assert!(bytes_to_run_end(&run(0, 4, 100), 4096, u64::MAX).is_err());
    }

    // --- split_runs_for_shrink ------------------------------------------------

    #[test]
    fn split_runs_shrink_to_zero_frees_all() {
        let runs = vec![run(0, 4, 100), run(4, 4, 200)];
        let (kept, freed) = split_runs_for_shrink(&runs, None);
        assert!(kept.is_empty());
        assert_eq!(freed, vec![(100, 4), (200, 4)]);
    }

    #[test]
    fn split_runs_shrink_mid_run_splits_correctly() {
        // Two runs of 4 clusters each. Shrink to VCN 5 (last cluster = VCN 5).
        // Run 0 [0..4) kept whole; run 1 [4..8) split: keep VCNs 4-5, free VCNs 6-7.
        let runs = vec![run(0, 4, 100), run(4, 4, 200)];
        let (kept, freed) = split_runs_for_shrink(&runs, Some(5));
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0], run(0, 4, 100));
        assert_eq!(kept[1].starting_vcn, 4);
        assert_eq!(kept[1].length, 2);
        assert_eq!(freed, vec![(202, 2)]);
    }

    #[test]
    fn split_runs_no_shrink_keeps_all_runs() {
        let runs = vec![run(0, 4, 100), run(4, 4, 200)];
        let (kept, freed) = split_runs_for_shrink(&runs, Some(7));
        assert_eq!(kept, runs);
        assert!(freed.is_empty());
    }

    #[test]
    fn split_runs_beyond_all_runs_frees_entire_run() {
        // new_last_vcn cuts exactly before the second run entirely.
        let runs = vec![run(0, 4, 100), run(4, 4, 200)];
        let (kept, freed) = split_runs_for_shrink(&runs, Some(3));
        assert_eq!(kept, vec![run(0, 4, 100)]);
        assert_eq!(freed, vec![(200, 4)]);
    }

    // --- write_u64_at --------------------------------------------------------

    #[test]
    fn write_u64_at_some_writes_le_bytes() {
        let mut buf = vec![0u8; 16];
        write_u64_at(&mut buf, 4, Some(0x0102_0304_0506_0708));
        assert_eq!(
            &buf[4..12],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
    }

    #[test]
    fn write_u64_at_none_leaves_buffer_unchanged() {
        let mut buf = vec![0xFFu8; 16];
        write_u64_at(&mut buf, 0, None);
        assert_eq!(&buf, &[0xFFu8; 16]);
    }

    #[test]
    fn write_u64_at_zero_value() {
        let mut buf = vec![0xFFu8; 8];
        write_u64_at(&mut buf, 0, Some(0));
        assert_eq!(&buf, &[0u8; 8]);
    }

    #[test]
    fn write_u64_at_max_value() {
        let mut buf = vec![0u8; 8];
        write_u64_at(&mut buf, 0, Some(u64::MAX));
        assert_eq!(&buf, &[0xFFu8; 8]);
    }

    // --- remove_attribute_at -------------------------------------------------

    const ATTRS_OFF: usize = 0x38;
    const BUF_SIZE: usize = 4096;

    /// Build a buffer with bytes_used at [0x18..0x1C] and the given bytes
    /// placed at `attr_offset`. Trailing data follows immediately after.
    fn attr_buf(attr_offset: usize, attr_bytes: &[u8], trailing: &[u8]) -> Vec<u8> {
        let bytes_used = attr_offset + attr_bytes.len() + trailing.len();
        let mut buf = vec![0u8; BUF_SIZE];
        buf[0x18..0x1C].copy_from_slice(&(bytes_used as u32).to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&(BUF_SIZE as u32).to_le_bytes());
        buf[attr_offset..attr_offset + attr_bytes.len()].copy_from_slice(attr_bytes);
        let trailing_start = attr_offset + attr_bytes.len();
        buf[trailing_start..trailing_start + trailing.len()].copy_from_slice(trailing);
        buf
    }

    /// Build a minimal resident attribute blob (for use in attr_buf or as a real attr).
    fn minimal_resident_attr(type_code: u32, value: &[u8]) -> Vec<u8> {
        let header_size = 24usize;
        let total = (header_size + value.len() + 7) & !7;
        let mut attr = vec![0u8; total];
        attr[0..4].copy_from_slice(&type_code.to_le_bytes());
        attr[attr_off::LENGTH..attr_off::LENGTH + 4].copy_from_slice(&(total as u32).to_le_bytes());
        attr[attr_off::NON_RESIDENT] = 0;
        attr[attr_off::RESIDENT_VALUE_LENGTH..attr_off::RESIDENT_VALUE_LENGTH + 4]
            .copy_from_slice(&(value.len() as u32).to_le_bytes());
        attr[attr_off::RESIDENT_VALUE_OFFSET..attr_off::RESIDENT_VALUE_OFFSET + 2]
            .copy_from_slice(&(header_size as u16).to_le_bytes());
        attr[header_size..header_size + value.len()].copy_from_slice(value);
        attr
    }

    /// Build a full MFT record with one named or unnamed resident attribute + end marker.
    fn one_attr_record(type_code: u32, value: &[u8]) -> Vec<u8> {
        let attr = minimal_resident_attr(type_code, value);
        let attr_len = attr.len();
        let end_pos = ATTRS_OFF + attr_len;
        let bytes_used = end_pos + 4;

        let mut rec = vec![0u8; BUF_SIZE];
        rec[0x14..0x16].copy_from_slice(&(ATTRS_OFF as u16).to_le_bytes());
        rec[0x18..0x1C].copy_from_slice(&(bytes_used as u32).to_le_bytes());
        rec[0x1C..0x20].copy_from_slice(&(BUF_SIZE as u32).to_le_bytes());
        rec[ATTRS_OFF..ATTRS_OFF + attr_len].copy_from_slice(&attr);
        rec[end_pos..end_pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        rec
    }

    #[test]
    fn remove_attribute_at_shifts_trailing_data_back() {
        let attr_bytes = [0xAAu8; 8];
        let trailing = b"ENDMARK_";
        let mut buf = attr_buf(ATTRS_OFF, &attr_bytes, trailing);

        remove_attribute_at(&mut buf, ATTRS_OFF, 8).unwrap();

        assert_eq!(&buf[ATTRS_OFF..ATTRS_OFF + trailing.len()], trailing);
        let new_bu = u32::from_le_bytes([buf[0x18], buf[0x19], buf[0x1A], buf[0x1B]]) as usize;
        assert_eq!(new_bu, ATTRS_OFF + trailing.len());
    }

    #[test]
    fn remove_attribute_at_zeroes_vacated_tail() {
        let attr_bytes = [0xBBu8; 8];
        let trailing = b"TAIL";
        let mut buf = attr_buf(ATTRS_OFF, &attr_bytes, trailing);
        let bytes_used_before =
            u32::from_le_bytes([buf[0x18], buf[0x19], buf[0x1A], buf[0x1B]]) as usize;

        remove_attribute_at(&mut buf, ATTRS_OFF, 8).unwrap();

        let new_bu = u32::from_le_bytes([buf[0x18], buf[0x19], buf[0x1A], buf[0x1B]]) as usize;
        // Bytes [new_bu .. bytes_used_before] must be zeroed
        for &b in &buf[new_bu..bytes_used_before] {
            assert_eq!(b, 0);
        }
    }

    #[test]
    fn remove_attribute_at_zero_length_fails() {
        let mut buf = vec![0u8; 64];
        buf[0x18..0x1C].copy_from_slice(&32u32.to_le_bytes());
        assert!(remove_attribute_at(&mut buf, 0, 0).is_err());
    }

    #[test]
    fn remove_attribute_at_out_of_range_fails() {
        let mut buf = vec![0u8; 64];
        buf[0x18..0x1C].copy_from_slice(&32u32.to_le_bytes()); // bytes_used = 32
                                                               // attr_offset + attr_length = 0 + 40 = 40 > 32
        assert!(remove_attribute_at(&mut buf, 0, 40).is_err());
    }

    // --- remove_unnamed_attr -------------------------------------------------

    #[test]
    fn remove_unnamed_attr_removes_present_attribute() {
        let mut rec = one_attr_record(0x80 /* $DATA */, b"hello");
        let bu_before = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]);
        remove_unnamed_attr(&mut rec, AttrType::Data).unwrap();
        let bu_after = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]);
        assert!(bu_after < bu_before);
        // Attribute should be gone
        assert!(crate::attr_io::find_attribute(&rec, AttrType::Data, None).is_none());
    }

    #[test]
    fn remove_unnamed_attr_absent_is_noop() {
        let mut rec = one_attr_record(0x80 /* $DATA */, b"x");
        let bu_before = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]);
        remove_unnamed_attr(&mut rec, AttrType::ReparsePoint).unwrap();
        let bu_after = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]);
        assert_eq!(bu_before, bu_after);
    }

    // --- commit_eas ----------------------------------------------------------

    fn empty_record() -> Vec<u8> {
        // A record with no attributes — just the end marker.
        let end_pos = ATTRS_OFF;
        let bytes_used = end_pos + 4;
        let mut rec = vec![0u8; BUF_SIZE];
        rec[0x14..0x16].copy_from_slice(&(ATTRS_OFF as u16).to_le_bytes());
        rec[0x18..0x1C].copy_from_slice(&(bytes_used as u32).to_le_bytes());
        rec[0x1C..0x20].copy_from_slice(&(BUF_SIZE as u32).to_le_bytes());
        rec[0x28..0x2A].copy_from_slice(&0u16.to_le_bytes()); // next_attr_id
        rec[end_pos..end_pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        rec
    }

    fn make_ea(name: &[u8], value: &[u8]) -> crate::ea_io::Ea {
        crate::ea_io::Ea {
            flags: 0,
            name: name.to_vec(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn commit_eas_empty_list_removes_ea_attrs() {
        // Start with $EA + $EA_INFORMATION already present, commit empty → both removed.
        let mut rec = empty_record();
        let eas = vec![make_ea(b"FOO", b"bar")];
        commit_eas(&mut rec, &eas).unwrap();
        // Verify $EA exists.
        assert!(crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttribute, None).is_some());
        // Now commit empty list.
        commit_eas(&mut rec, &[]).unwrap();
        assert!(
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttribute, None).is_none(),
            "$EA must be removed when EA list is empty"
        );
        assert!(
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttributeInformation, None)
                .is_none(),
            "$EA_INFORMATION must be removed when EA list is empty"
        );
    }

    #[test]
    fn commit_eas_writes_ea_and_ea_information() {
        let mut rec = empty_record();
        let eas = vec![make_ea(b"MYATTR", b"hello")];
        commit_eas(&mut rec, &eas).unwrap();

        assert!(
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttribute, None).is_some(),
            "$EA attribute must be present after commit"
        );
        assert!(
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttributeInformation, None)
                .is_some(),
            "$EA_INFORMATION must be present after commit"
        );
    }

    #[test]
    fn commit_eas_roundtrip_decode() {
        let mut rec = empty_record();
        let eas = vec![make_ea(b"KEY1", b"value1"), make_ea(b"KEY2", &[0xDE, 0xAD])];
        commit_eas(&mut rec, &eas).unwrap();

        // Decode back via ea_io::read_from_record.
        let decoded = crate::ea_io::read_from_record(&rec).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].name, b"KEY1");
        assert_eq!(decoded[0].value, b"value1");
        assert_eq!(decoded[1].name, b"KEY2");
        assert_eq!(decoded[1].value, &[0xDE, 0xAD]);
    }

    #[test]
    fn commit_eas_update_replaces_existing() {
        let mut rec = empty_record();
        commit_eas(&mut rec, &[make_ea(b"K", b"old")]).unwrap();
        commit_eas(&mut rec, &[make_ea(b"K", b"new_value")]).unwrap();

        let decoded = crate::ea_io::read_from_record(&rec).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value, b"new_value");
    }

    // --- upsert_unnamed_resident_attr ----------------------------------------

    #[test]
    fn upsert_unnamed_resident_attr_inserts_when_absent() {
        let mut rec = empty_record();
        // Use build_resident_ea_information_attribute as the builder.
        upsert_unnamed_resident_attr(
            &mut rec,
            AttrType::ExtendedAttributeInformation,
            &[0u8; 8],
            &crate::record_build::build_resident_ea_information_attribute,
        )
        .unwrap();
        assert!(
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttributeInformation, None)
                .is_some()
        );
    }

    #[test]
    fn upsert_unnamed_resident_attr_replaces_when_present() {
        let mut rec = empty_record();
        let val1 = [1u8; 8];
        let val2 = [2u8; 8];
        upsert_unnamed_resident_attr(
            &mut rec,
            AttrType::ExtendedAttributeInformation,
            &val1,
            &crate::record_build::build_resident_ea_information_attribute,
        )
        .unwrap();
        upsert_unnamed_resident_attr(
            &mut rec,
            AttrType::ExtendedAttributeInformation,
            &val2,
            &crate::record_build::build_resident_ea_information_attribute,
        )
        .unwrap();

        let loc =
            crate::attr_io::find_attribute(&rec, AttrType::ExtendedAttributeInformation, None)
                .unwrap();
        let val_off = loc.resident_value_offset.unwrap() as usize;
        assert_eq!(
            &rec[loc.attr_offset + val_off..loc.attr_offset + val_off + 8],
            &val2
        );
    }

    // --- write_reparse_point_io / read_reparse_point_io / remove_reparse_point_io ---

    #[test]
    fn write_and_read_reparse_point_roundtrip() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "rp.txt").unwrap();
        let tag = 0xA000_000C_u32; // SYMLINK tag
        let data = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        write_reparse_point_io(&mut dev, "/rp.txt", tag, &data).unwrap();
        let rp = read_reparse_point_io(&mut dev, "/rp.txt").unwrap().unwrap();
        assert_eq!(rp.reparse_tag, tag);
        assert_eq!(rp.data, data);
    }

    #[test]
    fn read_reparse_point_absent_returns_none() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "norp.txt").unwrap();
        let result = read_reparse_point_io(&mut dev, "/norp.txt").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn remove_reparse_point_clears_attribute() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "rmrp.txt").unwrap();
        write_reparse_point_io(&mut dev, "/rmrp.txt", 0xA000_000C, &[1, 2, 3, 4]).unwrap();
        remove_reparse_point_io(&mut dev, "/rmrp.txt").unwrap();
        let result = read_reparse_point_io(&mut dev, "/rmrp.txt").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn write_reparse_point_twice_replaces() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "rp2.txt").unwrap();
        write_reparse_point_io(&mut dev, "/rp2.txt", 0xA000_000C, &[1, 2, 3, 4]).unwrap();
        write_reparse_point_io(&mut dev, "/rp2.txt", 0xA000_000C, &[0xAA, 0xBB]).unwrap();
        let rp = read_reparse_point_io(&mut dev, "/rp2.txt")
            .unwrap()
            .unwrap();
        assert_eq!(rp.data, vec![0xAA, 0xBB]);
    }

    #[test]
    fn remove_reparse_point_on_absent_file_fails() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "norprm.txt").unwrap();
        assert!(remove_reparse_point_io(&mut dev, "/norprm.txt").is_err());
    }

    // --- create_symlink_io ----------------------------------------------------

    #[test]
    fn create_symlink_io_creates_file_with_reparse_point() {
        let mut dev = fresh_vol();
        create_symlink_io(&mut dev, "/", "link.txt", "/target.txt", false).unwrap();
        let rp = read_reparse_point_io(&mut dev, "/link.txt")
            .unwrap()
            .unwrap();
        assert_eq!(rp.reparse_tag, crate::record_build::reparse_tag::SYMLINK);
    }

    /// Windows enumerates a directory from its `$I30` entries, so the
    /// link's entry carries the reparse bit and, in the word after the file
    /// attributes, the tag: tests/readlink_windows_oracle.rs measures both
    /// on Windows' own links (#1357).
    #[test]
    fn create_symlink_io_marks_the_directory_entry_as_a_reparse_point() {
        let mut dev = fresh_vol();
        create_symlink_io(&mut dev, "/", "link.txt", "/target.txt", false).unwrap();
        let upcase = crate::upcase::UpcaseTable::load_io(&mut dev).unwrap();
        let (_, root) = read_mft_record_io(&mut dev, 5).unwrap();
        let flags = index_io::index_root_flags(&root).unwrap();
        let (node, entry) = index_entry_io(&mut dev, 5, None, flags, "link.txt", &upcase)
            .unwrap()
            .unwrap();
        let key = entry.record_offset + 0x10;
        let word = |at: usize| u32::from_le_bytes(node[key + at..key + at + 4].try_into().unwrap());
        assert_ne!(word(0x38) & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        assert_eq!(word(0x3C), crate::record_build::reparse_tag::SYMLINK);
    }

    #[test]
    fn create_symlink_io_relative() {
        let mut dev = fresh_vol();
        create_symlink_io(&mut dev, "/", "rellink", "target", true).unwrap();
        let rp = read_reparse_point_io(&mut dev, "/rellink")
            .unwrap()
            .unwrap();
        assert_eq!(rp.reparse_tag, crate::record_build::reparse_tag::SYMLINK);
    }

    #[test]
    fn create_symlink_io_duplicate_fails() {
        let mut dev = fresh_vol();
        create_symlink_io(&mut dev, "/", "dup_link", "/t", false).unwrap();
        assert!(create_symlink_io(&mut dev, "/", "dup_link", "/t", false).is_err());
    }

    // --- read_attributes_io ---------------------------------------------------

    #[test]
    fn read_attributes_io_fresh_file_has_standard_attrs() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "attrs.txt").unwrap();
        let descs = read_attributes_io(&mut dev, "/attrs.txt").unwrap();
        let type_names: Vec<&str> = descs.iter().map(|d| d.type_name.as_str()).collect();
        assert!(
            type_names.contains(&"$STANDARD_INFORMATION"),
            "missing $STD_INFO"
        );
        assert!(type_names.contains(&"$FILE_NAME"), "missing $FILE_NAME");
        assert!(type_names.contains(&"$DATA"), "missing $DATA");
    }

    #[test]
    fn read_attributes_io_dir_has_index_root() {
        let mut dev = fresh_vol();
        mkdir_io(&mut dev, "/", "subdir").unwrap();
        let descs = read_attributes_io(&mut dev, "/subdir").unwrap();
        let type_names: Vec<&str> = descs.iter().map(|d| d.type_name.as_str()).collect();
        assert!(
            type_names.contains(&"$INDEX_ROOT"),
            "dir must have $INDEX_ROOT"
        );
    }

    #[test]
    fn read_attributes_io_returns_count_and_attr_ids() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "idcheck.txt").unwrap();
        let descs = read_attributes_io(&mut dev, "/idcheck.txt").unwrap();
        // Attribute IDs must be unique within a record.
        let ids: Vec<u16> = descs.iter().map(|d| d.attribute_id).collect();
        let mut sorted = ids.clone();
        // dedup() only removes *consecutive* duplicates, so sort first to
        // catch IDs that repeat out of record order.
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ids.len(), sorted.len(), "attribute IDs must be unique");
    }

    // --- path-based public wrappers ------------------------------------------
    //
    // The `*_io` variants above run against a sparse-file `ScratchVolume`. The
    // path-based public wrappers (`create_file`, `mkdir`, `write_at`, …) are
    // thin delegations that open a `PathIo` over a real file and forward to
    // the `_io` form. These tests exercise that delegation + `PathIo::open_rw`
    // against a freshly formatted temp-file image, then clean it up.

    /// A formatted NTFS image backed by a real temp file, deleted on drop.
    struct TmpImage {
        path: std::path::PathBuf,
    }

    impl TmpImage {
        fn new() -> Self {
            use std::io::Write as _;
            let path = std::path::PathBuf::from(crate::test_scratch::temp_image_path("ntfs_wrap"));

            const SIZE: u64 = 16 * 1024 * 1024;
            // Create the backing file at the right size.
            {
                let mut f = std::fs::File::create(&path)
                    .unwrap_or_else(|e| panic!("create temp image {}: {e}", path.display()));
                f.set_len(SIZE).expect("set_len");
                f.flush().expect("flush");
            }
            // Format it through the path-backed BlockIo.
            {
                let mut io = PathIo::open_rw(&path).expect("open_rw temp image");
                format_filesystem(
                    &mut io as &mut dyn BlockIo,
                    SIZE,
                    4096,
                    4096,
                    Some("PATHWR"),
                    Some(0x1234_5678),
                )
                .expect("format_filesystem temp image");
            }
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TmpImage {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn create_file_path_wrapper_creates_findable_file() {
        let img = TmpImage::new();
        let rec = create_file(img.path(), "/", "pathfile.txt").unwrap();
        assert!(rec >= 24, "user files start at record 24+");
        // Verify it landed in the root index.
        let mut io = PathIo::open_ro(img.path()).unwrap();
        let (_, root_rec) = crate::mft_io::read_mft_record_io(&mut io, 5).unwrap();
        assert!(
            crate::index_io::find_index_entry(&root_rec, "pathfile.txt", None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn mkdir_path_wrapper_creates_directory() {
        let img = TmpImage::new();
        let rec = mkdir(img.path(), "/", "pathdir").unwrap();
        assert!(rec >= 24);
        let mut io = PathIo::open_ro(img.path()).unwrap();
        let (_, root_rec) = crate::mft_io::read_mft_record_io(&mut io, 5).unwrap();
        assert!(
            crate::index_io::find_index_entry(&root_rec, "pathdir", None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn create_file_path_wrapper_duplicate_fails() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "dup.txt").unwrap();
        assert!(create_file(img.path(), "/", "dup.txt").is_err());
    }

    #[test]
    fn write_at_and_truncate_path_wrappers() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "data.txt").unwrap();
        // A fresh file's $DATA is resident; write_at/grow only operate on
        // non-resident $DATA, so promote first (this also exercises the
        // promote_resident_data_to_nonresident path wrapper).
        promote_resident_data_to_nonresident(img.path(), "/data.txt", &[0u8; 8192]).unwrap();
        let n = write_at(img.path(), "/data.txt", 0, b"hello").unwrap();
        assert_eq!(n, 5);
        let sz = truncate(img.path(), "/data.txt", 0).unwrap();
        assert_eq!(sz, 0);
    }

    #[test]
    fn rename_same_length_path_wrapper() {
        let img = TmpImage::new();
        // Create inside a subdir: rename patches the parent's resident
        // $INDEX_ROOT, which holds for a small subdir (the root dir uses
        // $INDEX_ALLOCATION and isn't supported by this MVP primitive).
        mkdir(img.path(), "/", "d").unwrap();
        create_file(img.path(), "/d", "aaa.txt").unwrap();
        rename_same_length(img.path(), "/d/aaa.txt", "bbb.txt").unwrap();
        // The renamed file must be resolvable; the old name must be gone.
        assert!(
            read_attributes(img.path(), "/d/bbb.txt").is_ok(),
            "renamed file must be resolvable"
        );
        assert!(read_attributes(img.path(), "/d/aaa.txt").is_err());
    }

    #[test]
    fn set_times_path_wrapper() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "t.txt").unwrap();
        let ts: u64 = 132_000_000_000_000;
        let times = FileTimes {
            creation: Some(ts),
            modification: Some(ts),
            mft_record_modification: Some(ts),
            access: Some(ts),
        };
        set_times(img.path(), "/t.txt", times).unwrap();
    }

    #[test]
    fn set_security_id_and_attributes_path_wrappers() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "s.txt").unwrap();
        set_security_id(img.path(), "/s.txt", 0x100).unwrap();
        // Add HIDDEN (0x02), remove nothing.
        let change = FileAttributesChange {
            add: 0x02,
            remove: 0,
        };
        set_file_attributes(img.path(), "/s.txt", change).unwrap();
    }

    #[test]
    fn write_and_list_eas_path_wrappers() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "ea.txt").unwrap();
        write_ea(img.path(), "/ea.txt", b"USER.attr", b"value", 0).unwrap();
        let eas = list_eas(img.path(), "/ea.txt").unwrap();
        assert!(eas
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(b"USER.attr")));
        remove_ea(img.path(), "/ea.txt", b"USER.attr").unwrap();
        let after = list_eas(img.path(), "/ea.txt").unwrap();
        assert!(!after
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(b"USER.attr")));
    }

    #[test]
    fn read_attributes_path_wrapper() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "ra.txt").unwrap();
        let descs = read_attributes(img.path(), "/ra.txt").unwrap();
        // A fresh file has at least $STANDARD_INFORMATION + $FILE_NAME + $DATA.
        assert!(descs.len() >= 3);
    }

    // --- named streams (ADS) -------------------------------------------------

    #[test]
    fn write_named_stream_resident_io_then_list() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();
        write_named_stream_resident_io(&mut dev, "/ads.txt", "meta", b"hello").unwrap();
        let names = list_named_streams_io(&mut dev, "/ads.txt").unwrap();
        assert_eq!(names, vec!["meta".to_string()]);
    }

    #[test]
    fn write_named_stream_resident_io_empty_name_fails() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();
        assert!(write_named_stream_resident_io(&mut dev, "/ads.txt", "", b"x").is_err());
    }

    #[test]
    fn write_named_stream_resident_io_replaces_existing() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();
        write_named_stream_resident_io(&mut dev, "/ads.txt", "s", b"first").unwrap();
        write_named_stream_resident_io(&mut dev, "/ads.txt", "s", b"second-longer").unwrap();
        // Still exactly one stream named "s" (replaced, not duplicated).
        let names = list_named_streams_io(&mut dev, "/ads.txt").unwrap();
        assert_eq!(names.iter().filter(|n| *n == "s").count(), 1);
    }

    #[test]
    fn directory_named_streams_overflow_into_an_attribute_list() {
        use crate::mft_io;
        use ntfs::NtfsReadSeek;
        use std::collections::BTreeMap;

        let size: u64 = 16 * 1024 * 1024;
        let mut dev = ScratchVolume::new("write-test", size);
        format_filesystem(&mut dev, size, 4096, 1024, None, Some(1)).unwrap();
        let rec = mkdir_io(&mut dev, "/", "d").unwrap();
        for name in ["a", "b"] {
            create_file_io(&mut dev, "/d", name).unwrap();
        }
        let (_, record) = read_mft_record_io(&mut dev, rec).unwrap();
        assert!(attr_io::find_attribute(&record, AttrType::AttributeList, None).is_none());

        let mut streams = BTreeMap::new();
        for i in 0..48 {
            let name = format!("s{i:02}");
            let value = vec![i as u8; 120];
            write_named_stream_io(&mut dev, "/d", &name, &value)
                .unwrap_or_else(|e| panic!("write /d:{name}: {e}"));
            streams.insert(name, value);
        }

        // Check both directions: each list entry names an attribute where
        // it lives, and every attribute except the list has one entry.
        let list = crate::read::read_attribute_value(&mut dev, rec, AttrType::AttributeList, None)
            .unwrap();
        let entries = crate::read::parse_attribute_list(&list).unwrap();
        let mut records: Vec<_> = entries.iter().map(|e| e.record_number).collect();
        records.sort_unstable();
        records.dedup();
        assert!(records.contains(&rec));
        assert!(records.len() > 1, "no stream left the base record");
        let mut held = 0;
        for number in records {
            let (_, record) = read_mft_record_io(&mut dev, number).unwrap();
            assert_ne!(mft_io::record_flags(&record) & mft_io::MFT_FLAG_IN_USE, 0);
            let owner =
                u64::from_le_bytes(record[0x20..0x28].try_into().unwrap()) & 0x0000_FFFF_FFFF_FFFF;
            assert_eq!(owner, if number == rec { 0 } else { rec });
            for loc in attr_io::iter_attributes(&record) {
                if loc.type_code == AttrType::AttributeList as u32 {
                    continue;
                }
                held += 1;
                let name = attr_io::decode_attr_name(&record, &loc);
                assert_eq!(
                    entries
                        .iter()
                        .filter(|e| {
                            e.record_number == number
                                && e.type_code == loc.type_code
                                && e.attribute_id == loc.attribute_id
                                && e.name.as_deref().unwrap_or("") == name
                        })
                        .count(),
                    1,
                    "attribute {:#x} {name:?} in record {number}",
                    loc.type_code
                );
                if loc.type_code == AttrType::IndexRoot as u32
                    || loc.type_code == AttrType::FileName as u32
                {
                    assert_eq!(number, rec, "a directory's index or name moved");
                }
            }
        }
        assert_eq!(held, entries.len());

        // Read every stream and directory entry through the independent
        // MIT/Apache-licensed ntfs crate, over a fresh view of the bytes.
        let mut reader = std::io::BufReader::new(std::fs::File::open(dev.path()).unwrap());
        let mut ntfs = ntfs::Ntfs::new(&mut reader).unwrap();
        ntfs.read_upcase_table(&mut reader).unwrap();
        let dir = ntfs.file(&mut reader, rec).unwrap();
        for (name, expected) in streams {
            let item = dir.data(&mut reader, &name).unwrap().unwrap();
            let attr = item.to_attribute().unwrap();
            let mut value = attr.value(&mut reader).unwrap();
            let mut actual = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let n = value.read(&mut reader, &mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                actual.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(actual, expected, "the ntfs crate reads /d:{name}");
        }
        let index = dir.directory_index(&mut reader).unwrap();
        let mut iter = index.entries();
        let mut names = Vec::new();
        while let Some(entry) = iter.next(&mut reader) {
            let entry = entry.unwrap();
            if let Some(key) = entry.key() {
                names.push(key.unwrap().name().to_string_lossy());
            }
        }
        names.sort();
        assert_eq!(names, ["a", "b"]);
        let report = crate::fsck::check_io(&mut dev).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn listed_directory_index_promotion_keeps_every_attribute_listed() {
        for (directory, stream_count) in [
            ("d".to_string(), 0),
            ("d".to_string(), 24),
            ("d".repeat(180), 0),
        ] {
            let directory_path = format!("/{directory}");
            let size: u64 = 16 * 1024 * 1024;
            let mut dev = ScratchVolume::new("write-test", size);
            format_filesystem(&mut dev, size, 4096, 1024, None, Some(1)).unwrap();
            let rec = mkdir_io(&mut dev, "/", &directory).unwrap();
            write_ea_io(&mut dev, &directory_path, b"USER.BIG", &[7; 800], 0).unwrap();
            for i in 0..stream_count {
                write_named_stream_io(
                    &mut dev,
                    &directory_path,
                    &format!("s{i:02}"),
                    &[i as u8; 120],
                )
                .unwrap();
            }
            let (_, before) = read_mft_record_io(&mut dev, rec).unwrap();
            assert!(attr_io::find_attribute(&before, AttrType::AttributeList, None).is_some());
            assert!(
                attr_io::find_attribute(&before, AttrType::IndexAllocation, Some("$I30")).is_none()
            );
            let mut expected = Vec::new();
            for i in 0..48 {
                let name = format!("entry-{i:03}");
                create_file_io(&mut dev, &directory_path, &name)
                    .unwrap_or_else(|e| panic!("{stream_count} streams, create {name}: {e}"));
                expected.push(name);
            }
            let list =
                crate::read::read_attribute_value(&mut dev, rec, AttrType::AttributeList, None)
                    .unwrap();
            let entries = crate::read::parse_attribute_list(&list).unwrap();
            if directory.len() > 1 {
                assert!(
                    entries.iter().any(|entry| {
                        entry.record_number != rec
                            && (entry.type_code == AttrType::IndexAllocation as u32
                                || entry.type_code == AttrType::Bitmap as u32)
                    }),
                    "the full base record must put an index attribute in an extension"
                );
            }
            for ty in [
                AttrType::IndexRoot,
                AttrType::IndexAllocation,
                AttrType::Bitmap,
            ] {
                assert_eq!(
                    entries.iter().filter(|e| e.type_code == ty as u32).count(),
                    1
                );
            }
            for entry in &entries {
                let (_, record) = read_mft_record_io(&mut dev, entry.record_number).unwrap();
                assert!(
                    attr_io::iter_attributes(&record).any(|loc| {
                        loc.type_code == entry.type_code
                            && loc.attribute_id == entry.attribute_id
                            && attr_io::decode_attr_name(&record, &loc)
                                == entry.name.as_deref().unwrap_or("")
                    }),
                    "list entry names a missing attribute: {entry:?}"
                );
            }
            let mut reader = std::io::BufReader::new(std::fs::File::open(dev.path()).unwrap());
            let mut ntfs = ntfs::Ntfs::new(&mut reader).unwrap();
            ntfs.read_upcase_table(&mut reader).unwrap();
            let dir = ntfs.file(&mut reader, rec).unwrap();
            let index = dir.directory_index(&mut reader).unwrap();
            let mut iter = index.entries();
            let mut actual = Vec::new();
            while let Some(entry) = iter.next(&mut reader) {
                if let Some(key) = entry.unwrap().key() {
                    actual.push(key.unwrap().name().to_string_lossy());
                }
            }
            actual.sort();
            assert_eq!(actual, expected, "independent ntfs directory listing");
            assert_eq!(
                list_eas_io(&mut dev, &directory_path).unwrap()[0].value,
                [7; 800]
            );
            for i in 0..stream_count {
                assert_eq!(
                    crate::read::read_attribute_value(
                        &mut dev,
                        rec,
                        AttrType::Data,
                        Some(&format!("s{i:02}"))
                    )
                    .unwrap(),
                    [i as u8; 120]
                );
            }
            let report = crate::fsck::check_io(&mut dev).unwrap();
            assert!(report.findings.is_empty(), "{:?}", report.findings);
        }
    }

    #[test]
    fn listed_directory_index_removal_folds_back_with_a_true_list() {
        for (directory, streams) in [
            ("d".to_string(), 0),
            ("d".to_string(), 130),
            ("d".repeat(180), 0),
        ] {
            let size: u64 = 16 * 1024 * 1024;
            let mut dev = ScratchVolume::new("write-test", size);
            format_filesystem(&mut dev, size, 4096, 1024, None, Some(1)).unwrap();
            let rec = mkdir_io(&mut dev, "/", &directory).unwrap();
            let directory_path = format!("/{directory}");
            write_ea_io(&mut dev, &directory_path, b"USER.BIG", &[7; 800], 0).unwrap();
            for i in 0..streams {
                write_named_stream_io(
                    &mut dev,
                    &directory_path,
                    &format!("s{i:03}"),
                    &[i as u8; 120],
                )
                .unwrap();
            }
            let mut expected = Vec::new();
            for i in 0..48 {
                let name = format!("entry-{i:03}");
                create_file_io(&mut dev, &directory_path, &name).unwrap();
                expected.push(name);
            }
            let ia = idx_block::load_for_directory_io(&mut dev, rec).unwrap();
            assert!(
                ia.allocated_block_vcns().len() > 1,
                "exercise a split index"
            );
            let index_clusters: u64 = ia.runs.iter().map(|r| r.length).sum();
            let bitmap = bitmap::locate_bitmap_io(&mut dev).unwrap();
            let free_before = bitmap::count_free_io(&mut dev, &bitmap).unwrap();
            let list =
                crate::read::read_attribute_value(&mut dev, rec, AttrType::AttributeList, None)
                    .unwrap();
            let initial = crate::read::parse_attribute_list(&list).unwrap();
            if directory.len() > 1 {
                assert!(initial
                    .iter()
                    .any(|e| e.record_number != rec && e.type_code == AttrType::Bitmap as u32));
            }
            let (_, before) = read_mft_record_io(&mut dev, rec).unwrap();
            let list_loc = attr_io::find_attribute(&before, AttrType::AttributeList, None).unwrap();
            assert_eq!(
                list_loc.is_resident,
                streams == 0 && directory.len() == 1,
                "streams={streams}, directory length={}",
                directory.len()
            );

            // Remove an interior separator first, then alternate the ends.
            let root =
                index_io::parse_index_root_node_of(&before, "$I30", index_io::NodeKeys::FileNames)
                    .unwrap();
            let separator =
                String::from_utf16(&index_io::node_entry_name(&root.entries[0]).unwrap()).unwrap();
            let at = expected.iter().position(|n| n == &separator).unwrap();
            let mut next = expected.remove(at);
            let mut saw_indx = false;
            let mut saw_resident_with_names = false;
            loop {
                unlink_io(&mut dev, &format!("{directory_path}/{next}")).unwrap();
                let list =
                    crate::read::read_attribute_value(&mut dev, rec, AttrType::AttributeList, None)
                        .unwrap();
                let entries = crate::read::parse_attribute_list(&list).unwrap();
                let mut numbers: Vec<_> = initial
                    .iter()
                    .chain(&entries)
                    .map(|e| e.record_number)
                    .collect();
                numbers.sort_unstable();
                numbers.dedup();
                let mut held = 0;
                for number in numbers {
                    let (_, record) = read_mft_record_io(&mut dev, number).unwrap();
                    if crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
                        assert!(!entries.iter().any(|e| e.record_number == number));
                        continue;
                    }
                    for loc in attr_io::iter_attributes(&record) {
                        if loc.type_code == AttrType::AttributeList as u32 {
                            continue;
                        }
                        held += 1;
                        let name = attr_io::decode_attr_name(&record, &loc);
                        assert_eq!(
                            entries
                                .iter()
                                .filter(|e| e.record_number == number
                                    && e.type_code == loc.type_code
                                    && e.attribute_id == loc.attribute_id
                                    && e.name.as_deref().unwrap_or("") == name)
                                .count(),
                            1
                        );
                    }
                }
                assert_eq!(held, entries.len(), "no stale list entry");
                let has_allocation = entries
                    .iter()
                    .any(|e| e.type_code == AttrType::IndexAllocation as u32);
                assert_eq!(
                    has_allocation,
                    entries
                        .iter()
                        .any(|e| e.type_code == AttrType::Bitmap as u32)
                );
                saw_indx |= has_allocation;
                saw_resident_with_names |= !has_allocation && !expected.is_empty();

                // The independent MIT/Apache ntfs reader grades each state.
                let mut reader = std::io::BufReader::new(std::fs::File::open(dev.path()).unwrap());
                let mut ntfs = ntfs::Ntfs::new(&mut reader).unwrap();
                ntfs.read_upcase_table(&mut reader).unwrap();
                let dir = ntfs.file(&mut reader, rec).unwrap();
                let index = dir.directory_index(&mut reader).unwrap();
                let mut iter = index.entries();
                let mut actual = Vec::new();
                while let Some(entry) = iter.next(&mut reader) {
                    if let Some(key) = entry.unwrap().key() {
                        actual.push(key.unwrap().name().to_string_lossy());
                    }
                }
                actual.sort();
                assert_eq!(actual, expected);
                let report = crate::fsck::check_io(&mut dev).unwrap();
                assert!(report.findings.is_empty(), "{:?}", report.findings);
                if expected.is_empty() {
                    assert!(
                        !has_allocation,
                        "the empty index must fold back into $INDEX_ROOT"
                    );
                    break;
                }
                let at = if expected.len() % 2 == 0 {
                    0
                } else {
                    expected.len() - 1
                };
                next = expected.remove(at);
            }
            assert!(saw_indx, "removals leave large indexes in INDX blocks");
            if directory.len() == 1 {
                assert!(saw_resident_with_names);
            }
            let free_after = bitmap::count_free_io(&mut dev, &bitmap).unwrap();
            assert!(
                free_after >= free_before + index_clusters,
                "INDX clusters are returned"
            );
            assert_eq!(
                list_eas_io(&mut dev, &directory_path).unwrap()[0].value,
                [7; 800]
            );
            for i in 0..streams {
                assert_eq!(
                    crate::read::read_attribute_value(
                        &mut dev,
                        rec,
                        AttrType::Data,
                        Some(&format!("s{i:03}"))
                    )
                    .unwrap(),
                    [i as u8; 120]
                );
            }
        }
    }

    #[test]
    fn listed_directory_root_growth_moves_streams_before_spilling() {
        for stream in [true, false] {
            let size: u64 = 16 * 1024 * 1024;
            let mut dev = ScratchVolume::new("write-test", size);
            format_filesystem(&mut dev, size, 4096, 1024, None, Some(1)).unwrap();
            let rec = mkdir_io(&mut dev, "/", "d").unwrap();
            write_ea_io(&mut dev, "/d", b"USER.BIG", &[7; 800], 0).unwrap();
            let (ty, attribute_name) = if stream {
                write_named_stream_io(&mut dev, "/d", "note", &[9; 300]).unwrap();
                (AttrType::Data, Some("note"))
            } else {
                remove_ea_io(&mut dev, "/d", b"USER.BIG").unwrap();
                write_ea_io(&mut dev, "/d", b"USER.SMALL", &[9; 300], 0).unwrap();
                (AttrType::ExtendedAttribute, None)
            };
            let (_, before) = read_mft_record_io(&mut dev, rec).unwrap();
            assert!(attr_io::find_attribute(&before, ty, attribute_name).is_some());
            let name = "x".repeat(160);
            create_file_io(&mut dev, "/d", &name).unwrap();
            let (_, after) = read_mft_record_io(&mut dev, rec).unwrap();
            assert!(attr_io::find_attribute(&after, ty, attribute_name).is_none());
            assert!(
                attr_io::find_attribute(&after, AttrType::IndexAllocation, Some("$I30")).is_none(),
                "moving the stream or EA makes room for the resident root"
            );
            if stream {
                assert_eq!(
                    crate::read::read_attribute_value(&mut dev, rec, AttrType::Data, Some("note"))
                        .unwrap(),
                    [9; 300]
                );
            } else {
                assert_eq!(list_eas_io(&mut dev, "/d").unwrap()[0].value, [9; 300]);
            }
            let report = crate::fsck::check_io(&mut dev).unwrap();
            assert!(report.findings.is_empty(), "{:?}", report.findings);
        }
    }

    #[test]
    fn write_named_stream_high_level_io_resident() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();
        // Small data stays resident via the high-level dispatcher.
        write_named_stream_io(&mut dev, "/ads.txt", "small", b"tiny").unwrap();
        let names = list_named_streams_io(&mut dev, "/ads.txt").unwrap();
        assert!(names.contains(&"small".to_string()));
    }

    #[test]
    fn named_stream_promotes_only_the_typed_capacity_outcome() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();

        write_named_stream_io(&mut dev, "/ads.txt", "big", &[0xA5; 16_384]).unwrap();

        let rec = resolve_path_to_record_number_io(&mut dev, "/ads.txt").unwrap();
        let (_, record) = read_mft_record_io(&mut dev, rec).unwrap();
        let stream = attr_io::find_attribute(&record, AttrType::Data, Some("big")).unwrap();
        assert!(!stream.is_resident, "capacity must trigger promotion");
    }

    #[test]
    fn file_contents_promotes_only_the_typed_capacity_outcome() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "file.txt").unwrap();

        assert_eq!(
            write_file_contents_io(&mut dev, "/file.txt", &[0x5A; 16_384]).unwrap(),
            16_384
        );

        let rec = resolve_path_to_record_number_io(&mut dev, "/file.txt").unwrap();
        let (_, record) = read_mft_record_io(&mut dev, rec).unwrap();
        let data = attr_io::find_attribute(&record, AttrType::Data, None).unwrap();
        assert!(!data.is_resident, "capacity must trigger promotion");
    }

    #[test]
    fn named_stream_does_not_promote_an_unrelated_error_with_capacity_words() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "ads.txt").unwrap();
        let mut failing = RejectsWritesWithPromotionWords::new(dev);

        let error = write_named_stream_io(&mut failing, "/ads.txt", "small", b"tiny")
            .expect_err("the injected record write must propagate");

        assert!(error.contains("injected non-resident capacity transport failure"));
        assert_eq!(
            failing.writes_attempted, 1,
            "an ordinary error must not enter delete/allocate/promote"
        );
    }

    #[test]
    fn file_contents_does_not_promote_an_unrelated_error_with_capacity_words() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "file.txt").unwrap();
        let mut failing = RejectsWritesWithPromotionWords::new(dev);

        let error = write_file_contents_io(&mut failing, "/file.txt", b"tiny")
            .expect_err("the injected record write must propagate");

        assert!(error.contains("injected non-resident capacity transport failure"));
        assert_eq!(
            failing.writes_attempted, 1,
            "an ordinary error must not allocate/promote"
        );
    }

    #[test]
    fn list_named_streams_io_empty_when_no_ads() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "plain.txt").unwrap();
        let names = list_named_streams_io(&mut dev, "/plain.txt").unwrap();
        assert!(names.is_empty(), "fresh file has no ADS, got {names:?}");
    }

    #[test]
    fn list_named_streams_io_multiple() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "multi.txt").unwrap();
        write_named_stream_resident_io(&mut dev, "/multi.txt", "a", b"1").unwrap();
        write_named_stream_resident_io(&mut dev, "/multi.txt", "b", b"2").unwrap();
        let mut names = list_named_streams_io(&mut dev, "/multi.txt").unwrap();
        names.sort();
        assert_eq!(names, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn delete_named_stream_io_removes_stream() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "del.txt").unwrap();
        write_named_stream_resident_io(&mut dev, "/del.txt", "gone", b"data").unwrap();
        delete_named_stream_io(&mut dev, "/del.txt", "gone").unwrap();
        let names = list_named_streams_io(&mut dev, "/del.txt").unwrap();
        assert!(!names.contains(&"gone".to_string()));
    }

    #[test]
    fn delete_named_stream_io_absent_fails() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "del.txt").unwrap();
        assert!(delete_named_stream_io(&mut dev, "/del.txt", "nope").is_err());
    }

    #[test]
    fn delete_named_stream_io_empty_name_fails() {
        let mut dev = fresh_vol();
        create_file_io(&mut dev, "/", "del.txt").unwrap();
        assert!(delete_named_stream_io(&mut dev, "/del.txt", "").is_err());
    }

    #[test]
    fn named_stream_path_wrappers_roundtrip() {
        let img = TmpImage::new();
        create_file(img.path(), "/", "ads.txt").unwrap();
        write_named_stream(img.path(), "/ads.txt", "tag", b"value").unwrap();
        let names = list_named_streams(img.path(), "/ads.txt").unwrap();
        assert!(names.contains(&"tag".to_string()));
        delete_named_stream(img.path(), "/ads.txt", "tag").unwrap();
        let after = list_named_streams(img.path(), "/ads.txt").unwrap();
        assert!(!after.contains(&"tag".to_string()));
    }

    // --- move_to_io: a name moved into another directory (#600) -------------

    mod move_to {
        use super::*;
        use ntfs::structured_values::NtfsFileName;
        use ntfs::{Ntfs, NtfsAttributeType, NtfsReadSeek};
        use std::fs::File;
        use std::io::BufReader;

        /// The names directory `dir` indexes, read by the independent `ntfs`
        /// crate over a fresh view of the bytes.
        fn indexed_names(dev: &ScratchVolume, dir: u64) -> Vec<String> {
            let mut reader = BufReader::new(File::open(dev.path()).unwrap());
            let mut fs = Ntfs::new(&mut reader).unwrap();
            fs.read_upcase_table(&mut reader).unwrap();
            let file = fs.file(&mut reader, dir).unwrap();
            let index = file.directory_index(&mut reader).unwrap();
            let mut entries = index.entries();
            let mut names = Vec::new();
            while let Some(entry) = entries.next(&mut reader) {
                let key = entry.unwrap().key().unwrap().unwrap();
                names.push(key.name().to_string_lossy());
            }
            names
        }

        /// Every `$FILE_NAME` record `rec` holds, as (parent record, name,
        /// namespace), read by the `ntfs` crate.
        fn own_names(dev: &ScratchVolume, rec: u64) -> Vec<(u64, String, u8)> {
            let mut reader = BufReader::new(File::open(dev.path()).unwrap());
            let mut fs = Ntfs::new(&mut reader).unwrap();
            fs.read_upcase_table(&mut reader).unwrap();
            let file = fs.file(&mut reader, rec).unwrap();
            let mut attrs = file.attributes();
            let mut out = Vec::new();
            while let Some(item) = attrs.next(&mut reader) {
                let item = item.unwrap();
                let attr = item.to_attribute().unwrap();
                if attr.ty().unwrap() == NtfsAttributeType::FileName {
                    let name = attr
                        .structured_value::<_, NtfsFileName>(&mut reader)
                        .unwrap();
                    out.push((
                        name.parent_directory_reference().file_record_number(),
                        name.name().to_string_lossy(),
                        name.namespace() as u8,
                    ));
                }
            }
            out.sort();
            out
        }

        /// The unnamed stream of `rec`, read by the `ntfs` crate.
        fn contents(dev: &ScratchVolume, rec: u64) -> Vec<u8> {
            let mut reader = BufReader::new(File::open(dev.path()).unwrap());
            let mut fs = Ntfs::new(&mut reader).unwrap();
            fs.read_upcase_table(&mut reader).unwrap();
            let file = fs.file(&mut reader, rec).unwrap();
            let item = file.data(&mut reader, "").unwrap().unwrap();
            let attr = item.to_attribute().unwrap();
            let mut value = attr.value(&mut reader).unwrap();
            let mut out = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let n = value.read(&mut reader, &mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            out
        }

        /// The namespace a rename gives a name: WIN32_AND_DOS for one that
        /// fits 8.3, so it is its own DOS name, and POSIX for one that does
        /// not. A move gives the moved name the same. A hard link's name is
        /// POSIX whatever it is; see `link_io`.
        const FITS_8_3: u8 = 3;
        const LONG: u8 = 0;

        fn link_count(dev: &mut ScratchVolume, rec: u64) -> u16 {
            crate::read::read_stat(dev, rec).unwrap().link_count
        }

        fn assert_clean(dev: &mut ScratchVolume) {
            let report = crate::fsck::check_io(dev).unwrap();
            assert!(report.findings.is_empty(), "{:?}", report.findings);
        }

        /// `/a/f`, holding `body`, with `/a` and `/b` beside it.
        fn two_directories(body: &[u8]) -> (ScratchVolume, u64, u64, u64) {
            let mut dev = fresh_vol();
            let a = mkdir_io(&mut dev, "/", "a").unwrap();
            let b = mkdir_io(&mut dev, "/", "b").unwrap();
            let f = create_file_io(&mut dev, "/a", "f").unwrap();
            write_file_contents_io(&mut dev, "/a/f", body).unwrap();
            assert_clean(&mut dev);
            (dev, a, b, f)
        }

        #[test]
        fn a_file_moves_into_another_directory_under_a_new_name() {
            let body = b"moved across directories".repeat(400);
            let (mut dev, a, b, f) = two_directories(&body);
            move_to_io(&mut dev, "/a/f", "/b", "g").unwrap();

            assert_eq!(
                resolve_path_to_record_number_io(&mut dev, "/b/g").unwrap(),
                f
            );
            let gone = resolve_path_to_record_number_io(&mut dev, "/a/f").unwrap_err();
            assert_eq!(gone.kind(), crate::error::Kind::NotFound, "{gone}");
            assert!(!indexed_names(&dev, a).contains(&"f".to_string()));
            assert_eq!(indexed_names(&dev, b), ["g"]);
            assert_eq!(own_names(&dev, f), [(b, "g".to_string(), FITS_8_3)]);
            assert_eq!(link_count(&mut dev, f), 1);
            assert_eq!(contents(&dev, f), body);
            assert_clean(&mut dev);
        }

        #[test]
        fn a_file_keeps_its_name_when_it_moves_to_the_root() {
            let (mut dev, a, _, f) = two_directories(b"to the root");
            move_to_io(&mut dev, "/a/f", "/", "f").unwrap();

            assert_eq!(resolve_path_to_record_number_io(&mut dev, "/f").unwrap(), f);
            assert!(indexed_names(&dev, a).is_empty());
            assert!(indexed_names(&dev, 5).contains(&"f".to_string()));
            assert_eq!(own_names(&dev, f), [(5, "f".to_string(), FITS_8_3)]);
            assert_eq!(link_count(&mut dev, f), 1);
            assert_clean(&mut dev);
        }

        /// Into and out of a directory big enough to hold its index in INDX
        /// blocks, the shape every busy directory has.
        #[test]
        fn a_file_moves_into_and_out_of_a_directory_with_index_blocks() {
            let mut dev = fresh_vol();
            let big = mkdir_io(&mut dev, "/", "big").unwrap();
            for i in 0..80 {
                create_file_io(&mut dev, "/big", &format!("file-{i:03}.txt")).unwrap();
            }
            let (_, record) = read_mft_record_io(&mut dev, big).unwrap();
            let flags = index_io::index_root_flags(&record).unwrap();
            assert_ne!(
                flags & index_io::IH_FLAG_HAS_SUBNODES,
                0,
                "the fixture has INDX blocks"
            );
            let out = resolve_path_to_record_number_io(&mut dev, "/big/file-040.txt").unwrap();
            let into = create_file_io(&mut dev, "/", "incoming.txt").unwrap();

            move_to_io(&mut dev, "/big/file-040.txt", "/", "outgoing.txt").unwrap();
            move_to_io(&mut dev, "/incoming.txt", "/big", "file-040.txt").unwrap();

            assert_eq!(
                resolve_path_to_record_number_io(&mut dev, "/outgoing.txt").unwrap(),
                out
            );
            assert_eq!(
                resolve_path_to_record_number_io(&mut dev, "/big/file-040.txt").unwrap(),
                into
            );
            let names = indexed_names(&dev, big);
            assert_eq!(names.len(), 80);
            assert_eq!(names.iter().filter(|n| *n == "file-040.txt").count(), 1);
            assert!(!indexed_names(&dev, 5).contains(&"incoming.txt".to_string()));
            assert_eq!(
                own_names(&dev, out),
                [(5, "outgoing.txt".to_string(), FITS_8_3)]
            );
            assert_eq!(
                own_names(&dev, into),
                [(big, "file-040.txt".to_string(), FITS_8_3)]
            );
            assert_clean(&mut dev);
        }

        /// One name of a file with two moves; the other stays, and the
        /// count still says two.
        #[test]
        fn one_name_of_a_hard_linked_file_moves_and_the_other_stays() {
            let (mut dev, a, b, f) = two_directories(b"linked");
            let c = mkdir_io(&mut dev, "/", "c").unwrap();
            link_io(&mut dev, "/a/f", "/c", "h").unwrap();
            move_to_io(&mut dev, "/a/f", "/b", "f").unwrap();

            assert!(indexed_names(&dev, a).is_empty());
            assert_eq!(indexed_names(&dev, b), ["f"]);
            assert_eq!(indexed_names(&dev, c), ["h"]);
            assert_eq!(
                own_names(&dev, f),
                [(b, "f".to_string(), FITS_8_3), (c, "h".to_string(), LONG)]
            );
            assert_eq!(link_count(&mut dev, f), 2);
            assert_clean(&mut dev);
        }

        /// A name in the same directory is the rename it always was.
        #[test]
        fn a_move_within_one_directory_is_a_rename() {
            let (mut dev, a, _, f) = two_directories(b"same directory");
            move_to_io(&mut dev, "/a/f", "/a", "longer-name").unwrap();
            assert_eq!(indexed_names(&dev, a), ["longer-name"]);
            assert_eq!(own_names(&dev, f), [(a, "longer-name".to_string(), LONG)]);
            assert_clean(&mut dev);
        }

        /// A name onto another of the same file's names changes nothing, as
        /// rename(2) does.
        #[test]
        fn a_move_onto_another_name_of_the_same_file_changes_nothing() {
            let (mut dev, _, _, _) = two_directories(b"same file");
            link_io(&mut dev, "/a/f", "/b", "f").unwrap();
            let before = dev.snapshot();
            move_to_io(&mut dev, "/a/f", "/b", "F").unwrap();
            assert!(dev.matches(&before), "the volume changed");
        }

        /// Each refusal is made before anything is written.
        #[test]
        fn a_refused_move_writes_nothing() {
            let (mut dev, _, _, _) = two_directories(b"refused");
            mkdir_io(&mut dev, "/a", "d").unwrap();
            create_file_io(&mut dev, "/b", "taken").unwrap();
            let before = dev.snapshot();
            for (old, parent, name, kind) in [
                ("/a/f", "/b", "TAKEN", crate::error::Kind::Exists),
                ("/a/missing", "/b", "g", crate::error::Kind::NotFound),
                ("/a/f", "/nowhere", "g", crate::error::Kind::NotFound),
                ("/a/f", "/a/f", "g", crate::error::Kind::NotDirectory),
                ("/a/f", "/b", "bad:name", crate::error::Kind::Invalid),
                ("/a/d", "/a/d", "d", crate::error::Kind::Invalid),
                ("/$MFT", "/b", "m", crate::error::Kind::Refused),
                ("/a/f", "/$Extend", "g", crate::error::Kind::Refused),
            ] {
                let err = move_to_io(&mut dev, old, parent, name).unwrap_err();
                assert_eq!(err.kind(), kind, "{old} -> {parent}/{name}: {err}");
                assert!(dev.matches(&before), "{old} -> {parent}/{name} wrote");
            }
        }
    }
}

#[cfg(test)]
mod basename_validation_tests {
    use super::validate_basename;

    /// `..` is the case a hand-written check misses, and the one that
    /// matters: it is two UTF-16 units, so a same-length rename of any
    /// two-character name to `".."` satisfies the length rule.
    ///
    /// `rename_same_length_io` tested only for a separator and
    /// emptiness while four sibling call sites tested all four
    /// conditions — and that path is public through
    /// `facade::rename_same_length` and through the C ABI as
    /// `fs_ntfs_rename_same_length`, with no guard downstream.
    #[test]
    fn dot_dot_is_rejected() {
        assert!(validate_basename("..").is_err(), "`..` is not a basename");
        assert!(validate_basename(".").is_err(), "`.` is not a basename");
    }

    #[test]
    fn empty_and_separators_are_rejected() {
        assert!(validate_basename("").is_err());
        assert!(validate_basename("a/b").is_err());
        assert!(validate_basename("/").is_err());
    }

    /// Names that merely contain dots are fine — only the two special
    /// components are not, and only at the END does a dot matter.
    #[test]
    fn ordinary_names_pass() {
        for ok in ["a", "ab", "..a", "a.b", "file.txt", "a b", " lead"] {
            assert!(validate_basename(ok).is_ok(), "{ok:?} is a legal file name");
        }
    }

    /// THE WIN32 RESERVED SET. NTFS stores these bytes happily; Windows
    /// cannot address the result. `a:b` is read by every Win32 path API
    /// as the stream `b` of the file `a`, so the entry lists in Explorer
    /// and then cannot be opened, renamed, copied or deleted (#151).
    #[test]
    fn names_windows_cannot_address_are_rejected() {
        for bad in [
            "a:b",
            "C:\\Windows",
            "what?",
            "star*",
            "quote\"",
            "less<",
            "greater>",
            "pipe|",
            "ctrl\u{1}",
        ] {
            assert!(
                validate_basename(bad).is_err(),
                "{bad:?} contains a character Windows reserves"
            );
        }
    }

    /// A CONTRACT CHANGE, RECORDED. `a..` and `...` used to be asserted
    /// legal, and they are legal NTFS names -- but Windows strips a
    /// trailing period or space when it parses a path, so a file called
    /// `a..` can only ever be opened as `a`. The name is on the volume
    /// and unreachable by it, which is the same failure as the reserved
    /// characters above and is why #151 asks for both.
    ///
    /// A LEADING dot or space is untouched and stays legal, which is
    /// what `..a` and `" lead"` above check.
    #[test]
    fn a_trailing_dot_or_space_is_rejected() {
        for bad in ["a..", "...", "report.", "trailing "] {
            assert!(
                validate_basename(bad).is_err(),
                "{bad:?} ends in something Windows strips, so it could not be opened by name"
            );
        }
    }
}

#[cfg(test)]
mod extend_decoy_tests {
    use super::*;

    // #1509: each write that keeps an `$Extend` view index reaches it, not
    // the regular root file `$EXTEND` beside it.

    #[test]
    fn create_charges_quota_beside_a_regular_file_named_extend() {
        // A root charged to an owner sends a create in it to `$Quota`'s
        // `$Q` for that owner's entry, which the format writes (0x100).
        let mut dev = crate::test_extend_decoy::volume();
        let root = u64::from(crate::mkfs::rec::ROOT);
        update_mft_record_io(&mut dev, root, |record| {
            let loc = attr_io::find_attribute(record, AttrType::StandardInformation, None)
                .expect("root $STANDARD_INFORMATION");
            let start = attr_io::resident_value_start(&loc).expect("resident");
            record[start + SI_OWNER_ID..start + SI_OWNER_ID + 4]
                .copy_from_slice(&0x100u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        let (_, record) = read_mft_record_io(&mut dev, root).unwrap();
        assert_eq!(
            quota_charge_of(&record).map(|(owner, _)| owner),
            Some(0x100)
        );
        create_file_io(&mut dev, "/", "f.txt").unwrap();
    }

    #[test]
    fn reparse_point_reaches_extend_beside_a_regular_file_named_extend() {
        let mut dev = crate::test_extend_decoy::fresh();
        create_file_io(&mut dev, "/", "f.txt").unwrap();
        crate::test_extend_decoy::plant(&mut dev);
        write_reparse_point_io(&mut dev, "/f.txt", 0xA000_000C, &[1, 2, 3, 4]).unwrap();
        remove_reparse_point_io(&mut dev, "/f.txt").unwrap();
    }

    #[test]
    fn object_id_reaches_extend_beside_a_regular_file_named_extend() {
        let mut dev = crate::test_extend_decoy::fresh();
        create_file_io(&mut dev, "/", "f.txt").unwrap();
        crate::test_extend_decoy::plant(&mut dev);
        write_object_id_io(&mut dev, "/f.txt", &[7; 16]).unwrap();
        remove_object_id_io(&mut dev, "/f.txt").unwrap();
    }
}
