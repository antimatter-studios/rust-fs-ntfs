//! Versioned, checksummed WSL metadata manifests (#603, ACCESS-11).
//!
//! A manifest snapshots supported WSL metadata (`$LXUID`, `$LXGID`,
//! `$LXMOD` and, for devices, `$LXDEV`) on regular files, directories and
//! reparse points, bound to the volume serial number and to the identity of
//! each object: its sequence-bearing MFT file reference, its creation time
//! and, for a WSL special file, the reparse tag that names its kind. Restore
//! matches that identity, never a pathname, and writes only fields that are
//! missing, leaving deliberate updates, unrelated EAs, reparse tags and
//! native security descriptors as they are. Prune drops entries whose record
//! is deleted or reused, so a restored manifest never applies a stale entry
//! to a new object. Nothing restores automatically on mount.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::block_io::{BlockIo, PathIo};
use crate::error::Error;
use crate::unix_metadata::{SpecialKind, UnixMetadata};

/// The manifest format version this module writes and reads.
pub const MANIFEST_VERSION: u32 = 1;

const MAGIC: &[u8; 8] = b"NTFSMETA";
const PREFIX: usize = 8 + 4 + 4 + 8 + 8;
const CHECKSUM_LEN: usize = 32;
const MASK_UID: u8 = 0x01;
const MASK_GID: u8 = 0x02;
const MASK_MODE: u8 = 0x04;
const MASK_SPECIAL: u8 = 0x08;
const MASK_DEVICE: u8 = 0x10;
const MASK_ALL: u8 = MASK_UID | MASK_GID | MASK_MODE | MASK_SPECIAL | MASK_DEVICE;

fn kind_code(kind: SpecialKind) -> u8 {
    match kind {
        SpecialKind::Fifo => 0,
        SpecialKind::Socket => 1,
        SpecialKind::CharacterDevice => 2,
        SpecialKind::BlockDevice => 3,
    }
}

fn kind_from_code(code: u8) -> Option<SpecialKind> {
    match code {
        0 => Some(SpecialKind::Fifo),
        1 => Some(SpecialKind::Socket),
        2 => Some(SpecialKind::CharacterDevice),
        3 => Some(SpecialKind::BlockDevice),
        _ => None,
    }
}

fn find_lxdev(eas: &[crate::ea_io::Ea]) -> Result<Option<(u32, u32)>, Error> {
    match eas
        .iter()
        .find(|ea| ea.name.eq_ignore_ascii_case(crate::unix_metadata::LXDEV))
    {
        Some(ea) => crate::unix_metadata::decode_lxdev(&ea.value).map(Some),
        None => Ok(None),
    }
}

/// A snapshot of one object's supported WSL metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Full sequence-bearing MFT file reference: record number in the low 48
    /// bits, sequence number in the high 16.
    pub file_reference: u64,
    /// The object's creation time from `$STANDARD_INFORMATION`.
    pub creation_time: u64,
    /// The owned fields; unset fields were absent at snapshot time.
    pub metadata: UnixMetadata,
    /// The WSL special-file kind whose reparse tag the object carried, if any.
    pub special_kind: Option<SpecialKind>,
    /// The object's `$LXDEV` device number, for a character or block device.
    pub device: Option<(u32, u32)>,
}

/// A versioned manifest bound to one volume serial number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub volume_serial: u64,
    /// Entries sorted by `file_reference`, at most one per object.
    pub entries: Vec<ManifestEntry>,
}

/// What a restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Records whose missing fields were written.
    pub restored: Vec<u64>,
    /// Records that already carried every field the manifest held.
    pub already_present: Vec<u64>,
}

/// What a prune removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_deleted: Vec<u64>,
    pub pruned_reused: Vec<u64>,
    pub kept: Vec<u64>,
}

fn record_number(file_reference: u64) -> u64 {
    file_reference & 0xFFFF_FFFF_FFFF
}

fn sequence_number(file_reference: u64) -> u16 {
    (file_reference >> 48) as u16
}

fn volume_serial<T: BlockIo + ?Sized>(io: &mut T) -> Result<u64, Error> {
    Ok(crate::read::read_volume_info(io)?.serial_number)
}

/// Snapshot every supported object under `root`.
///
/// Entries are the regular files and directories under `root` that carry at
/// least one of `$LXUID`, `$LXGID` or `$LXMOD`. A reparse point (symbolic
/// link, FIFO, socket or device) is left out: its mode belongs with its
/// reparse tag, which this manifest does not restore yet.
pub fn snapshot(image: &Path, root: &str) -> Result<Manifest, Error> {
    let mut io = PathIo::open_ro(image)?;
    let serial = volume_serial(&mut io)?;
    let mut entries = BTreeMap::new();
    let mut seen_dirs = HashSet::new();
    let root_rec = crate::read::resolve_path(&mut io, root)?;
    seen_dirs.insert(root_rec);
    walk(
        &mut io,
        root.trim_end_matches('/'),
        root_rec,
        &mut seen_dirs,
        &mut entries,
    )?;
    Ok(Manifest {
        volume_serial: serial,
        entries: entries.into_values().collect(),
    })
}

fn walk<T: BlockIo + ?Sized>(
    io: &mut T,
    base: &str,
    dir_rec: u64,
    seen_dirs: &mut HashSet<u64>,
    out: &mut BTreeMap<u64, ManifestEntry>,
) -> Result<(), Error> {
    for entry in crate::read::read_dir_entries(io, dir_rec)?
        .into_iter()
        .filter(crate::read::listed_to_hosts)
    {
        let path = format!("{base}/{}", entry.name);
        let rec = crate::read::resolve_path(io, &path)?;
        let (_, record) = crate::mft_io::read_mft_record_io(io, rec)?;
        if crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
            return Err(Error::refused(format!(
                "metadata manifest snapshot: the directory entry {path} names a free record"
            )));
        }
        let is_dir = crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
        let tag = crate::write::read_reparse_tag_record_io(io, rec)?;
        let eas = crate::write::list_eas_record_io(io, rec)?;
        let metadata = crate::unix_metadata::from_eas(&eas)?;
        let (metadata, special_kind, device) = match tag {
            Some(tag) => match SpecialKind::from_reparse_tag(tag) {
                Some(kind) => {
                    let mode = metadata
                        .mode
                        .map(|mode| crate::unix_metadata::checked_special_mode(mode, kind))
                        .transpose()?;
                    let device = if kind.has_device() {
                        find_lxdev(&eas)?
                    } else {
                        None
                    };
                    (UnixMetadata { mode, ..metadata }, Some(kind), device)
                }
                None => (
                    UnixMetadata {
                        uid: metadata.uid,
                        gid: metadata.gid,
                        mode: None,
                    },
                    None,
                    None,
                ),
            },
            None => (metadata, None, None),
        };
        if !metadata.is_empty() || device.is_some() {
            let stat = crate::read::read_stat(io, rec)?;
            let file_reference = crate::record_build::encode_file_reference(
                rec,
                crate::mft_io::record_sequence(&record),
            );
            out.insert(
                file_reference,
                ManifestEntry {
                    file_reference,
                    creation_time: stat.created_nt,
                    metadata,
                    special_kind,
                    device,
                },
            );
        }
        if is_dir && tag.is_none() && seen_dirs.insert(rec) {
            walk(io, &path, rec, seen_dirs, out)?;
        }
    }
    Ok(())
}

/// Serialize a manifest as versioned, checksummed bytes.
pub fn encode(manifest: &Manifest) -> Result<Vec<u8>, Error> {
    use sha2::{Digest, Sha256};
    let count = u32::try_from(manifest.entries.len())
        .map_err(|_| Error::invalid("metadata manifest has too many entries"))?;
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // file length, below
    out.extend_from_slice(&manifest.volume_serial.to_le_bytes());
    let mut previous = None;
    for entry in &manifest.entries {
        if previous.is_some_and(|p| p >= entry.file_reference) {
            return Err(Error::invalid(
                "metadata manifest entries must be ordered by unique file reference",
            ));
        }
        previous = Some(entry.file_reference);
        let mut mask = 0u8;
        if entry.metadata.uid.is_some() {
            mask |= MASK_UID;
        }
        if entry.metadata.gid.is_some() {
            mask |= MASK_GID;
        }
        if entry.metadata.mode.is_some() {
            mask |= MASK_MODE;
        }
        if entry.special_kind.is_some() {
            mask |= MASK_SPECIAL;
        }
        if entry.device.is_some() {
            if !entry.special_kind.is_some_and(|kind| kind.has_device()) {
                return Err(Error::invalid(
                    "metadata manifest entry carries a device number without a character or block device kind",
                ));
            }
            mask |= MASK_DEVICE;
        }
        if mask == 0 {
            return Err(Error::invalid(
                "metadata manifest entry holds no owner, group, mode, kind or device number",
            ));
        }
        if let (Some(kind), Some(mode)) = (entry.special_kind, entry.metadata.mode) {
            crate::unix_metadata::checked_special_mode(mode, kind)?;
        }
        out.extend_from_slice(&entry.file_reference.to_le_bytes());
        out.extend_from_slice(&entry.creation_time.to_le_bytes());
        out.push(mask);
        for value in [entry.metadata.uid, entry.metadata.gid, entry.metadata.mode]
            .into_iter()
            .flatten()
        {
            out.extend_from_slice(&value.to_le_bytes());
        }
        if let Some(kind) = entry.special_kind {
            out.push(kind_code(kind));
        }
        if let Some((major, minor)) = entry.device {
            out.extend_from_slice(&major.to_le_bytes());
            out.extend_from_slice(&minor.to_le_bytes());
        }
    }
    let length = (out.len() + CHECKSUM_LEN) as u64;
    out[16..24].copy_from_slice(&length.to_le_bytes());
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let slice = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }
}

/// Parse a versioned, checksummed manifest, refusing any damage.
pub fn decode(bytes: &[u8]) -> Result<Manifest, Error> {
    use sha2::{Digest, Sha256};
    if bytes.len() < MAGIC.len() || &bytes[..8] != MAGIC {
        return Err(Error::invalid("not a metadata manifest"));
    }
    let mut r = Reader { bytes, at: 8 };
    let malformed = || Error::invalid("metadata manifest is malformed");
    let version = r.u32().ok_or_else(malformed)?;
    if version != MANIFEST_VERSION {
        return Err(Error::invalid(format!(
            "metadata manifest version {version} is not supported (this reader knows version {MANIFEST_VERSION})"
        )));
    }
    let count = r.u32().ok_or_else(malformed)?;
    let length = r.u64().ok_or_else(malformed)?;
    let expected = usize::try_from(length)
        .map_err(|_| Error::invalid("metadata manifest length does not fit memory"))?;
    if expected < PREFIX + CHECKSUM_LEN {
        return Err(Error::invalid(
            "metadata manifest length is shorter than its header",
        ));
    }
    if bytes.len() < expected {
        return Err(Error::invalid(format!(
            "metadata manifest truncated: {} bytes of {expected}",
            bytes.len()
        )));
    }
    if bytes.len() > expected {
        return Err(Error::invalid(format!(
            "metadata manifest has trailing bytes: {} bytes, {expected} expected",
            bytes.len()
        )));
    }
    let (body, sum) = bytes.split_at(expected - CHECKSUM_LEN);
    if Sha256::digest(body).as_slice() != sum {
        return Err(Error::invalid(
            "metadata manifest checksum does not match its contents",
        ));
    }
    let serial = r.u64().ok_or_else(malformed)?;
    let mut entries = Vec::with_capacity(count as usize);
    let mut previous = None;
    for _ in 0..count {
        let file_reference = r.u64().ok_or_else(malformed)?;
        if previous.is_some_and(|p| p >= file_reference) {
            return Err(Error::invalid(
                "metadata manifest entries are not ordered by unique file reference",
            ));
        }
        previous = Some(file_reference);
        let creation_time = r.u64().ok_or_else(malformed)?;
        let mask = r.u8().ok_or_else(malformed)?;
        if mask == 0 || mask & !MASK_ALL != 0 {
            return Err(Error::invalid(
                "metadata manifest entry has an unknown or empty field mask",
            ));
        }
        if mask & !MASK_SPECIAL == 0 {
            return Err(Error::invalid(
                "metadata manifest entry names a kind but holds no metadata",
            ));
        }
        let uid = if mask & MASK_UID != 0 {
            Some(r.u32().ok_or_else(malformed)?)
        } else {
            None
        };
        let gid = if mask & MASK_GID != 0 {
            Some(r.u32().ok_or_else(malformed)?)
        } else {
            None
        };
        let mode = if mask & MASK_MODE != 0 {
            Some(r.u32().ok_or_else(malformed)?)
        } else {
            None
        };
        let special_kind = if mask & MASK_SPECIAL != 0 {
            let code = r.u8().ok_or_else(malformed)?;
            Some(kind_from_code(code).ok_or_else(|| {
                Error::invalid(format!(
                    "metadata manifest entry has unknown kind code {code}"
                ))
            })?)
        } else {
            None
        };
        let device = if mask & MASK_DEVICE != 0 {
            let major = r.u32().ok_or_else(malformed)?;
            let minor = r.u32().ok_or_else(malformed)?;
            if !special_kind.is_some_and(|kind| kind.has_device()) {
                return Err(Error::invalid(
                    "metadata manifest entry carries a device number without a character or block device kind",
                ));
            }
            Some((major, minor))
        } else {
            None
        };
        if let (Some(kind), Some(mode)) = (special_kind, mode) {
            crate::unix_metadata::checked_special_mode(mode, kind)?;
        }
        entries.push(ManifestEntry {
            file_reference,
            creation_time,
            metadata: UnixMetadata { uid, gid, mode },
            special_kind,
            device,
        });
    }
    if r.at != body.len() {
        return Err(Error::invalid(
            "metadata manifest has bytes between its last entry and the checksum",
        ));
    }
    Ok(Manifest {
        volume_serial: serial,
        entries,
    })
}

enum RecordState {
    Matching { is_dir: bool },
    Deleted,
    Reused,
}

fn record_state<T: BlockIo + ?Sized>(
    io: &mut T,
    entry: &ManifestEntry,
) -> Result<RecordState, Error> {
    let rec = record_number(entry.file_reference);
    let expected_seq = sequence_number(entry.file_reference);
    let (_, record) = match crate::mft_io::read_mft_record_io(io, rec) {
        Ok(found) => found,
        Err(_) => return Ok(RecordState::Deleted),
    };
    if crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
        return Ok(RecordState::Deleted);
    }
    if crate::mft_io::record_sequence(&record) != expected_seq {
        return Ok(RecordState::Reused);
    }
    let stat = crate::read::read_stat(io, rec)?;
    if stat.created_nt != entry.creation_time {
        return Ok(RecordState::Reused);
    }
    Ok(RecordState::Matching {
        is_dir: stat.is_dir,
    })
}

/// Remove entries whose record was deleted or reused on `image`.
pub fn prune(image: &Path, manifest: &Manifest) -> Result<(Manifest, PruneReport), Error> {
    let mut io = PathIo::open_ro(image)?;
    let serial = volume_serial(&mut io)?;
    if serial != manifest.volume_serial {
        return Err(Error::refused(format!(
            "volume serial {serial:#018x} does not match the manifest's {:#018x}",
            manifest.volume_serial
        )));
    }
    let mut report = PruneReport::default();
    let mut kept = Vec::new();
    for entry in &manifest.entries {
        match record_state(&mut io, entry)? {
            RecordState::Matching { .. } => {
                report.kept.push(entry.file_reference);
                kept.push(entry.clone());
            }
            RecordState::Deleted => report.pruned_deleted.push(entry.file_reference),
            RecordState::Reused => report.pruned_reused.push(entry.file_reference),
        }
    }
    Ok((
        Manifest {
            volume_serial: manifest.volume_serial,
            entries: kept,
        },
        report,
    ))
}

/// Restore only missing supported metadata to the matching object identity.
///
/// Every entry is validated before anything is written, so a stale,
/// deleted or reused identity refuses the whole restore with the volume
/// unchanged. Present fields are deliberate updates and stay as they are.
pub fn restore(image: &Path, manifest: &Manifest) -> Result<RestoreReport, Error> {
    let mut io = PathIo::open_rw(image)?;
    let serial = volume_serial(&mut io)?;
    if serial != manifest.volume_serial {
        return Err(Error::refused(format!(
            "volume serial {serial:#018x} does not match the manifest's {:#018x}",
            manifest.volume_serial
        )));
    }
    let mut planned = Vec::new();
    let mut report = RestoreReport::default();
    for entry in &manifest.entries {
        let rec = record_number(entry.file_reference);
        let is_dir = match record_state(&mut io, entry)? {
            RecordState::Matching { is_dir } => is_dir,
            RecordState::Deleted => {
                return Err(Error::refused(format!(
                    "metadata manifest entry {:#018x} names a deleted record {rec}",
                    entry.file_reference
                )))
            }
            RecordState::Reused => {
                return Err(Error::refused(format!(
                    "metadata manifest entry {:#018x} names a reused record {rec}",
                    entry.file_reference
                )))
            }
        };
        let tag = crate::write::read_reparse_tag_record_io(&mut io, rec)?;
        if let Some(kind) = entry.special_kind {
            if tag != Some(kind.reparse_tag()) {
                return Err(Error::refused(format!(
                    "metadata manifest record {rec} is not the {} reparse point it recorded",
                    kind.name()
                )));
            }
        }
        let eas = crate::write::list_eas_record_io(&mut io, rec)?;
        let current = crate::unix_metadata::from_eas(&eas)?;
        let device_missing = match entry.device {
            Some((major, minor)) => {
                if find_lxdev(&eas)?.is_none() {
                    Some((major, minor))
                } else {
                    None
                }
            }
            None => None,
        };
        let missing = UnixMetadata {
            uid: if current.uid.is_none() {
                entry.metadata.uid
            } else {
                None
            },
            gid: if current.gid.is_none() {
                entry.metadata.gid
            } else {
                None
            },
            mode: if current.mode.is_none() {
                entry.metadata.mode
            } else {
                None
            },
        };
        if missing.is_empty() && device_missing.is_none() {
            report.already_present.push(entry.file_reference);
            continue;
        }
        if let Some(mode) = missing.mode {
            match entry.special_kind {
                Some(kind) => {
                    crate::unix_metadata::checked_special_mode(mode, kind)?;
                }
                None => {
                    if tag.is_some() {
                        return Err(Error::refused(format!(
                            "metadata manifest record {rec} is a reparse point; its mode belongs with its reparse tag"
                        )));
                    }
                    crate::unix_metadata::checked_mode(mode, is_dir)?;
                }
            }
        }
        planned.push((
            entry.file_reference,
            rec,
            missing,
            entry.special_kind,
            device_missing,
        ));
    }
    for (file_reference, rec, missing, special_kind, device) in planned {
        let name = format!("record {rec} ({file_reference:#018x})");
        crate::write::restore_unix_metadata_record_io(
            &mut io,
            rec,
            &missing,
            special_kind,
            device,
            &name,
        )?;
        report.restored.push(file_reference);
    }
    Ok(report)
}

/// Parse `bytes` and restore them; a damaged manifest writes nothing.
pub fn restore_bytes(image: &Path, bytes: &[u8]) -> Result<RestoreReport, Error> {
    let manifest = decode(bytes)?;
    restore(image, &manifest)
}
