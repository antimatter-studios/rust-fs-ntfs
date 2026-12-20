//! `$Secure:$SDS` data-stream serialization plus the SDH/SII hash.
//!
//! The `$SDS` stream is the canonical store of every distinct security
//! descriptor on the volume. Each entry consists of a 20-byte header
//! (hash + security_id + offset + size) immediately followed by the SD
//! payload (MS-DTYP §2.4.6 SECURITY_DESCRIPTOR_RELATIVE), zero-padded
//! to a 16-byte boundary. NTFS keeps an exact byte-for-byte mirror of
//! every entry at `entry_offset + 0x40000` so the cache survives a
//! torn-write at the primary copy.
//!
//! References:
//!   * The Linux-NTFS documentation's `$Secure` page (`$SDS`, and the
//!     `$SDH` and `$SII` view indexes).
//!   * MS-DTYP §2.4.6 (`SECURITY_DESCRIPTOR_RELATIVE`).
//!
//! No documentation this crate uses specifies the hash function below —
//! it was observed via byte-diff against Microsoft `Format-Volume`'s
//! `$Secure:$SDS` output (NTFS v3.1 reference). All 12 sampled entries
//! from a fresh reference matched a 32-bit rotate-3-and-add over the
//! SD bytes; that is the algorithm implemented here.

/// One SD entry destined for `$SDS`. `security_id` is the monotonic
/// ID (Microsoft's allocation starts at 0x100); the offset and full
/// entry size are derived in [`build_sds`].
#[derive(Clone, Debug)]
pub struct SdEntry<'a> {
    pub security_id: u32,
    pub sd: &'a [u8],
}

/// SDS entry header size (hash + security_id + offset + size).
pub const SDS_HEADER_LEN: u32 = 20;

// Field offsets within the 20-byte SDS entry header (all little-endian).
const SDS_HDR_HASH_OFF: usize = 0; // u32 SDH/SII hash
const SDS_HDR_SECURITY_ID_OFF: usize = 4; // u32 security identifier
const SDS_HDR_ENTRY_OFFSET_OFF: usize = 8; // u64 byte offset of this entry in $SDS
const SDS_HDR_ENTRY_SIZE_OFF: usize = 16; // u32 unpadded entry size (header + SD)
const SDS_HDR_SD_DATA_OFF: usize = 20; // SD payload starts immediately after the header

/// Round `n` up to the next multiple of 16. NTFS pads SDS entries to 16-byte
/// boundaries so successive entries remain naturally aligned in the $SDS stream.
fn align_to_16(n: usize) -> usize {
    (n + 15) & !15
}

/// NTFS mirrors every `$SDS` entry at `offset + MIRROR_GAP`. Per the
/// public Microsoft layout this is exactly 256 KiB.
pub const SDS_MIRROR_GAP: u64 = 0x40000;

/// SDH/SII hash of a security-descriptor blob.
///
/// No documentation this crate uses specifies the SDH hash algorithm;
/// this implementation was derived purely by observing
/// Microsoft `Format-Volume`'s `$Secure:$SDS` byte output and
/// brute-checking 32-bit hash candidates against the resulting
/// SD bytes (12 entries from a fresh NTFS v3.1 reference all matched).
pub fn sdh_hash(sd: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let (chunks, rem) = sd.as_chunks::<4>();
    for &chunk in chunks {
        let w = u32::from_le_bytes(chunk);
        h = h.rotate_left(3).wrapping_add(w);
    }
    if !rem.is_empty() {
        let mut buf = [0u8; 4];
        buf[..rem.len()].copy_from_slice(rem);
        let w = u32::from_le_bytes(buf);
        h = h.rotate_left(3).wrapping_add(w);
    }
    h
}

/// Total in-stream length of a single SDS entry (header + SD), padded
/// to a 16-byte boundary. Microsoft pads with zero bytes; ntfs.sys
/// reads `sds_size` (unpadded) but the next entry begins at the
/// padded offset.
fn sds_entry_total_len(sd_len: usize) -> usize {
    align_to_16(SDS_HEADER_LEN as usize + sd_len)
}

/// Serialise one entry into `out` at `offset`, returning the unpadded
/// `sds_size` value (header + SD, what the entry header reports).
fn write_one_entry(out: &mut Vec<u8>, offset: u64, entry: &SdEntry<'_>) -> u32 {
    let hash = sdh_hash(entry.sd);
    let unpadded = SDS_HEADER_LEN as usize + entry.sd.len();
    let total = sds_entry_total_len(entry.sd.len());

    let needed = offset as usize + total;
    if out.len() < needed {
        out.resize(needed, 0);
    }

    let at = offset as usize;
    out[at + SDS_HDR_HASH_OFF..at + SDS_HDR_HASH_OFF + 4].copy_from_slice(&hash.to_le_bytes());
    out[at + SDS_HDR_SECURITY_ID_OFF..at + SDS_HDR_SECURITY_ID_OFF + 4]
        .copy_from_slice(&entry.security_id.to_le_bytes());
    out[at + SDS_HDR_ENTRY_OFFSET_OFF..at + SDS_HDR_ENTRY_OFFSET_OFF + 8]
        .copy_from_slice(&offset.to_le_bytes());
    out[at + SDS_HDR_ENTRY_SIZE_OFF..at + SDS_HDR_ENTRY_SIZE_OFF + 4]
        .copy_from_slice(&(unpadded as u32).to_le_bytes());
    out[at + SDS_HDR_SD_DATA_OFF..at + SDS_HDR_SD_DATA_OFF + entry.sd.len()]
        .copy_from_slice(entry.sd);
    // Bytes at + unpadded .. at + total stay zero (alignment pad).

    unpadded as u32
}

/// Build the full `$SDS` data-stream bytes for the given entries.
///
/// Microsoft maintains a duplicate copy of every entry at
/// `offset + 0x40000` (256 KiB) inside the same data stream — the
/// "mirror" copy. The returned buffer covers from offset 0 through
/// the end of the last mirrored entry, so reading it as a normal data
/// stream yields both copies in their canonical positions.
///
/// For S2 we ship a single entry but the API takes a slice so S3+ can
/// extend without touching this function.
pub fn build_sds(entries: &[SdEntry<'_>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut cursor: u64 = 0;

    let mut written: Vec<(u64, usize)> = Vec::with_capacity(entries.len());

    for entry in entries {
        let total = sds_entry_total_len(entry.sd.len());
        let _ = write_one_entry(&mut out, cursor, entry);
        written.push((cursor, total));
        cursor += total as u64;
    }

    // Mirror every entry at offset+0x40000. Each mirror entry carries
    // the SAME sds_offset value as its primary (Microsoft's reference
    // does NOT bump the header offset for the mirror copy — the mirror
    // is bit-identical to the primary's bytes).
    for (off, total) in &written {
        let mirror_off = off + SDS_MIRROR_GAP;
        let needed = mirror_off as usize + *total;
        if out.len() < needed {
            out.resize(needed, 0);
        }
        // Copy primary's bytes verbatim. We can't slice-overlap so
        // pull into a temp.
        let src: Vec<u8> = out[*off as usize..*off as usize + *total].to_vec();
        out[mirror_off as usize..mirror_off as usize + *total].copy_from_slice(&src);
    }

    out
}

/// Which half of a 256 KiB region pair a copy sits in: `$SDS` alternates
/// a primary region with the mirror region that copies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdsCopy {
    Primary,
    Mirror,
}

/// One copy of one `$SDS` entry, as stored: where it is, what its header
/// claims, and what the claim was checked against. Nothing in it is
/// repaired; a copy that fails a check is still reported, so a caller can
/// see it rather than be handed the other copy silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogEntry<'a> {
    /// Byte offset of this copy in the `$SDS` stream.
    pub physical: u64,
    /// The offset its header claims: a primary's own, and for a mirror its
    /// primary's, since a mirror is a byte-for-byte copy.
    pub logical: u64,
    pub security_id: u32,
    /// The unpadded size the header declares: header plus descriptor.
    pub declared_len: u32,
    /// The hash the header stores.
    pub stored_hash: u32,
    /// [`sdh_hash`] of the descriptor bytes as found.
    pub computed_hash: u32,
    pub copy: SdsCopy,
    /// The descriptor bytes as stored, which may be malformed: parse them
    /// with [`crate::security_descriptor::SecurityDescriptor`].
    pub descriptor: &'a [u8],
}

impl CatalogEntry<'_> {
    /// The stored hash is the one the descriptor bytes give.
    pub fn hash_verified(&self) -> bool {
        self.stored_hash == self.computed_hash
    }

    /// The offset field names this copy's primary position.
    pub fn offset_verified(&self) -> bool {
        match self.copy {
            SdsCopy::Primary => self.logical == self.physical,
            SdsCopy::Mirror => self.logical.checked_add(SDS_MIRROR_GAP) == Some(self.physical),
        }
    }
}

/// Why a catalog walk stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogErrorKind {
    /// The stream ends inside an entry.
    Truncated,
    /// The declared size is below the 20-byte header.
    LengthBelowHeader,
    /// The entry would run past its 256 KiB region into the next one.
    CrossesRegion,
    /// After a region's last entry, bytes that are not zero padding.
    NotPadding,
    /// Neither the primary copy of the asked-for entry nor its mirror
    /// verifies (from [`find_descriptor`] only).
    Unverified,
}

/// A catalog error at a byte offset in the `$SDS` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogError {
    pub kind: CatalogErrorKind,
    pub at: u64,
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.kind {
            CatalogErrorKind::Truncated => "the stream ends inside an entry",
            CatalogErrorKind::LengthBelowHeader => "an entry declares less than its header",
            CatalogErrorKind::CrossesRegion => "an entry runs past its 256 KiB region",
            CatalogErrorKind::NotPadding => "bytes after a region's last entry are not padding",
            CatalogErrorKind::Unverified => "neither copy of the entry verifies",
        };
        write!(f, "$SDS: {what} at offset {:#x}", self.at)
    }
}

impl std::error::Error for CatalogError {}

/// Every entry copy in a `$SDS` stream, in stream order: each region's
/// entries from its start, 16-byte aligned, until a zero header, whose
/// region must then hold only zero padding; then the next region, primary
/// and mirror alike. A malformed entry is a located error, after which the
/// walk ends; the end of the stream ends it once.
///
/// Nothing is allocated, and no on-disk length is used before it is
/// bounded by the stream and the region.
pub fn catalog(stream: &[u8]) -> Catalog<'_> {
    Catalog {
        stream,
        at: 0,
        done: false,
    }
}

/// The iterator [`catalog`] returns.
#[derive(Clone, Debug)]
pub struct Catalog<'a> {
    stream: &'a [u8],
    at: usize,
    done: bool,
}

impl<'a> Catalog<'a> {
    fn fail(
        &mut self,
        kind: CatalogErrorKind,
        at: usize,
    ) -> Option<Result<CatalogEntry<'a>, CatalogError>> {
        self.done = true;
        Some(Err(CatalogError {
            kind,
            at: at as u64,
        }))
    }
}

impl<'a> Iterator for Catalog<'a> {
    type Item = Result<CatalogEntry<'a>, CatalogError>;

    fn next(&mut self) -> Option<Self::Item> {
        let gap = SDS_MIRROR_GAP as usize;
        while !self.done {
            let s = self.stream;
            let at = self.at;
            if at >= s.len() {
                self.done = true;
                return None;
            }
            let region = at / gap;
            let region_end = region
                .checked_add(1)
                .and_then(|r| r.checked_mul(gap))
                .unwrap_or(usize::MAX);
            let header_end = at.saturating_add(SDS_HEADER_LEN as usize);
            let header = &s[at..header_end.min(s.len())];
            if header.iter().all(|&b| b == 0) {
                // The region's last entry was the one before: the rest of
                // the region is padding, and the walk goes on at the next.
                let tail = &s[at..region_end.min(s.len())];
                if let Some(i) = tail.iter().position(|&b| b != 0) {
                    return self.fail(CatalogErrorKind::NotPadding, (at + i) & !15);
                }
                self.at = region_end;
                continue;
            }
            if header_end > region_end {
                return self.fail(CatalogErrorKind::CrossesRegion, at);
            }
            if header_end > s.len() {
                return self.fail(CatalogErrorKind::Truncated, at);
            }
            let u32_at = |o: usize| u32::from_le_bytes(s[at + o..at + o + 4].try_into().unwrap());
            let declared_len = u32_at(SDS_HDR_ENTRY_SIZE_OFF);
            let len = declared_len as usize;
            if len < SDS_HEADER_LEN as usize {
                return self.fail(CatalogErrorKind::LengthBelowHeader, at);
            }
            let end = at.saturating_add(len);
            if end > region_end {
                return self.fail(CatalogErrorKind::CrossesRegion, at);
            }
            if end > s.len() {
                return self.fail(CatalogErrorKind::Truncated, at);
            }
            let descriptor = &s[at + SDS_HDR_SD_DATA_OFF..end];
            let logical = u64::from_le_bytes(
                s[at + SDS_HDR_ENTRY_OFFSET_OFF..at + SDS_HDR_ENTRY_OFFSET_OFF + 8]
                    .try_into()
                    .unwrap(),
            );
            self.at = align_to_16(end);
            return Some(Ok(CatalogEntry {
                physical: at as u64,
                logical,
                security_id: u32_at(SDS_HDR_SECURITY_ID_OFF),
                declared_len,
                stored_hash: u32_at(SDS_HDR_HASH_OFF),
                computed_hash: sdh_hash(descriptor),
                copy: if region.is_multiple_of(2) {
                    SdsCopy::Primary
                } else {
                    SdsCopy::Mirror
                },
                descriptor,
            }));
        }
        None
    }
}

/// How a primary copy's mirror, 256 KiB on, compares with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorState {
    /// Byte for byte the primary's entry.
    Same,
    /// Present, and not the primary's bytes.
    Different,
    /// The stream ends before the mirror would.
    Missing,
}

/// Compare `primary`'s bytes in `stream` with the copy one mirror gap on.
pub fn mirror_state(stream: &[u8], primary: &CatalogEntry<'_>) -> MirrorState {
    let len = primary.declared_len as usize;
    let at = primary.physical as usize;
    let Some(mirror) = at.checked_add(SDS_MIRROR_GAP as usize) else {
        return MirrorState::Missing;
    };
    match (
        stream.get(at..at + len),
        stream.get(mirror..mirror.saturating_add(len)),
    ) {
        (Some(p), Some(m)) if mirror.checked_add(len).is_some() => {
            if p == m {
                MirrorState::Same
            } else {
                MirrorState::Different
            }
        }
        _ => MirrorState::Missing,
    }
}

/// The descriptor bytes security id `id` names: its primary copy when that
/// verifies (hash and offset), else its mirror when that one does. `None`
/// when no copy carries the id; [`CatalogErrorKind::Unverified`] when the
/// id's copies all fail, since choosing one would hand the caller bytes
/// nothing vouches for; any walk error before the id is found.
pub fn find_descriptor(stream: &[u8], id: u32) -> Result<Option<&[u8]>, CatalogError> {
    let mut unverified = None;
    let mut mirror_only = None;
    for entry in catalog(stream) {
        let entry = entry?;
        if entry.security_id != id {
            continue;
        }
        let verified = entry.hash_verified() && entry.offset_verified();
        match entry.copy {
            SdsCopy::Primary if verified => return Ok(Some(entry.descriptor)),
            SdsCopy::Primary => {
                if unverified.is_none() {
                    unverified = Some(entry.physical);
                }
            }
            SdsCopy::Mirror if verified => {
                if unverified.is_some_and(|p| p.checked_add(SDS_MIRROR_GAP) == Some(entry.physical))
                {
                    return Ok(Some(entry.descriptor));
                }
                if mirror_only.is_none() {
                    mirror_only = Some(entry.descriptor);
                }
            }
            SdsCopy::Mirror => {}
        }
    }
    if let Some(at) = unverified {
        return Err(CatalogError {
            kind: CatalogErrorKind::Unverified,
            at,
        });
    }
    Ok(mirror_only)
}

/// The value a `$Secure:$SII` entry carries: the 20-byte header of the
/// `$SDS` entry it points at (hash, security id, offset, unpadded size).
/// Windows resolves a security id through it, never by scanning `$SDS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiiEntry {
    pub hash: u32,
    pub security_id: u32,
    /// Byte offset of the primary copy in `$SDS`.
    pub offset: u64,
    /// Unpadded size of the entry: header plus descriptor.
    pub len: u32,
}

impl SiiEntry {
    /// A `$SII` entry's data, which is exactly 20 bytes.
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() != SDS_HEADER_LEN as usize {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes(value[o..o + 4].try_into().unwrap());
        Some(SiiEntry {
            hash: u32_at(SDS_HDR_HASH_OFF),
            security_id: u32_at(SDS_HDR_SECURITY_ID_OFF),
            offset: u64::from_le_bytes(
                value[SDS_HDR_ENTRY_OFFSET_OFF..SDS_HDR_ENTRY_OFFSET_OFF + 8]
                    .try_into()
                    .unwrap(),
            ),
            len: u32_at(SDS_HDR_ENTRY_SIZE_OFF),
        })
    }
}

/// The descriptor a `$SII` entry points at, as Windows finds it: the
/// primary copy at the entry's offset when its header is byte for byte the
/// `$SII` value and its hash verifies, else the mirror one 256 KiB on when
/// that one does. Another `$SDS` entry with the same id is never read in
/// its place. A copy that disagrees with `$SII` (id, hash, offset or size),
/// an offset outside a primary region, or an entry past the stream or its
/// region is not used; when neither copy can be, the error names the
/// offset `$SII` gave.
pub fn descriptor_for_sii<'a>(stream: &'a [u8], sii: &SiiEntry) -> Result<&'a [u8], CatalogError> {
    let unverified = CatalogError {
        kind: CatalogErrorKind::Unverified,
        at: sii.offset,
    };
    let len = sii.len as usize;
    if len < SDS_HEADER_LEN as usize {
        return Err(CatalogError {
            kind: CatalogErrorKind::LengthBelowHeader,
            at: sii.offset,
        });
    }
    let gap = SDS_MIRROR_GAP;
    if !(sii.offset / gap).is_multiple_of(2) {
        return Err(unverified);
    }
    let region_end = (sii.offset / gap + 1) * gap;
    if sii
        .offset
        .checked_add(len as u64)
        .is_none_or(|end| end > region_end)
    {
        return Err(CatalogError {
            kind: CatalogErrorKind::CrossesRegion,
            at: sii.offset,
        });
    }
    let mut want = [0u8; SDS_HEADER_LEN as usize];
    want[SDS_HDR_HASH_OFF..SDS_HDR_HASH_OFF + 4].copy_from_slice(&sii.hash.to_le_bytes());
    want[SDS_HDR_SECURITY_ID_OFF..SDS_HDR_SECURITY_ID_OFF + 4]
        .copy_from_slice(&sii.security_id.to_le_bytes());
    want[SDS_HDR_ENTRY_OFFSET_OFF..SDS_HDR_ENTRY_OFFSET_OFF + 8]
        .copy_from_slice(&sii.offset.to_le_bytes());
    want[SDS_HDR_ENTRY_SIZE_OFF..SDS_HDR_ENTRY_SIZE_OFF + 4]
        .copy_from_slice(&sii.len.to_le_bytes());
    let copy_at = |at: u64| -> Option<&'a [u8]> {
        let at = usize::try_from(at).ok()?;
        let entry = stream.get(at..at.checked_add(len)?)?;
        let descriptor = &entry[SDS_HDR_SD_DATA_OFF..];
        (entry[..SDS_HEADER_LEN as usize] == want && sdh_hash(descriptor) == sii.hash)
            .then_some(descriptor)
    };
    let primary_in_stream = usize::try_from(sii.offset)
        .ok()
        .and_then(|at| at.checked_add(len))
        .is_some_and(|end| end <= stream.len());
    copy_at(sii.offset)
        .or_else(|| copy_at(sii.offset + gap))
        .ok_or(if primary_in_stream {
            unverified
        } else {
            CatalogError {
                kind: CatalogErrorKind::Truncated,
                at: sii.offset,
            }
        })
}

/// `$Secure` is MFT record 9 on every NTFS 3.x volume.
const SECURE_RECORD: u64 = 9;

/// The security descriptor `file_path` resolves to on the volume at
/// `image`, as stored. See [`file_descriptor_io`].
pub fn file_descriptor(
    image: &std::path::Path,
    file_path: &str,
) -> Result<Vec<u8>, crate::error::Error> {
    let mut io = crate::block_io::PathIo::open_ro(image)?;
    file_descriptor_io(&mut io, file_path)
}

/// The security descriptor `file_path` resolves to, as stored: its own
/// `$SECURITY_DESCRIPTOR` attribute when it carries one, else the `$SDS`
/// copy its `$STANDARD_INFORMATION` security id names, read through
/// [`find_descriptor`]: a verified primary, else its verified mirror, and
/// an error rather than a copy nothing vouches for (#606).
pub fn file_descriptor_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
) -> Result<Vec<u8>, crate::error::Error> {
    use crate::attr_io::AttrType;
    use crate::error::{Error, Kind};
    let record = crate::read::resolve_path(io, file_path)?;
    if let Some(own) = crate::read::read_attribute_value_if_present(
        io,
        record,
        AttrType::SecurityDescriptor,
        None,
    )? {
        return Ok(own);
    }
    let Some(id) = crate::write::read_security_id_io(io, file_path)? else {
        return Err(Error::new(
            Kind::NotFound,
            format!("{file_path}: no $SECURITY_DESCRIPTOR and no security id"),
        ));
    };
    descriptor_by_id_io(io, id)
}

/// The security descriptor `$Secure` holds under `id`, read through `id`'s
/// verified `$Secure:$SII` entry and its verified primary or mirror `$SDS`
/// copy, as [`file_descriptor_io`] reads a file's id.
pub fn descriptor_by_id_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    id: u32,
) -> Result<Vec<u8>, crate::error::Error> {
    use crate::attr_io::AttrType;
    use crate::error::{Error, Kind};
    let sds = crate::read::read_attribute_value_if_present(
        io,
        SECURE_RECORD,
        AttrType::Data,
        Some("$SDS"),
    )?
    .ok_or_else(|| Error::new(Kind::NotFound, "$Secure has no $SDS stream"))?;
    let value = crate::write::sii_entry_io(io, id)?.ok_or_else(|| {
        Error::new(
            Kind::NotFound,
            format!("security id {id} has no entry in $Secure:$SII"),
        )
    })?;
    let sii = SiiEntry::parse(&value).ok_or_else(|| {
        Error::new(
            Kind::Io,
            format!(
                "security id {id}: its $Secure:$SII entry holds {} bytes, not 20",
                value.len()
            ),
        )
    })?;
    if sii.security_id != id {
        return Err(Error::new(
            Kind::Io,
            format!(
                "security id {id}: its $Secure:$SII entry names id {}",
                sii.security_id
            ),
        ));
    }
    descriptor_for_sii(&sds, &sii)
        .map(<[u8]>::to_vec)
        .map_err(|e| Error::new(Kind::Io, format!("security id {id}: {e}")))
}

/// What adding a descriptor to `$SDS` comes to, worked out before anything
/// is written: the id of a byte-identical descriptor already stored (the
/// dedup Windows does through `$SDH`), or the one new entry to append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdsAddPlan {
    /// A verified primary entry holds these exact bytes; nothing changes.
    Existing { security_id: u32 },
    /// A new entry, written at `offset` and again at its mirror.
    Append(SdsAppend),
}

/// One new `$SDS` entry and the `$SII`/`$SDH` keys that index it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdsAppend {
    pub security_id: u32,
    /// Byte offset of the primary copy; 16-byte aligned, inside a primary
    /// region, and not crossing its end.
    pub offset: u64,
    /// The entry as stored: the 20-byte header, then the descriptor.
    pub entry: Vec<u8>,
}

impl SdsAppend {
    pub fn hash(&self) -> u32 {
        u32::from_le_bytes(
            self.entry[SDS_HDR_HASH_OFF..SDS_HDR_HASH_OFF + 4]
                .try_into()
                .unwrap(),
        )
    }

    /// Where the mirror copy goes, one mirror gap on.
    pub fn mirror_offset(&self) -> u64 {
        self.offset + SDS_MIRROR_GAP
    }

    /// The `$SII` key: the security id.
    pub fn sii_key(&self) -> [u8; 4] {
        self.security_id.to_le_bytes()
    }

    /// The `$SDH` key: the hash, then the security id.
    pub fn sdh_key(&self) -> [u8; 8] {
        let mut k = [0u8; 8];
        k[..4].copy_from_slice(&self.hash().to_le_bytes());
        k[4..].copy_from_slice(&self.security_id.to_le_bytes());
        k
    }

    /// The data both `$SII` and `$SDH` entries carry: the entry's header.
    pub fn index_value(&self) -> [u8; SDS_HEADER_LEN as usize] {
        self.entry[..SDS_HEADER_LEN as usize].try_into().unwrap()
    }

    /// Write the entry and its mirror into `stream`, growing it with zero
    /// padding as needed. Bytes outside the two padded copies are not
    /// touched.
    pub fn apply(&self, stream: &mut Vec<u8>) {
        let padded = align_to_16(self.entry.len());
        for at in [self.offset, self.mirror_offset()] {
            let at = at as usize;
            if stream.len() < at + padded {
                stream.resize(at + padded, 0);
            }
            stream[at..at + self.entry.len()].copy_from_slice(&self.entry);
            stream[at + self.entry.len()..at + padded].fill(0);
        }
    }
}

/// Why a descriptor cannot be added. Each refusal is decided before any
/// byte is planned, so the stream it was asked about stays as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdsAddError {
    /// The descriptor is not a valid self-relative descriptor.
    Descriptor(crate::security_descriptor::DecodeError),
    /// The descriptor and its header do not fit in one 256 KiB region.
    TooLarge { len: usize },
    /// The stream does not walk cleanly.
    Catalog(CatalogError),
    /// A primary entry whose hash, offset or mirror does not verify: a
    /// conflict stays visible, and nothing is appended beside it.
    Conflict { at: u64 },
    /// No security id is left above the highest one in use.
    IdsExhausted,
}

impl std::fmt::Display for SdsAddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SdsAddError::Descriptor(e) => write!(f, "$SDS: the descriptor is not valid: {e}"),
            SdsAddError::TooLarge { len } => write!(
                f,
                "$SDS: a {len}-byte entry does not fit in a 256 KiB region"
            ),
            SdsAddError::Catalog(e) => write!(f, "{e}"),
            SdsAddError::Conflict { at } => write!(
                f,
                "$SDS: the entry at offset {at:#x} does not verify against its hash, offset or mirror"
            ),
            SdsAddError::IdsExhausted => write!(f, "$SDS: no security id is left"),
        }
    }
}

impl std::error::Error for SdsAddError {}

/// Plan adding descriptor `sd` to the `$SDS` stream `stream`.
///
/// `sd` must parse as a self-relative descriptor, and every primary entry
/// in `stream` must verify: its hash, its offset field and its mirror. A
/// verified primary holding exactly `sd` is reused. Otherwise the new entry
/// takes the id after the highest one in use (0x100 on an empty stream) and
/// starts at the 16-byte boundary after the last primary entry, or at the
/// next primary region when it would cross the end of this one. Nothing is
/// written: [`SdsAppend::apply`] does that, so a caller can stage `$SDS`,
/// `$SII` and `$SDH` together and keep the volume unchanged on a refusal.
pub fn plan_add(stream: &[u8], sd: &[u8]) -> Result<SdsAddPlan, SdsAddError> {
    crate::security_descriptor::SecurityDescriptor::parse(sd).map_err(SdsAddError::Descriptor)?;
    let gap = SDS_MIRROR_GAP;
    let len = SDS_HEADER_LEN as usize + sd.len();
    if len as u64 > gap {
        return Err(SdsAddError::TooLarge { len });
    }
    let hash = sdh_hash(sd);
    let mut existing = None;
    let mut highest: Option<u32> = None;
    let mut end = 0u64;
    for entry in catalog(stream) {
        let entry = entry.map_err(SdsAddError::Catalog)?;
        if entry.copy != SdsCopy::Primary {
            continue;
        }
        if !entry.hash_verified()
            || !entry.offset_verified()
            || mirror_state(stream, &entry) != MirrorState::Same
        {
            return Err(SdsAddError::Conflict { at: entry.physical });
        }
        if existing.is_none() && entry.stored_hash == hash && entry.descriptor == sd {
            existing = Some(entry.security_id);
        }
        highest = Some(highest.map_or(entry.security_id, |h| h.max(entry.security_id)));
        end = end.max(entry.physical + align_to_16(entry.declared_len as usize) as u64);
    }
    if let Some(security_id) = existing {
        return Ok(SdsAddPlan::Existing { security_id });
    }
    let security_id = match highest {
        None => 0x100,
        Some(h) => h
            .checked_add(1)
            .ok_or(SdsAddError::IdsExhausted)?
            .max(0x100),
    };
    let mut offset = end;
    if !(offset / gap).is_multiple_of(2) {
        offset = (offset / gap + 1) * gap;
    }
    if offset + len as u64 > (offset / gap + 1) * gap {
        offset = (offset / gap + 2) * gap;
    }
    let mut entry = Vec::with_capacity(len);
    entry.extend_from_slice(&hash.to_le_bytes());
    entry.extend_from_slice(&security_id.to_le_bytes());
    entry.extend_from_slice(&offset.to_le_bytes());
    entry.extend_from_slice(&(len as u32).to_le_bytes());
    entry.extend_from_slice(sd);
    Ok(SdsAddPlan::Append(SdsAppend {
        security_id,
        offset,
        entry,
    }))
}

/// A spilled view index of `$Secure` as it is on the disk: the raw bytes
/// of its INDX blocks and the record attributes that describe it (root,
/// `$INDEX_ALLOCATION` and `$Bitmap`), so a put that succeeded can be undone
/// byte for byte rather than by removing the key, which rewrites a leaf
/// (advancing its update sequence number) and leaves the old entry in the
/// block's slack.
struct IndexSnapshot {
    index: &'static str,
    attrs: Vec<(crate::attr_io::AttrType, Vec<u8>)>,
    blocks: Vec<(u64, Vec<u8>)>,
    /// The first VCN past the old allocation: clusters a put mapped from
    /// here on are its own, and are freed when it is undone.
    end_vcn: u64,
}

fn index_runs(attr: &[u8]) -> Result<Vec<crate::data_runs::DataRun>, crate::error::Error> {
    let mp = u16::from_le_bytes([attr[0x20], attr[0x21]]) as usize;
    crate::data_runs::decode_runs(&attr[mp..])
}

/// [`IndexSnapshot`] of `index`, or `None` while its root holds it all.
fn snapshot_index_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    index: &'static str,
) -> Result<Option<IndexSnapshot>, crate::error::Error> {
    use crate::attr_io::{self, AttrType};
    let (params, record) = crate::mft_io::read_mft_record_io(io, SECURE_RECORD)?;
    if !crate::view_index::spilled(&record, index)? {
        return Ok(None);
    }
    let mut attrs = Vec::new();
    for ty in [
        AttrType::IndexRoot,
        AttrType::IndexAllocation,
        AttrType::Bitmap,
    ] {
        let Some(l) = attr_io::find_attribute(&record, ty, Some(index)) else {
            return Ok(None);
        };
        attrs.push((
            ty,
            record[l.attr_offset..l.attr_offset + l.attr_length].to_vec(),
        ));
    }
    let runs = index_runs(&attrs[1].1)?;
    let cs = params.cluster_size;
    let mut blocks = Vec::new();
    for r in &runs {
        let Some(lcn) = r.lcn else { continue };
        let disk = crate::mft_io::cluster_span(&params, lcn, 0, 0, r.length * cs, io.size())?;
        let mut bytes = vec![0u8; (r.length * cs) as usize];
        io.read_exact_at(disk, &mut bytes)
            .map_err(|e| crate::error::Error::io(format!("{index}: read: {e}")))?;
        blocks.push((disk, bytes));
    }
    let end_vcn = runs
        .iter()
        .map(|r| r.starting_vcn + r.length)
        .max()
        .unwrap_or(0);
    Ok(Some(IndexSnapshot {
        index,
        attrs,
        blocks,
        end_vcn,
    }))
}

/// Put `snap`'s index back as it was: its blocks, its attributes, and the
/// clusters a put mapped past its old allocation given back to `$Bitmap`.
fn restore_index_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    snap: &IndexSnapshot,
) -> Result<(), crate::error::Error> {
    use crate::attr_io::{self, AttrType};
    let (_, record) = crate::mft_io::read_mft_record_io(io, SECURE_RECORD)?;
    let mut grown = Vec::new();
    if let Some(l) = attr_io::find_attribute(&record, AttrType::IndexAllocation, Some(snap.index)) {
        for r in index_runs(&record[l.attr_offset..l.attr_offset + l.attr_length])? {
            let (Some(lcn), end) = (r.lcn, r.starting_vcn + r.length) else {
                continue;
            };
            let from = r.starting_vcn.max(snap.end_vcn);
            if from < end {
                grown.push((lcn + (from - r.starting_vcn), end - from));
            }
        }
    }
    for (disk, bytes) in &snap.blocks {
        io.write_all_at(*disk, bytes)
            .map_err(|e| crate::error::Error::io(format!("{}: put back: {e}", snap.index)))?;
    }
    crate::mft_io::update_mft_record_io(io, SECURE_RECORD, |r| {
        for (ty, saved) in &snap.attrs {
            let at = attr_io::find_attribute(r, *ty, Some(snap.index))
                .ok_or_else(|| crate::error::Error::io(format!("{} vanished", snap.index)))?
                .attr_offset;
            crate::attr_resize::replace_attribute(r, at, saved)?;
        }
        Ok(())
    })?;
    if !grown.is_empty() {
        let bm = crate::bitmap::locate_bitmap_io(io)?;
        for (lcn, n) in grown {
            crate::bitmap::free_io(io, &bm, lcn, n)?;
        }
    }
    Ok(())
}

/// Add descriptor `sd` to the volume's `$Secure`, as Windows does: reuse
/// the id of a byte-identical descriptor already stored, or append one
/// entry to `$SDS`, primary and mirror, and index it in `$SII` (by id) and
/// `$SDH` (by hash, then id). Returns the security id.
///
/// Everything that can refuse is met before the first byte is written:
/// [`plan_add`] (an invalid descriptor, a damaged or conflicting stream),
/// a `$SDS` this writer cannot place the entry in (not in `$Secure`'s base
/// record, compressed, sparse or encrypted, or a range its runs do not map),
/// the clusters an append past the allocation grows the stream by (one
/// 256 KiB region pair, primary and mirror, found free and contiguous), and
/// both index puts worked out dry. Then `$SDS` is written and its sizes moved,
/// then `$SII`, then `$SDH`; a step that fails puts back the ones before
/// it, so a refusal leaves the volume as it was. Nothing caches `$SDS`, so
/// no cache needs invalidating.
pub fn add_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    sd: &[u8],
) -> Result<u32, crate::error::Error> {
    use crate::attr_io::{self, AttrType};
    use crate::error::Error;

    let stream = crate::read::read_attribute_value_if_present(
        io,
        SECURE_RECORD,
        AttrType::Data,
        Some("$SDS"),
    )?
    .ok_or_else(|| Error::not_found("$Secure has no $SDS stream"))?;
    let append = match plan_add(&stream, sd).map_err(|e| Error::refused(e.to_string()))? {
        SdsAddPlan::Existing { security_id } => return Ok(security_id),
        SdsAddPlan::Append(append) => append,
    };

    // Where the two copies go on the disk.
    let (params, record) = crate::mft_io::read_mft_record_io(io, SECURE_RECORD)?;
    let loc = attr_io::find_attribute(&record, AttrType::Data, Some("$SDS")).ok_or_else(|| {
        Error::refused("$SDS: the stream is not in $Secure's base record, and is not added to here")
    })?;
    if loc.is_resident {
        return Err(Error::refused(
            "$SDS: a resident stream is not added to here",
        ));
    }
    let a = loc.attr_offset;
    let u16_at = |o: usize| u16::from_le_bytes(record[a + o..a + o + 2].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(record[a + o..a + o + 8].try_into().unwrap());
    if u16_at(0x0C) != 0 {
        return Err(Error::refused(
            "$SDS: a compressed, sparse or encrypted stream is not added to here",
        ));
    }
    if u64_at(0x10) != 0 {
        return Err(Error::refused(
            "$SDS: a stream in extents is not added to here",
        ));
    }
    let allocated = u64_at(0x28);
    let old_size = u64_at(0x30);
    let old_initialized = u64_at(0x38);
    let padded = align_to_16(append.entry.len()) as u64;
    let new_size = old_size.max(append.mirror_offset() + append.entry.len() as u64);
    // The bytes past what was initialized up to a copy are zero-filled, so
    // nothing stale between the old end and the new entry becomes content.
    let ranges: Vec<(u64, u64)> = [append.offset, append.mirror_offset()]
        .into_iter()
        .map(|at| (at.min(old_initialized), at + padded))
        .collect();
    let mp = loc
        .non_resident_mapping_pairs_offset
        .ok_or_else(|| Error::io("$SDS: no mapping pairs"))? as usize;
    let old_runs = crate::data_runs::decode_runs(&record[a + mp..a + loc.attr_length])?;
    let cs = params.cluster_size;
    let old_attr = record[a..a + loc.attr_length].to_vec();

    // An entry past the allocation grows the stream by the region pair it
    // starts in, as Windows grows `$SDS`: the allocation runs to the end of
    // that pair's mirror region, one contiguous run of new clusters.
    let need_end = ranges.iter().map(|&(_, end)| end).max().unwrap_or(0);
    let grow = if need_end > allocated {
        let new_allocated = (append.offset / SDS_MIRROR_GAP + 2) * SDS_MIRROR_GAP;
        let mapped = old_runs
            .iter()
            .map(|r| r.starting_vcn + r.length)
            .max()
            .unwrap_or(0);
        if !new_allocated.is_multiple_of(cs) || mapped * cs != allocated {
            return Err(Error::refused(format!(
                "$SDS: its runs map {:#x} bytes against {allocated:#x} allocated, or a \
                 {cs}-byte cluster does not divide a region; it is not grown here",
                mapped * cs
            )));
        }
        let need = new_allocated / cs - mapped;
        let bm = crate::bitmap::locate_bitmap_io(io)?;
        let hint = old_runs
            .iter()
            .rev()
            .find_map(|r| r.lcn.map(|lcn| lcn + r.length))
            .unwrap_or(0);
        let lcn = crate::bitmap::find_free_run_io(io, &bm, need, hint)?.ok_or_else(|| {
            Error::no_space(format!(
                "$SDS: growing to {new_allocated:#x} bytes needs {need} contiguous free clusters"
            ))
        })?;
        crate::mft_io::cluster_span(&params, lcn, 0, 0, need * cs, io.size())?;
        let mut runs = old_runs.clone();
        match runs.last_mut() {
            Some(last) if last.lcn.map(|l| l + last.length) == Some(lcn) => last.length += need,
            _ => runs.push(crate::data_runs::DataRun {
                starting_vcn: mapped,
                length: need,
                lcn: Some(lcn),
            }),
        }
        Some((bm, lcn, need, runs, new_allocated))
    } else {
        None
    };
    let runs = grow.as_ref().map_or(&old_runs, |g| &g.3);

    // The attribute as it will be written, worked out on a copy of the
    // record: new runs and allocation when it grows, and the new sizes.
    let new_attr = {
        let mut probe = record.clone();
        if let Some((_, _, _, runs, new_allocated)) = &grow {
            let mapping = crate::data_runs::encode_runs(runs)?;
            if mapping.len() > loc.attr_length - mp
                && !crate::attr_resize::grow_non_resident_for_mapping(
                    &mut probe,
                    a,
                    mp,
                    mapping.len(),
                )
            {
                return Err(Error::no_space(
                    "$SDS: its grown mapping pairs do not fit in $Secure's record",
                ));
            }
            let len = u32::from_le_bytes(probe[a + 4..a + 8].try_into().unwrap()) as usize;
            probe[a + mp..a + len].fill(0);
            probe[a + mp..a + mp + mapping.len()].copy_from_slice(&mapping);
            probe[a + 0x18..a + 0x20]
                .copy_from_slice(&((new_allocated / cs - 1) as i64).to_le_bytes());
            probe[a + 0x28..a + 0x30].copy_from_slice(&new_allocated.to_le_bytes());
        }
        probe[a + 0x30..a + 0x38].copy_from_slice(&new_size.to_le_bytes());
        probe[a + 0x38..a + 0x40].copy_from_slice(&old_initialized.max(new_size).to_le_bytes());
        let len = u32::from_le_bytes(probe[a + 4..a + 8].try_into().unwrap()) as usize;
        probe[a..a + len].to_vec()
    };

    let mut spans = Vec::new(); // (disk offset, stream offset, len)
    for &(from, to) in &ranges {
        let mut at = from;
        while at < to {
            let vcn = at / cs;
            let run = runs
                .iter()
                .find(|r| vcn >= r.starting_vcn && vcn < r.starting_vcn + r.length)
                .ok_or_else(|| Error::refused(format!("$SDS: no run maps offset {at:#x}")))?;
            let lcn = run
                .lcn
                .ok_or_else(|| Error::refused(format!("$SDS: offset {at:#x} is in a hole")))?;
            let run_end = (run.starting_vcn + run.length) * cs;
            let len = to.min(run_end) - at;
            let disk = crate::mft_io::cluster_span(
                &params,
                lcn,
                vcn - run.starting_vcn,
                at % cs,
                len,
                io.size(),
            )?;
            spans.push((disk, at as usize, len as usize));
            at += len;
        }
    }
    let (sii_key, sdh_key, value) = (append.sii_key(), append.sdh_key(), append.index_value());
    crate::view_index::check_put_io(io, SECURE_RECORD, "$SII", &sii_key, &value)?;
    crate::view_index::check_put_io(io, SECURE_RECORD, "$SDH", &sdh_key, &value)?;

    // Keep what is there, to put it back.
    let sii_before = snapshot_index_io(io, "$SII")?;
    let mut saved = Vec::with_capacity(spans.len());
    for &(disk, _, len) in &spans {
        let mut old = vec![0u8; len];
        io.read_exact_at(disk, &mut old)
            .map_err(|e| Error::io(format!("$SDS: read: {e}")))?;
        saved.push(old);
    }
    let mut staged = stream;
    append.apply(&mut staged);
    // Only `$SDS`'s own attribute is rewritten, never the whole record, so
    // putting it back cannot undo what an index put left in the record.
    let write_attr = |io: &mut T, bytes: &[u8]| {
        crate::mft_io::update_mft_record_io(io, SECURE_RECORD, |r| {
            let at = attr_io::find_attribute(r, AttrType::Data, Some("$SDS"))
                .ok_or_else(|| Error::io("$SDS vanished"))?
                .attr_offset;
            crate::attr_resize::replace_attribute(r, at, bytes)
        })
    };
    let free_grown = |io: &mut T| match &grow {
        Some((bm, lcn, need, _, _)) => crate::bitmap::free_io(io, bm, *lcn, *need),
        None => Ok(()),
    };
    // Put back only what was written: rewriting `$Secure`'s record when its
    // sizes never moved would still advance its update sequence number.
    let restore = |io: &mut T, attr_written: bool| -> Result<(), Error> {
        for (&(disk, _, _), old) in spans.iter().zip(&saved) {
            io.write_all_at(disk, old)
                .map_err(|e| Error::io(format!("$SDS: put back: {e}")))?;
        }
        if attr_written {
            write_attr(io, &old_attr)?;
        }
        free_grown(io)?;
        io.sync().map_err(|e| Error::io(format!("$SDS: sync: {e}")))
    };

    if let Some((bm, lcn, need, _, _)) = &grow {
        if let Err(e) = crate::bitmap::allocate_io(io, bm, *lcn, *need) {
            // The run was free, so clearing it again changes no bit.
            let _ = crate::bitmap::free_io(io, bm, *lcn, *need);
            return Err(e);
        }
    }
    let mut attr_written = false;
    let mut written = Ok(());
    for &(disk, from, len) in &spans {
        let mut bytes = vec![0u8; len];
        let have = staged.len().saturating_sub(from).min(len);
        bytes[..have].copy_from_slice(&staged[from..from + have]);
        written = io
            .write_all_at(disk, &bytes)
            .map_err(|e| Error::io(format!("$SDS: write: {e}")));
        if written.is_err() {
            break;
        }
    }
    if written.is_ok() {
        written = write_attr(io, &new_attr);
        attr_written = written.is_ok();
    }
    if written.is_ok() {
        written = io.sync().map_err(|e| Error::io(format!("$SDS: sync: {e}")));
    }
    if let Err(e) = written {
        let _ = restore(io, attr_written);
        return Err(e);
    }
    if let Err(e) = crate::view_index::put_io(io, SECURE_RECORD, "$SII", &sii_key, &value) {
        let _ = restore(io, true);
        return Err(e);
    }
    if let Err(e) = crate::view_index::put_io(io, SECURE_RECORD, "$SDH", &sdh_key, &value) {
        let _ = match &sii_before {
            Some(snap) => restore_index_io(io, snap),
            None => crate::view_index::remove_io(io, SECURE_RECORD, "$SII", &sii_key).map(|_| ()),
        };
        let _ = restore(io, true);
        return Err(e);
    }
    Ok(append.security_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decode an ASCII hex string into bytes.
    fn hex_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        assert!(bytes.len().is_multiple_of(2), "odd hex length");
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            let hi = hex_nibble(chunk[0]);
            let lo = hex_nibble(chunk[1]);
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("bad hex digit {b}"),
        }
    }

    // --- align_to_16 ----------------------------------------------------------

    #[test]
    fn align_to_16_already_aligned_is_unchanged() {
        assert_eq!(align_to_16(0), 0);
        assert_eq!(align_to_16(16), 16);
        assert_eq!(align_to_16(32), 32);
    }

    #[test]
    fn align_to_16_rounds_up_to_next_multiple() {
        assert_eq!(align_to_16(1), 16);
        assert_eq!(align_to_16(15), 16);
        assert_eq!(align_to_16(17), 32);
    }

    // --- sds_entry_total_len --------------------------------------------------

    #[test]
    fn sds_entry_total_len_pads_to_16_boundary() {
        // header=20 + sd=0 = 20 → pad to 32
        assert_eq!(sds_entry_total_len(0), 32);
        // header=20 + sd=12 = 32 → already aligned
        assert_eq!(sds_entry_total_len(12), 32);
        // header=20 + sd=52 = 72 → pad to 80
        assert_eq!(sds_entry_total_len(52), 80);
    }

    #[test]
    fn sdh_hash_matches_reference() {
        // External anchor: SD blob + expected hash captured from a
        // fresh Microsoft `Format-Volume` output (NTFS v3.1
        // reference). 100 bytes, security_id=0x100. This is the
        // canonical system-metafile SD on a fresh-formatted volume
        // (matches `SD_SYSFILE_RW` modulo the leading length /
        // revision bytes).
        let sd_100 = hex_decode("01000480480000005400000000000000140000000200340002000000000014008900120001010000000000051200000000001800890012000102000000000005200000002002000001010000000000051400000001020000000000052000000020020000");
        assert_eq!(sdh_hash(&sd_100), 0x32fee6cb);
    }

    #[test]
    fn sdh_hash_stable_round_trip() {
        // Regression guard: hashing a known multi-byte payload twice
        // must yield the same value, and the algorithm's defining
        // formula (h = rotl(h, 3) + w_le) must be re-derivable from
        // the bytes. If a future commit accidentally swaps endianness
        // or changes the rotation, this test catches it without
        // needing an external dump.
        let bytes: Vec<u8> = (0..40u8).collect();
        let h1 = sdh_hash(&bytes);
        let h2 = sdh_hash(&bytes);
        assert_eq!(h1, h2, "hash must be deterministic");

        // Hand-compute on a 4-byte input.
        let single = [0x01u8, 0x02, 0x03, 0x04];
        // rotl(0, 3) = 0; 0 + 0x04030201_LE = 0x04030201
        assert_eq!(sdh_hash(&single), 0x04030201);

        // Two words: w1 = 0x04030201_LE, h = rotl(0, 3) + w1 = 0x04030201.
        // rotl(0x04030201, 3) = 0x20181008.  w2 = 0x08070605_LE.
        // h2 = 0x20181008 + 0x08070605 = 0x281f160d.
        let two = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(sdh_hash(&two), 0x281f160d);
    }

    #[test]
    fn build_sds_single_entry_layout() {
        // Use a small 72-byte SD-shaped payload. Bytes are arbitrary;
        // this asserts only the framing (header values, padding, mirror).
        let sd: Vec<u8> = (0..72u8).collect();
        let entries = [SdEntry {
            security_id: 0x100,
            sd: &sd,
        }];
        let bytes = build_sds(&entries);

        // Primary copy at offset 0: header + SD = 92 bytes; padded to 96.
        assert_eq!(bytes.len(), SDS_MIRROR_GAP as usize + 96);

        let hash = sdh_hash(&sd);
        assert_eq!(&bytes[0..4], &hash.to_le_bytes());
        assert_eq!(&bytes[4..8], &0x100u32.to_le_bytes());
        assert_eq!(&bytes[8..16], &0u64.to_le_bytes());
        assert_eq!(&bytes[16..20], &92u32.to_le_bytes());
        assert_eq!(&bytes[20..92], &sd[..]);
        // Pad bytes 92..96 zero.
        assert_eq!(&bytes[92..96], &[0u8; 4]);

        // Mirror copy: identical 96 bytes at +0x40000.
        let m = SDS_MIRROR_GAP as usize;
        assert_eq!(&bytes[m..m + 96], &bytes[0..96]);
    }

    // --- sdh_hash: remainder byte paths -----------------------------------

    #[test]
    fn sdh_hash_empty_input_returns_zero() {
        assert_eq!(sdh_hash(&[]), 0);
    }

    #[test]
    fn sdh_hash_single_byte_remainder() {
        // 1 byte, no full 4-byte chunk: buf=[0x42,0,0,0], w=0x42, h=0+0x42=0x42.
        assert_eq!(sdh_hash(&[0x42]), 0x42);
    }

    #[test]
    fn sdh_hash_two_byte_remainder() {
        // [0x01, 0x02]: buf=[0x01,0x02,0,0], w=0x0201, h=0+0x0201=0x0201.
        assert_eq!(sdh_hash(&[0x01, 0x02]), 0x0201);
    }

    #[test]
    fn sdh_hash_three_byte_remainder() {
        // [0x01, 0x02, 0x03]: buf=[0x01,0x02,0x03,0], w=0x00030201.
        assert_eq!(sdh_hash(&[0x01, 0x02, 0x03]), 0x00030201);
    }

    #[test]
    fn sdh_hash_five_bytes_full_chunk_plus_one_remainder() {
        // Bytes 0-3: full chunk → h = rotl(0, 3) + w0 = w0.
        // Byte 4: remainder buf=[b4, 0, 0, 0].
        let bytes = [0x01u8, 0x02, 0x03, 0x04, 0x05];
        let w0: u32 = u32::from_le_bytes([0x01, 0x02, 0x03, 0x04]);
        let h1 = 0u32.rotate_left(3).wrapping_add(w0);
        let w1 = u32::from_le_bytes([0x05, 0, 0, 0]);
        let expected = h1.rotate_left(3).wrapping_add(w1);
        assert_eq!(sdh_hash(&bytes), expected);
    }

    // --- sdh_hash: determinism and stability --------------------------------

    #[test]
    fn sdh_hash_deterministic_for_same_input() {
        let bytes: Vec<u8> = (0..100u8).collect();
        assert_eq!(sdh_hash(&bytes), sdh_hash(&bytes));
    }

    // --- build_sds: edge cases ---------------------------------------------

    #[test]
    fn build_sds_empty_entries_returns_empty_buffer() {
        let bytes = build_sds(&[]);
        assert!(bytes.is_empty());
    }

    #[test]
    fn build_sds_two_entries_sequential_primary_layout() {
        let sd0: Vec<u8> = vec![0xAAu8; 12]; // entry0: 20+12=32 = aligned
        let sd1: Vec<u8> = vec![0xBBu8; 8]; // entry1: 20+8=28 → 32
        let entries = [
            SdEntry {
                security_id: 0x100,
                sd: &sd0,
            },
            SdEntry {
                security_id: 0x101,
                sd: &sd1,
            },
        ];
        let bytes = build_sds(&entries);

        // Entry 0 at offset 0: 32 bytes.
        let hash0 = sdh_hash(&sd0);
        assert_eq!(&bytes[0..4], &hash0.to_le_bytes(), "entry0 hash");
        assert_eq!(&bytes[4..8], &0x100u32.to_le_bytes(), "entry0 security_id");
        assert_eq!(&bytes[8..16], &0u64.to_le_bytes(), "entry0 self-offset");
        assert_eq!(&bytes[16..20], &32u32.to_le_bytes(), "entry0 unpadded size");

        // Entry 1 at offset 32: 32 bytes.
        let hash1 = sdh_hash(&sd1);
        assert_eq!(&bytes[32..36], &hash1.to_le_bytes(), "entry1 hash");
        assert_eq!(
            &bytes[36..40],
            &0x101u32.to_le_bytes(),
            "entry1 security_id"
        );
        assert_eq!(&bytes[40..48], &32u64.to_le_bytes(), "entry1 self-offset");
        assert_eq!(&bytes[48..52], &28u32.to_le_bytes(), "entry1 unpadded size");
    }

    #[test]
    fn build_sds_two_entries_both_mirrors_present() {
        let sd: Vec<u8> = vec![0xCCu8; 12]; // 32-byte padded entry
        let entries = [
            SdEntry {
                security_id: 0x100,
                sd: &sd,
            },
            SdEntry {
                security_id: 0x101,
                sd: &sd,
            },
        ];
        let bytes = build_sds(&entries);
        let m = SDS_MIRROR_GAP as usize;
        // Mirror of entry 0 at +0x40000.
        assert_eq!(&bytes[m..m + 32], &bytes[0..32], "entry0 mirror");
        // Mirror of entry 1 at 32 + 0x40000.
        assert_eq!(&bytes[m + 32..m + 64], &bytes[32..64], "entry1 mirror");
    }

    #[test]
    fn build_sds_entry_offset_field_reflects_primary_position() {
        // The mirror copy must report the same sds_offset as the primary.
        let sd: Vec<u8> = vec![0x11u8; 12];
        let entries = [
            SdEntry {
                security_id: 0x100,
                sd: &sd,
            },
            SdEntry {
                security_id: 0x101,
                sd: &sd,
            },
        ];
        let bytes = build_sds(&entries);
        let m = SDS_MIRROR_GAP as usize;
        // Primary entry1 sds_offset = 32.
        let primary_off = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        // Mirror entry1 sds_offset must also = 32 (NOT 32 + 0x40000).
        let mirror_off = u64::from_le_bytes(bytes[m + 40..m + 48].try_into().unwrap());
        assert_eq!(primary_off, 32);
        assert_eq!(
            mirror_off, 32,
            "mirror sds_offset must equal primary position"
        );
    }

    // --- catalog: reading entries back (#606) ------------------------------

    /// Two entries, 64 and 32 bytes padded, as the formatter lays them, with
    /// their mirrors.
    fn two_entry_stream() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let sd0: Vec<u8> = (0..44u8).collect();
        let sd1: Vec<u8> = vec![0x5Au8; 9];
        let bytes = build_sds(&[
            SdEntry {
                security_id: 0x100,
                sd: &sd0,
            },
            SdEntry {
                security_id: 0x101,
                sd: &sd1,
            },
        ]);
        (bytes, sd0, sd1)
    }

    /// One entry written at `at`, its offset field `logical`: what a later
    /// region's entry, or its mirror, holds.
    fn put_entry(stream: &mut Vec<u8>, at: usize, logical: u64, id: u32, sd: &[u8]) {
        let end = at + 20 + sd.len();
        if stream.len() < end {
            stream.resize(end, 0);
        }
        stream[at..at + 4].copy_from_slice(&sdh_hash(sd).to_le_bytes());
        stream[at + 4..at + 8].copy_from_slice(&id.to_le_bytes());
        stream[at + 8..at + 16].copy_from_slice(&logical.to_le_bytes());
        stream[at + 16..at + 20].copy_from_slice(&((20 + sd.len()) as u32).to_le_bytes());
        stream[at + 20..end].copy_from_slice(sd);
    }

    #[test]
    fn the_catalog_reads_every_copy_with_its_place_and_both_hashes() {
        let (bytes, sd0, sd1) = two_entry_stream();
        let entries: Vec<_> = catalog(&bytes).collect::<Result<_, _>>().unwrap();
        let gap = SDS_MIRROR_GAP;
        let places: Vec<_> = entries
            .iter()
            .map(|e| (e.physical, e.logical, e.security_id, e.copy))
            .collect();
        assert_eq!(
            places,
            [
                (0, 0, 0x100, SdsCopy::Primary),
                (64, 64, 0x101, SdsCopy::Primary),
                (gap, 0, 0x100, SdsCopy::Mirror),
                (gap + 64, 64, 0x101, SdsCopy::Mirror),
            ]
        );
        for e in &entries {
            assert!(e.hash_verified() && e.offset_verified(), "{e:?}");
            assert_eq!(e.stored_hash, e.computed_hash);
        }
        assert_eq!(entries[0].descriptor, &sd0[..]);
        assert_eq!(entries[1].descriptor, &sd1[..]);
        assert_eq!(
            entries[1].declared_len, 29,
            "the unpadded size, not the padded one"
        );
        assert_eq!(mirror_state(&bytes, &entries[0]), MirrorState::Same);
        assert_eq!(find_descriptor(&bytes, 0x101).unwrap(), Some(&sd1[..]));
        assert_eq!(find_descriptor(&bytes, 0x999).unwrap(), None);
    }

    #[test]
    fn an_empty_stream_ends_at_once_and_ends_once() {
        let mut c = catalog(&[]);
        assert!(c.next().is_none());
        assert!(c.next().is_none());
    }

    #[test]
    fn a_zero_region_tail_moves_the_walk_to_the_next_region() {
        let gap = SDS_MIRROR_GAP as usize;
        let sd = vec![0x77u8; 12];
        let mut stream = Vec::new();
        put_entry(&mut stream, 0, 0, 0x100, &sd);
        put_entry(&mut stream, gap, 0, 0x100, &sd);
        put_entry(&mut stream, 2 * gap, 2 * gap as u64, 0x200, &sd);
        put_entry(&mut stream, 3 * gap, 2 * gap as u64, 0x200, &sd);
        let found: Vec<_> = catalog(&stream)
            .map(|e| {
                let e = e.unwrap();
                (e.physical, e.security_id, e.copy, e.offset_verified())
            })
            .collect();
        assert_eq!(
            found,
            [
                (0, 0x100, SdsCopy::Primary, true),
                (gap as u64, 0x100, SdsCopy::Mirror, true),
                (2 * gap as u64, 0x200, SdsCopy::Primary, true),
                (3 * gap as u64, 0x200, SdsCopy::Mirror, true),
            ]
        );
        assert_eq!(find_descriptor(&stream, 0x200).unwrap(), Some(&sd[..]));
    }

    #[test]
    fn an_entry_crossing_its_region_is_a_located_error_and_the_walk_stops() {
        let gap = SDS_MIRROR_GAP as usize;
        let mut stream = vec![0u8; gap + 64];
        // 20 header bytes and gap - 12 descriptor bytes end 8 bytes past
        // the region, inside its mirror.
        put_entry(&mut stream, 0, 0, 0x100, &vec![0x11; gap - 12]);
        let mut c = catalog(&stream);
        assert_eq!(
            c.next(),
            Some(Err(CatalogError {
                kind: CatalogErrorKind::CrossesRegion,
                at: 0,
            }))
        );
        assert!(c.next().is_none(), "an error ends the walk, once");
    }

    #[test]
    fn bytes_after_a_regions_last_entry_must_be_padding() {
        let gap = SDS_MIRROR_GAP as usize;
        let mut stream = Vec::new();
        put_entry(&mut stream, 0, 0, 0x100, &[0x11; 12]);
        stream.resize(gap + 64, 0);
        stream[gap - 8] = 1;
        let mut c = catalog(&stream);
        assert!(matches!(c.next(), Some(Ok(e)) if e.security_id == 0x100));
        assert_eq!(
            c.next(),
            Some(Err(CatalogError {
                kind: CatalogErrorKind::NotPadding,
                at: (gap - 16) as u64,
            }))
        );
        assert!(c.next().is_none());
    }

    #[test]
    fn a_truncated_entry_is_an_error_and_a_short_length_is_refused() {
        let (bytes, _, _) = two_entry_stream();
        let mut c = catalog(&bytes[..64 + 24]);
        assert!(matches!(c.next(), Some(Ok(e)) if e.security_id == 0x100));
        assert_eq!(
            c.next(),
            Some(Err(CatalogError {
                kind: CatalogErrorKind::Truncated,
                at: 64,
            }))
        );
        assert!(c.next().is_none());
        let mut short = bytes.clone();
        short[16..20].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            catalog(&short).next(),
            Some(Err(CatalogError {
                kind: CatalogErrorKind::LengthBelowHeader,
                at: 0,
            }))
        );
    }

    #[test]
    fn a_torn_primary_is_read_from_its_mirror_and_never_invented() {
        let (bytes, sd0, _) = two_entry_stream();
        let mut torn = bytes.clone();
        torn[20] ^= 0xff;
        let entries: Vec<_> = catalog(&torn).collect::<Result<_, _>>().unwrap();
        assert!(!entries[0].hash_verified(), "the torn primary is visible");
        assert!(entries[2].hash_verified(), "its mirror still verifies");
        assert_eq!(mirror_state(&torn, &entries[0]), MirrorState::Different);
        assert_eq!(find_descriptor(&torn, 0x100).unwrap(), Some(&sd0[..]));
        // Both copies torn: no descriptor is chosen.
        let gap = SDS_MIRROR_GAP as usize;
        torn[gap + 20] ^= 0xff;
        assert_eq!(
            find_descriptor(&torn, 0x100),
            Err(CatalogError {
                kind: CatalogErrorKind::Unverified,
                at: 0,
            })
        );
        // A mirror the stream does not reach is missing, not the same.
        let first = catalog(&bytes[..SDS_MIRROR_GAP as usize])
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            mirror_state(&bytes[..SDS_MIRROR_GAP as usize], &first),
            MirrorState::Missing
        );
    }

    #[test]
    fn a_wrong_offset_field_is_visible_beside_a_good_hash() {
        let (bytes, _, _) = two_entry_stream();
        let mut moved = bytes.clone();
        moved[8..16].copy_from_slice(&999u64.to_le_bytes());
        let first = catalog(&moved).next().unwrap().unwrap();
        assert!(first.hash_verified());
        assert!(!first.offset_verified());
    }

    // --- resolving a security id through $SII (#1586, ACCESS-02) ----------

    /// The 20-byte value a `$SII` entry carries for the entry at `at`.
    fn sii_value(stream: &[u8], at: usize) -> Vec<u8> {
        stream[at..at + 20].to_vec()
    }

    /// Two `$SDS` entries carry id 0x100. A scan by id takes the first;
    /// Windows takes the one `$SII` points at, so the reader does too.
    #[test]
    fn a_security_id_is_read_where_sii_points_not_at_the_first_match() {
        let first: Vec<u8> = (0..44u8).collect();
        let second: Vec<u8> = vec![0x5Au8; 9];
        let stream = build_sds(&[
            SdEntry {
                security_id: 0x100,
                sd: &first,
            },
            SdEntry {
                security_id: 0x100,
                sd: &second,
            },
        ]);
        assert_eq!(find_descriptor(&stream, 0x100).unwrap(), Some(&first[..]));
        let at = sds_entry_total_len(first.len());
        let sii = SiiEntry::parse(&sii_value(&stream, at)).expect("a 20-byte value");
        assert_eq!(sii.security_id, 0x100);
        assert_eq!(sii.offset, at as u64);
        assert_eq!(descriptor_for_sii(&stream, &sii), Ok(&second[..]));
    }

    #[test]
    fn a_sii_value_of_the_wrong_length_is_not_parsed() {
        assert_eq!(SiiEntry::parse(&[0u8; 19]), None);
        assert_eq!(SiiEntry::parse(&[0u8; 21]), None);
    }

    /// `$SII` points at a torn primary: its verified mirror is read.
    /// Both torn: nothing is chosen, and the primary's offset is named.
    #[test]
    fn a_torn_primary_behind_sii_is_read_from_its_mirror_and_never_invented() {
        let (bytes, sd0, _) = two_entry_stream();
        let sii = SiiEntry::parse(&sii_value(&bytes, 0)).unwrap();
        let mut torn = bytes.clone();
        torn[20] ^= 0xff;
        assert_eq!(descriptor_for_sii(&torn, &sii), Ok(&sd0[..]));
        torn[SDS_MIRROR_GAP as usize + 20] ^= 0xff;
        assert_eq!(
            descriptor_for_sii(&torn, &sii),
            Err(CatalogError {
                kind: CatalogErrorKind::Unverified,
                at: 0,
            })
        );
    }

    /// The entry `$SII` points at must be the one it describes: another
    /// id, hash or length there is a conflict, refused and located.
    #[test]
    fn a_sii_value_that_disagrees_with_the_entry_it_points_at_is_refused() {
        let (bytes, _, _) = two_entry_stream();
        let good = sii_value(&bytes, 0);
        for (field, at) in [("hash", 0usize), ("id", 4), ("length", 16)] {
            let mut v = good.clone();
            v[at] ^= 1;
            let sii = SiiEntry::parse(&v).unwrap();
            assert_eq!(
                descriptor_for_sii(&bytes, &sii),
                Err(CatalogError {
                    kind: CatalogErrorKind::Unverified,
                    at: 0,
                }),
                "a changed {field}"
            );
        }
        // An offset past the stream, or into a mirror region, names
        // the offset and reads nothing.
        for off in [bytes.len() as u64 + 16, SDS_MIRROR_GAP] {
            let mut v = good.clone();
            v[8..16].copy_from_slice(&off.to_le_bytes());
            let sii = SiiEntry::parse(&v).unwrap();
            assert_eq!(
                descriptor_for_sii(&bytes, &sii).map_err(|e| e.at),
                Err(off),
                "offset {off:#x}"
            );
        }
    }
    // --- plan_add -------------------------------------------------------------

    fn valid_sd() -> Vec<u8> {
        crate::mkfs::SD_SYSFILE_RW.to_vec()
    }

    /// The same descriptor with the first ACE's mask changed: still valid,
    /// other bytes.
    fn other_valid_sd() -> Vec<u8> {
        let mut sd = valid_sd();
        sd[0x20] = 0x89;
        sd
    }

    #[test]
    fn plan_add_appends_after_the_last_entry_with_the_next_id() {
        let (stream, _, _) = two_entry_stream();
        let sd = valid_sd();
        let SdsAddPlan::Append(a) = plan_add(&stream, &sd).unwrap() else {
            panic!("a new descriptor is appended");
        };
        assert_eq!(a.security_id, 0x102);
        // sd0 ends at 64, sd1 (20 + 9 = 29 bytes) pads to 96.
        assert_eq!(a.offset, 96);
        assert_eq!(a.mirror_offset(), 96 + SDS_MIRROR_GAP);
        assert_eq!(a.hash(), sdh_hash(&sd));
        assert_eq!(&a.entry[20..], &sd[..]);
        assert_eq!(a.entry.len(), 20 + sd.len());
        assert_eq!(a.sii_key(), 0x102u32.to_le_bytes());
        let mut sdh = sdh_hash(&sd).to_le_bytes().to_vec();
        sdh.extend_from_slice(&0x102u32.to_le_bytes());
        assert_eq!(a.sdh_key().to_vec(), sdh);
        assert_eq!(&a.index_value()[..], &a.entry[..20]);
    }

    #[test]
    fn plan_add_to_an_empty_stream_starts_at_0x100() {
        let SdsAddPlan::Append(a) = plan_add(&[], &valid_sd()).unwrap() else {
            panic!("appended");
        };
        assert_eq!((a.security_id, a.offset), (0x100, 0));
    }

    #[test]
    fn an_applied_entry_reads_back_and_is_then_deduplicated() {
        let (mut stream, sd0, sd1) = two_entry_stream();
        let before = stream.clone();
        let sd = valid_sd();
        let SdsAddPlan::Append(a) = plan_add(&stream, &sd).unwrap() else {
            panic!("appended");
        };
        a.apply(&mut stream);
        let entries: Vec<_> = catalog(&stream).collect::<Result<_, _>>().unwrap();
        assert!(entries
            .iter()
            .all(|e| e.hash_verified() && e.offset_verified()));
        assert_eq!(find_descriptor(&stream, 0x102).unwrap(), Some(&sd[..]));
        assert_eq!(find_descriptor(&stream, 0x100).unwrap(), Some(&sd0[..]));
        assert_eq!(find_descriptor(&stream, 0x101).unwrap(), Some(&sd1[..]));
        let new = entries.iter().find(|e| e.security_id == 0x102).unwrap();
        assert_eq!(mirror_state(&stream, new), MirrorState::Same);
        // Only the two padded copies changed.
        for (i, (b, s)) in before.iter().zip(&stream).enumerate() {
            let padded = align_to_16(a.entry.len()) as u64;
            let in_copy = |base: u64| (base..base + padded).contains(&(i as u64));
            if !in_copy(a.offset) && !in_copy(a.mirror_offset()) {
                assert_eq!(b, s, "byte {i:#x} outside the new entry changed");
            }
        }
        // The same bytes again are the stored id, not a second entry.
        assert_eq!(
            plan_add(&stream, &sd).unwrap(),
            SdsAddPlan::Existing { security_id: 0x102 }
        );
        // Different bytes are a new entry, even if the hash were shared.
        let SdsAddPlan::Append(b) = plan_add(&stream, &other_valid_sd()).unwrap() else {
            panic!("appended");
        };
        let padded = align_to_16(20 + sd.len()) as u64;
        assert_eq!((b.security_id, b.offset), (0x103, 96 + padded));
    }

    #[test]
    fn a_hash_match_with_other_bytes_is_not_a_duplicate() {
        let sd = valid_sd();
        let mut stream = Vec::new();
        // An entry that claims sd's hash but holds other bytes: its stored
        // hash does not verify, so it is a conflict, never a dedup target.
        put_entry(&mut stream, 0, 0, 0x100, &other_valid_sd());
        stream[0..4].copy_from_slice(&sdh_hash(&sd).to_le_bytes());
        let mirror = stream.clone();
        stream.resize(SDS_MIRROR_GAP as usize, 0);
        stream.extend_from_slice(&mirror);
        assert_eq!(plan_add(&stream, &sd), Err(SdsAddError::Conflict { at: 0 }));
    }

    #[test]
    fn an_entry_that_would_cross_its_region_goes_to_the_next_primary_region() {
        let gap = SDS_MIRROR_GAP as usize;
        let mut stream = Vec::new();
        // One entry ending 32 bytes before the region's end.
        let filler = vec![0x11u8; gap - 32 - 20];
        put_entry(&mut stream, 0, 0, 0x100, &filler);
        let primary = stream.clone();
        stream.resize(gap, 0);
        stream.extend_from_slice(&primary);
        let sd = valid_sd();
        let SdsAddPlan::Append(a) = plan_add(&stream, &sd).unwrap() else {
            panic!("appended");
        };
        assert_eq!((a.security_id, a.offset), (0x101, 2 * SDS_MIRROR_GAP));
        a.apply(&mut stream);
        assert_eq!(
            stream.len() as u64,
            3 * SDS_MIRROR_GAP + align_to_16(20 + sd.len()) as u64
        );
        assert_eq!(find_descriptor(&stream, 0x101).unwrap(), Some(&sd[..]));
        assert_eq!(find_descriptor(&stream, 0x100).unwrap(), Some(&filler[..]));
    }

    #[test]
    fn invalid_or_oversized_descriptors_are_refused() {
        let (stream, _, _) = two_entry_stream();
        let mut bad = valid_sd();
        bad[4..8].copy_from_slice(&0xFFFFu32.to_le_bytes()); // owner past the end
        assert!(matches!(
            plan_add(&stream, &bad),
            Err(SdsAddError::Descriptor(_))
        ));
        assert!(matches!(
            plan_add(&stream, &[]),
            Err(SdsAddError::Descriptor(_))
        ));
    }

    #[test]
    fn a_damaged_or_torn_stream_is_refused_not_appended_to() {
        let (stream, _, _) = two_entry_stream();
        let sd = valid_sd();
        let mut torn = stream.clone();
        torn[20] ^= 0xff;
        assert_eq!(plan_add(&torn, &sd), Err(SdsAddError::Conflict { at: 0 }));
        let mut mirror_differs = stream.clone();
        mirror_differs[SDS_MIRROR_GAP as usize + 20] ^= 0xff;
        assert_eq!(
            plan_add(&mirror_differs, &sd),
            Err(SdsAddError::Conflict { at: 0 })
        );
        let mut moved = stream.clone();
        moved[8..16].copy_from_slice(&999u64.to_le_bytes());
        assert_eq!(plan_add(&moved, &sd), Err(SdsAddError::Conflict { at: 0 }));
        // A primary whose mirror the stream does not reach is a conflict.
        assert_eq!(
            plan_add(&stream[..64 + 32], &sd),
            Err(SdsAddError::Conflict { at: 0 })
        );
        // A walk error is passed on with its location.
        let mut crossing = Vec::new();
        put_entry(
            &mut crossing,
            0,
            0,
            0x100,
            &vec![0x11; SDS_MIRROR_GAP as usize - 12],
        );
        assert_eq!(
            plan_add(&crossing, &sd),
            Err(SdsAddError::Catalog(CatalogError {
                kind: CatalogErrorKind::CrossesRegion,
                at: 0,
            }))
        );
    }

    #[test]
    fn the_last_security_id_cannot_be_exceeded() {
        let mut stream = Vec::new();
        put_entry(&mut stream, 0, 0, u32::MAX, &[0x11; 12]);
        let primary = stream.clone();
        stream.resize(SDS_MIRROR_GAP as usize, 0);
        stream.extend_from_slice(&primary);
        assert_eq!(
            plan_add(&stream, &valid_sd()),
            Err(SdsAddError::IdsExhausted)
        );
    }

    // --- add_io -----------------------------------------------------------------

    mod add_io {
        use super::super::*;
        use crate::block_io::BlockIo;
        use crate::test_image::ScratchVolume;

        const SIZE: u64 = 16 * 1024 * 1024;

        fn fresh() -> ScratchVolume {
            let mut dev = ScratchVolume::new("sds-add", SIZE);
            crate::mkfs::format_filesystem(
                &mut dev as &mut dyn BlockIo,
                SIZE,
                4096,
                4096,
                Some("SDSADD"),
                Some(0x5D5A_DD00),
            )
            .expect("format_filesystem");
            dev
        }

        /// A self-relative descriptor: owner S-1-5-32-`rid`, group
        /// S-1-5-18, an empty DACL. Each `rid` gives different bytes.
        fn sd(rid: u32) -> Vec<u8> {
            let mut b = vec![1u8, 0, 0x04, 0x80];
            b.extend_from_slice(&20u32.to_le_bytes()); // owner
            b.extend_from_slice(&36u32.to_le_bytes()); // group
            b.extend_from_slice(&0u32.to_le_bytes()); // SACL
            b.extend_from_slice(&48u32.to_le_bytes()); // DACL
            b.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5]);
            b.extend_from_slice(&32u32.to_le_bytes());
            b.extend_from_slice(&rid.to_le_bytes());
            b.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5]);
            b.extend_from_slice(&18u32.to_le_bytes());
            b.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]);
            b
        }

        fn sds_stream(dev: &mut ScratchVolume) -> Vec<u8> {
            crate::read::read_attribute_value_if_present(
                dev,
                SECURE_RECORD,
                crate::attr_io::AttrType::Data,
                Some("$SDS"),
            )
            .unwrap()
            .unwrap()
        }

        fn assert_clean(dev: &mut ScratchVolume) {
            let report = crate::fsck::check_io(dev).unwrap();
            assert!(report.findings.is_empty(), "{:?}", report.findings);
        }

        #[test]
        fn a_descriptor_already_stored_is_reused_and_nothing_is_written() {
            let mut dev = fresh();
            let stream = sds_stream(&mut dev);
            let first = catalog(&stream).next().unwrap().unwrap();
            let stored = first.descriptor.to_vec();
            let id = first.security_id;
            let before = dev.snapshot();
            assert_eq!(add_io(&mut dev, &stored).unwrap(), id);
            dev.assert_unchanged(&before, "a dedup writes nothing");
        }

        #[test]
        fn an_appended_descriptor_is_indexed_and_a_file_resolves_to_it() {
            let mut dev = fresh();
            let wanted = sd(545);
            let id = add_io(&mut dev, &wanted).unwrap();
            assert_eq!(id, 0x101);
            // `$SDS` now holds it, verified, mirrored, and a second add
            // finds it rather than appending again.
            let stream = sds_stream(&mut dev);
            assert_eq!(find_descriptor(&stream, id).unwrap(), Some(&wanted[..]));
            assert_eq!(
                plan_add(&stream, &wanted).unwrap(),
                SdsAddPlan::Existing { security_id: id }
            );
            let before = dev.snapshot();
            assert_eq!(add_io(&mut dev, &wanted).unwrap(), id);
            dev.assert_unchanged(&before, "the second add is a dedup");
            // `set_security_id_io` accepts only an id `$SII` holds.
            crate::write::create_file_io(&mut dev, "/", "f.txt").unwrap();
            crate::write::set_security_id_io(&mut dev, "/f.txt", id).unwrap();
            assert_eq!(file_descriptor_io(&mut dev, "/f.txt").unwrap(), wanted);
            // `$SDH` is keyed by hash, then id.
            let mut sdh_key = sdh_hash(&wanted).to_le_bytes().to_vec();
            sdh_key.extend_from_slice(&id.to_le_bytes());
            let keys = crate::view_index::keys_io(&mut dev, SECURE_RECORD, "$SDH").unwrap();
            assert!(keys.iter().any(|(k, _)| *k == sdh_key), "{keys:?}");
            assert_clean(&mut dev);
        }

        /// A descriptor of about `aces` × 24 bytes: [`sd`]'s owner and
        /// group, and a DACL of `aces` grants to S-1-5-32-`rid`.
        fn big_sd(rid: u32, aces: usize) -> Vec<u8> {
            let mut b = sd(rid);
            b.truncate(48);
            let acl_len = 8 + aces * 24;
            b.extend_from_slice(&[2, 0]);
            b.extend_from_slice(&(acl_len as u16).to_le_bytes());
            b.extend_from_slice(&(aces as u16).to_le_bytes());
            b.extend_from_slice(&[0, 0]);
            for _ in 0..aces {
                b.extend_from_slice(&[0, 0]);
                b.extend_from_slice(&24u16.to_le_bytes());
                b.extend_from_slice(&0x1F01FFu32.to_le_bytes());
                b.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5]);
                b.extend_from_slice(&32u32.to_le_bytes());
                b.extend_from_slice(&rid.to_le_bytes());
            }
            b
        }

        /// `$SDS`'s allocated length, from its attribute header.
        fn sds_allocated(dev: &mut ScratchVolume) -> u64 {
            let (_, record) = crate::mft_io::read_mft_record_io(dev, SECURE_RECORD).unwrap();
            let loc = crate::attr_io::find_attribute(
                &record,
                crate::attr_io::AttrType::Data,
                Some("$SDS"),
            )
            .unwrap();
            let a = loc.attr_offset;
            u64::from_le_bytes(record[a + 0x28..a + 0x30].try_into().unwrap())
        }

        /// Every primary in `stream`: (id, offset), all verified and
        /// mirrored, and `$SII` and `$SDH` each hold exactly one key per
        /// entry, `$SDH`'s the hash recomputed from the descriptor.
        fn assert_indexed(dev: &mut ScratchVolume) -> Vec<(u32, u64)> {
            let stream = sds_stream(dev);
            let mut at = Vec::new();
            let mut sii_want = Vec::new();
            let mut sdh_want = Vec::new();
            for e in catalog(&stream) {
                let e = e.unwrap();
                if e.copy != SdsCopy::Primary {
                    continue;
                }
                assert!(
                    e.hash_verified() && e.offset_verified(),
                    "{:#x}",
                    e.physical
                );
                assert_eq!(mirror_state(&stream, &e), MirrorState::Same);
                // Windows' rule: an entry never starts in a mirror region.
                assert!((e.physical / SDS_MIRROR_GAP).is_multiple_of(2));
                at.push((e.security_id, e.physical));
                sii_want.push(e.security_id.to_le_bytes().to_vec());
                let mut k = sdh_hash(e.descriptor).to_le_bytes().to_vec();
                k.extend_from_slice(&e.security_id.to_le_bytes());
                sdh_want.push(k);
            }
            let keys = |dev: &mut ScratchVolume, index| -> Vec<Vec<u8>> {
                let mut k: Vec<_> = crate::view_index::keys_io(dev, SECURE_RECORD, index)
                    .unwrap()
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect();
                k.sort();
                k
            };
            sii_want.sort();
            sdh_want.sort();
            assert_eq!(keys(dev, "$SII"), sii_want);
            assert_eq!(keys(dev, "$SDH"), sdh_want);
            at
        }

        fn spilled(dev: &mut ScratchVolume, index: &str) -> bool {
            let (_, record) = crate::mft_io::read_mft_record_io(dev, SECURE_RECORD).unwrap();
            crate::view_index::spilled(&record, index).unwrap()
        }

        /// Appends grow `$SDS` a region pair at a time: first to the end of
        /// the first pair (mkfs allocates its primary region and one
        /// cluster), then into a new 256 KiB primary region and its mirror,
        /// with no entry crossing a region, every earlier entry at the
        /// offset it had, and `$SII` and `$SDH` indexing every entry.
        #[test]
        fn appends_grow_the_store_by_region_pairs_and_keep_every_offset() {
            let mut dev = fresh();
            let gap = SDS_MIRROR_GAP;
            assert!(sds_allocated(&mut dev) < 2 * gap);
            let mut added = Vec::new();
            let mut before_growth = Vec::new();
            while sds_allocated(&mut dev) < 4 * gap {
                if sds_allocated(&mut dev) == 2 * gap && before_growth.is_empty() {
                    before_growth = assert_indexed(&mut dev);
                }
                let rid = 2000 + added.len() as u32;
                let bytes = big_sd(rid, 680);
                let id = add_io(&mut dev, &bytes).unwrap();
                added.push((id, bytes));
                assert!(added.len() < 64, "never grew into a second pair");
            }
            assert_eq!(sds_allocated(&mut dev), 4 * gap);
            let after = assert_indexed(&mut dev);
            assert!(!before_growth.is_empty(), "the first pair was never filled");
            assert_eq!(&after[..before_growth.len()], &before_growth[..]);
            // The entry that grew it starts the second primary region.
            let (last_id, last_at) = *after.last().unwrap();
            assert_eq!(last_at, 2 * gap);
            assert_eq!(last_id, added.last().unwrap().0);
            let stream = sds_stream(&mut dev);
            assert!(stream.len() as u64 > 3 * gap);
            for (id, bytes) in &added {
                assert_eq!(find_descriptor(&stream, *id).unwrap(), Some(&bytes[..]));
            }
            // A byte-identical descriptor from before the growth is reused.
            let before = dev.snapshot();
            assert_eq!(add_io(&mut dev, &added[0].1).unwrap(), added[0].0);
            dev.assert_unchanged(&before, "a dedup after growth writes nothing");
            assert_clean(&mut dev);
        }

        #[test]
        fn a_volume_with_no_free_run_for_the_growth_refuses_unchanged() {
            let mut dev = fresh();
            let bm = crate::bitmap::locate_bitmap_io(&mut dev).unwrap();
            // Take every other free cluster: single clusters stay free for
            // the indexes, but no run of two is left for the growth.
            let mut at = 0;
            while let Some(lcn) = crate::bitmap::find_free_run_io(&mut dev, &bm, 2, at).unwrap() {
                crate::bitmap::allocate_io(&mut dev, &bm, lcn + 1, 1).unwrap();
                at = lcn + 2;
            }
            let mut added = 0;
            let refusal = loop {
                match add_io(&mut dev, &sd(3000 + added)) {
                    Ok(_) => added += 1,
                    Err(e) => break e,
                }
                assert!(added < 1000, "never refused");
            };
            assert_eq!(refusal.kind(), crate::error::Error::no_space("").kind());
            let before = dev.snapshot();
            assert!(add_io(&mut dev, &sd(99_999)).is_err());
            dev.assert_unchanged(&before, "a refused growth writes nothing");
        }

        /// Passes everything through to `inner`, except that write number
        /// `fail_at` (counting from 1) fails, once.
        struct FailOnce<'a> {
            inner: &'a mut ScratchVolume,
            writes: usize,
            fail_at: usize,
        }

        impl BlockIo for FailOnce<'_> {
            fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
                self.inner.read_exact_at(offset, buf)
            }
            fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
                self.writes += 1;
                if self.writes == self.fail_at {
                    return Err(format!("write {} fails, as asked", self.writes));
                }
                self.inner.write_all_at(offset, buf)
            }
            fn size(&self) -> u64 {
                self.inner.size()
            }
            fn sync(&mut self) -> Result<(), String> {
                self.inner.sync()
            }
        }

        /// Add `wanted` with write 1, 2, ... failing in turn until one
        /// succeeds. Each failure leaves the volume reading as it did: the
        /// same `$SDS`, `$SII` and `$SDH`, nothing for `fsck` to find, and
        /// no byte changed outside `$Secure`'s own record (the INDX blocks
        /// and `$Bitmap` included). Inside it, putting the record back
        /// advances its update sequence number, as every record write does.
        /// A failure before the record was written leaves every byte as it
        /// was. Returns the id and how many writes could fail.
        fn io_writes_first(fail_at: &str) -> bool {
            fail_at.starts_with("1 ")
        }

        fn add_failing_at_each_write(dev: &mut ScratchVolume, wanted: &[u8]) -> (u32, usize) {
            let image = dev.read(0, SIZE as usize);
            let stream = sds_stream(dev);
            let sii = crate::view_index::keys_io(dev, SECURE_RECORD, "$SII").unwrap();
            let sdh = crate::view_index::keys_io(dev, SECURE_RECORD, "$SDH").unwrap();
            let (params, _) = crate::mft_io::read_mft_record_io(dev, SECURE_RECORD).unwrap();
            let rec = crate::mft_io::mft_record_offset_io(dev, &params, SECURE_RECORD).unwrap();
            let rec_end = rec + params.file_record_size;
            let mut fail_at = 1;
            loop {
                let mut io = FailOnce {
                    inner: dev,
                    writes: 0,
                    fail_at,
                };
                match add_io(&mut io, wanted) {
                    Ok(id) => return (id, fail_at - 1),
                    Err(e) => {
                        let fail_at = format!("{fail_at} ({e})");
                        let now = dev.read(0, SIZE as usize);
                        let outside = (0..image.len())
                            .find(|&i| image[i] != now[i] && !(rec..rec_end).contains(&(i as u64)));
                        assert_eq!(outside, None, "write {fail_at} failed");
                        if io_writes_first(&fail_at) {
                            assert!(image == now, "write 1 failed: a byte changed");
                        }
                        assert_eq!(sds_stream(dev), stream, "write {fail_at} failed");
                        let keys = |dev: &mut ScratchVolume, index| {
                            crate::view_index::keys_io(dev, SECURE_RECORD, index).unwrap()
                        };
                        assert_eq!(keys(dev, "$SII"), sii, "write {fail_at} failed");
                        assert_eq!(keys(dev, "$SDH"), sdh, "write {fail_at} failed");
                        assert_clean(dev);
                    }
                }
                fail_at += 1;
                assert!(fail_at < 200, "never succeeded");
            }
        }

        #[test]
        fn a_write_that_fails_at_any_step_leaves_the_volume_as_it_was() {
            let mut dev = fresh();
            let wanted = sd(545);
            let (id, could_fail) = add_failing_at_each_write(&mut dev, &wanted);
            assert!(could_fail > 3, "only {could_fail} writes could fail");
            assert_eq!(id, 0x101);
            let stream = sds_stream(&mut dev);
            assert_eq!(find_descriptor(&stream, id).unwrap(), Some(&wanted[..]));
            assert_clean(&mut dev);
        }

        /// The same, with `$SII` and `$SDH` both spilled into
        /// `$INDEX_ALLOCATION`: the new keys go into INDX leaves, which may
        /// split, and a failure puts every block back. Then once more on an
        /// add that also grows `$SDS` into a new region pair, so the
        /// `$Bitmap` allocation and the new runs are put back as well.
        #[test]
        fn a_failed_write_with_spilled_indexes_and_a_growth_leaves_the_volume_as_it_was() {
            let mut dev = fresh();
            let mut rid = 4000;
            while !(spilled(&mut dev, "$SII") && spilled(&mut dev, "$SDH")) {
                add_io(&mut dev, &sd(rid)).unwrap();
                rid += 1;
                assert!(rid < 4500, "the indexes never spilled");
            }
            // Keys on both sides of what is there, so they land in leaves.
            for _ in 0..3 {
                let (id, could_fail) = add_failing_at_each_write(&mut dev, &sd(rid));
                assert!(could_fail > 3, "only {could_fail} writes could fail");
                assert!(id > 0x100);
                rid += 1;
            }
            assert_indexed(&mut dev);
            assert_clean(&mut dev);
            // Fill the first pair with large entries until the next one
            // grows the store, then fail that add at each write.
            let next =
                |dev: &mut ScratchVolume, bytes: &[u8]| match plan_add(&sds_stream(dev), bytes)
                    .unwrap()
                {
                    SdsAddPlan::Append(a) => a,
                    SdsAddPlan::Existing { .. } => unreachable!("a new descriptor"),
                };
            loop {
                let bytes = big_sd(rid, 680);
                let a = next(&mut dev, &bytes);
                if a.offset >= 2 * SDS_MIRROR_GAP {
                    break;
                }
                add_io(&mut dev, &bytes).unwrap();
                rid += 1;
            }
            assert_eq!(sds_allocated(&mut dev), 2 * SDS_MIRROR_GAP);
            let bytes = big_sd(rid, 680);
            let (id, could_fail) = add_failing_at_each_write(&mut dev, &bytes);
            assert!(could_fail > 4, "only {could_fail} writes could fail");
            assert_eq!(sds_allocated(&mut dev), 4 * SDS_MIRROR_GAP);
            let at = assert_indexed(&mut dev);
            assert_eq!(at.last(), Some(&(id, 2 * SDS_MIRROR_GAP)));
            assert_clean(&mut dev);
        }

        #[test]
        fn an_invalid_or_oversized_descriptor_leaves_the_volume_unchanged() {
            let mut dev = fresh();
            let before = dev.snapshot();
            let mut bad = sd(7);
            bad[4..8].copy_from_slice(&0xFFu32.to_le_bytes());
            assert!(add_io(&mut dev, &bad).is_err());
            let mut huge = sd(7);
            huge.resize(SDS_MIRROR_GAP as usize, 0);
            assert!(add_io(&mut dev, &huge).is_err());
            dev.assert_unchanged(&before, "a refused descriptor writes nothing");
        }
    }
}
