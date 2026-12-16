//! Physical carving of `FILE` records and `INDX` blocks, and the
//! relationships rebuilt from them, for a volume with no `$MFT` map to trust
//! (#1393).
//!
//! Nothing here is authoritative. A candidate is bytes that look like a
//! record where a record could start: it may be stale, a mirror's copy, or a
//! record image inside some file's data. Competing candidates are all kept
//! and reported, never chosen between, and a reconstruction is never
//! complete. A record whose signature is lost is not found.

use super::{inspect_file_record, AttributeValue, NtfsPrimitiveAPI, RecordEvidence};
use super::{RunOutsideVolume, MAX_RECORD_BYTES};
use crate::error::Error;
use crate::mft_io::{self, BootParams};
use std::collections::BTreeMap;

/// The most one call scans, whatever the request asks.
pub const MAX_CARVE_BYTES: u64 = 64 * 1024 * 1024;
/// The most candidates, records and index blocks together, one call keeps.
pub const MAX_CARVE_ITEMS: usize = 65_536;
const CHUNK_BYTES: u64 = 1024 * 1024;
/// The record numbers all cross-links together may list: overlapping claims
/// from damaged records could otherwise grow with their square.
const MAX_CROSS_LINK_RECORDS: usize = 4 * MAX_CARVE_ITEMS;
const REFERENCE_MASK: u64 = 0x0000_ffff_ffff_ffff;

/// The span of the volume to scan, and the bounds of one call.
#[derive(Clone, Copy, Debug)]
pub struct CarveRequest {
    /// The first byte to look at, rounded up to where a record could start.
    pub start: u64,
    /// The byte to stop before; clamped to the volume's end.
    pub end: u64,
    /// The bytes one call advances over, at most [`MAX_CARVE_BYTES`].
    pub max_bytes: u64,
    /// The candidates one call keeps, at most [`MAX_CARVE_ITEMS`].
    pub max_items: usize,
}

impl CarveRequest {
    /// `start..end` under the largest bounds one call takes.
    pub fn new(start: u64, end: u64) -> Self {
        Self {
            start,
            end,
            max_bytes: MAX_CARVE_BYTES,
            max_items: MAX_CARVE_ITEMS,
        }
    }
}

/// Where a candidate lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarveSource {
    /// In the records the boot sector says `$MFTMirr` holds.
    Mirror,
    /// Anywhere else on the volume.
    Volume,
}

/// Bytes signed `FILE` or `BAAD`. Damage is in the evidence's issues.
#[derive(Clone, Debug)]
pub struct CarvedRecord {
    pub source: CarveSource,
    pub evidence: RecordEvidence,
}

/// One name an `INDX` entry holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarvedIndexEntry {
    pub child_record: u64,
    pub child_sequence: u16,
    pub parent_record: u64,
    pub parent_sequence: u16,
    pub namespace: u8,
    pub name: String,
}

/// Bytes signed `INDX`. A block that fails its fixups or whose entries do
/// not walk says why, and holds only the entries before the damage. A view
/// index's block holds no file names and gives no entry.
#[derive(Clone, Debug)]
pub struct CarvedIndexBlock {
    pub offset: u64,
    pub entries: Vec<CarvedIndexEntry>,
    pub issues: Vec<String>,
}

/// What one bounded call found.
#[derive(Clone, Debug)]
pub struct CarveScan {
    pub records: Vec<CarvedRecord>,
    pub index_blocks: Vec<CarvedIndexBlock>,
    /// Byte ranges that could not be read, as `(offset, length)`.
    pub unreadable: Vec<(u64, u64)>,
    /// Where the next call goes on; `None` when the span is done.
    pub next: Option<u64>,
}

/// What the candidates say about a record another structure refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceState {
    /// One in-use base record, with the sequence referred to.
    Present,
    /// In-use candidates exist, none with the sequence referred to.
    StaleSequence,
    /// Only candidates not in use claim the number.
    NotInUse,
    /// No readable candidate claims the number.
    Missing,
    /// Candidates that differ all match; none is chosen.
    Ambiguous,
    /// A parent that is not a directory.
    NotDirectory,
}

/// One record number claimed by more than one candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotConflict {
    pub record: u64,
    pub offsets: Vec<u64>,
    /// Whether every candidate holds the same bytes, as a mirror's copy does.
    pub identical: bool,
}

/// A `$FILE_NAME` of an in-use candidate, and the state of its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameLink {
    /// The base record the name belongs to.
    pub record: u64,
    /// The candidate holding the name.
    pub offset: u64,
    pub parent_record: u64,
    pub parent_sequence: u16,
    pub name: String,
    pub parent: ReferenceState,
}

/// What an index entry's child says about the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexState {
    /// The child is present and holds this name under this parent.
    Corroborated,
    /// The child is present and holds no such name.
    NameNotHeld,
    /// The child is not [`ReferenceState::Present`].
    Child(ReferenceState),
}

/// One carved index entry against the carved records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexLink {
    /// The index block holding the entry.
    pub offset: u64,
    pub entry: CarvedIndexEntry,
    pub state: IndexState,
    pub parent: ReferenceState,
}

/// An in-use extension record, and the state of the base it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionLink {
    pub offset: u64,
    pub base_record: u64,
    pub base_sequence: u16,
    pub base: ReferenceState,
}

/// Clusters more than one record number claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossLink {
    pub first: u64,
    pub count: u64,
    pub records: Vec<u64>,
}

/// Where the candidates' claims and a `$Bitmap` differ, as
/// `(first cluster, cluster count)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitmapDisagreements {
    pub claimed_but_free: Vec<(u64, u64)>,
    pub used_but_unclaimed: Vec<(u64, u64)>,
}

/// The relationships the candidates describe.
#[derive(Clone, Debug)]
pub struct Reconstruction {
    pub conflicts: Vec<SlotConflict>,
    pub names: Vec<NameLink>,
    pub index_entries: Vec<IndexLink>,
    pub extensions: Vec<ExtensionLink>,
    pub cross_links: Vec<CrossLink>,
    pub outside: Vec<RunOutsideVolume>,
    /// `None` when no `$Bitmap` was given.
    pub bitmap: Option<BitmapDisagreements>,
    /// Candidates left out: unreadable, or claiming no record number.
    pub unusable: Vec<u64>,
    pub limitations: Vec<String>,
    /// Always false: carving cannot show that it found everything.
    pub complete: bool,
}

pub(super) fn carve_file_records<V: NtfsPrimitiveAPI + ?Sized>(
    volume: &V,
    boot: &BootParams,
    request: CarveRequest,
) -> Result<CarveScan, Error> {
    let sizes = [boot.file_record_size, u64::from(boot.index_block_size)];
    let allowed = 512..=MAX_RECORD_BYTES as u64;
    if sizes
        .iter()
        .any(|size| !allowed.contains(size) || !size.is_multiple_of(512))
        || boot.cluster_size < 512
        || !boot.cluster_size.is_multiple_of(512)
    {
        return Err(Error::invalid(
            "record, index block or cluster size outside carving limits",
        ));
    }
    // Records and index blocks start on a multiple of the smaller of their
    // size and the cluster's.
    let step = sizes[0].min(sizes[1]).min(boot.cluster_size);
    let end = request.end.min(volume.size_bytes());
    let budget = request.max_bytes.min(MAX_CARVE_BYTES) / step * step;
    let max_items = request.max_items.min(MAX_CARVE_ITEMS);
    if budget == 0 || max_items == 0 {
        return Err(Error::invalid("the carve's bounds allow no progress"));
    }
    let mut position = request
        .start
        .checked_next_multiple_of(step)
        .ok_or_else(|| Error::invalid("carve start overflows"))?;
    let limit = end.min(position.saturating_add(budget));
    let mirror = boot.mft_mirror_offset().map(|start| {
        let length = boot.file_record_size * boot.mft_mirror_records();
        start..start.saturating_add(length)
    });
    let mut scan = CarveScan {
        records: Vec::new(),
        index_blocks: Vec::new(),
        unreadable: Vec::new(),
        next: None,
    };
    let mut chunk = Vec::new();
    let mut chunk_at = 0u64;
    // Where the last chunk that did not read ends: up to there the volume is
    // read a step at a time, so one bad sector costs one chunk read.
    let mut stepwise_until = 0u64;
    while position < limit && position.checked_add(step).is_some_and(|to| to <= end) {
        if scan.records.len() + scan.index_blocks.len() >= max_items {
            break;
        }
        if position >= stepwise_until && position >= chunk_at + chunk.len() as u64 {
            let length = (limit - position).min(CHUNK_BYTES).min(end - position);
            chunk_at = position;
            chunk = vec![0; length as usize];
            if volume.read_volume_bytes(position, &mut chunk).is_err() {
                chunk.clear();
                stepwise_until = position + length;
            }
        }
        let mut signature = [0u8; 4];
        if position < stepwise_until {
            let mut one = vec![0; step as usize];
            if volume.read_volume_bytes(position, &mut one).is_err() {
                push_range(&mut scan.unreadable, position, step);
                position += step;
                continue;
            }
            signature.copy_from_slice(&one[..4]);
        } else {
            let at = (position - chunk_at) as usize;
            signature.copy_from_slice(&chunk[at..at + 4]);
        }
        let length = match &signature {
            b"FILE" | b"BAAD" => sizes[0],
            b"INDX" => sizes[1],
            _ => {
                position += step;
                continue;
            }
        };
        let mut raw = vec![0; length as usize];
        if volume.read_volume_bytes(position, &mut raw).is_err() {
            push_range(&mut scan.unreadable, position, step);
        } else if &signature == b"INDX" {
            scan.index_blocks
                .push(inspect_index_block(position, raw, boot.bytes_per_sector));
        } else {
            let source = match &mirror {
                Some(range) if range.contains(&position) => CarveSource::Mirror,
                _ => CarveSource::Volume,
            };
            scan.records.push(CarvedRecord {
                source,
                evidence: inspect_file_record(position, raw, boot.bytes_per_sector),
            });
        }
        position += step;
    }
    if position.checked_add(step).is_some_and(|to| to <= end) {
        scan.next = Some(position);
    }
    Ok(scan)
}

/// Appends `(start, length)` to sorted ranges, joining it to the last one it
/// continues.
fn push_range(ranges: &mut Vec<(u64, u64)>, start: u64, length: u64) {
    match ranges.last_mut() {
        Some((first, count)) if *first + *count == start => *count += length,
        _ => ranges.push((start, length)),
    }
}

fn inspect_index_block(offset: u64, mut raw: Vec<u8>, sector_size: u16) -> CarvedIndexBlock {
    let mut block = CarvedIndexBlock {
        offset,
        entries: Vec::new(),
        issues: Vec::new(),
    };
    if let Err(error) = mft_io::apply_fixup_on_read_magic(&mut raw, sector_size, b"INDX") {
        block.issues.push(error.to_string());
    } else if let Err(reason) = index_entries(&raw, &mut block.entries) {
        block.issues.push(reason.into());
    }
    block
}

/// The file-name entries of one fixed-up `INDX` block.
fn index_entries(block: &[u8], out: &mut Vec<CarvedIndexEntry>) -> Result<(), &'static str> {
    const HEADER: usize = crate::idx_block::INDX_INDEX_HEADER_OFFSET;
    let word = |at: usize| -> Option<usize> {
        let bytes = block.get(at..at + 2)?;
        Some(usize::from(u16::from_le_bytes(bytes.try_into().ok()?)))
    };
    let long = |at: usize| -> Option<u64> {
        let bytes = block.get(at..at + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };
    let double = |at: usize| -> Option<usize> {
        let bytes = block.get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
    };
    let first = double(HEADER).ok_or("index block too short")?;
    let used = double(HEADER + 4).ok_or("index block too short")?;
    let end = HEADER
        .checked_add(used)
        .filter(|end| *end <= block.len())
        .ok_or("index entries run past their block")?;
    let mut at = HEADER
        .checked_add(first)
        .filter(|at| first >= 16 && first.is_multiple_of(8) && *at <= end)
        .ok_or("index's first entry is outside its entries")?;
    while at + 16 <= end {
        let length = word(at + 8).ok_or("short index entry")?;
        let key_length = word(at + 10).ok_or("short index entry")?;
        if word(at + 12).ok_or("short index entry")? & 2 != 0 {
            return Ok(());
        }
        if length < 16 || !length.is_multiple_of(8) || at + length > end {
            return Err("malformed index entry");
        }
        // A file-name key: 66 fixed bytes and the name they declare.
        if key_length >= 66 && 16 + key_length <= length {
            let key = &block[at + 16..at + 16 + key_length];
            let characters = usize::from(key[64]);
            if key[65] <= 3 && characters != 0 && 66 + characters * 2 == key_length {
                let units: Vec<u16> = key[66..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                let child = long(at).ok_or("short index entry")?;
                let parent = long(at + 16).ok_or("short index entry")?;
                out.push(CarvedIndexEntry {
                    child_record: child & REFERENCE_MASK,
                    child_sequence: (child >> 48) as u16,
                    parent_record: parent & REFERENCE_MASK,
                    parent_sequence: (parent >> 48) as u16,
                    namespace: key[65],
                    name: String::from_utf16_lossy(&units),
                });
            }
        }
        at += length;
    }
    Err("index entries end without a last entry")
}

type Slots<'a> = BTreeMap<u64, Vec<&'a RecordEvidence>>;

fn state(slots: &Slots<'_>, number: u64, sequence: u16, directory: bool) -> ReferenceState {
    let Some(candidates) = slots.get(&number) else {
        return ReferenceState::Missing;
    };
    let live: Vec<_> = candidates
        .iter()
        .filter(|c| c.in_use && c.base_reference == 0)
        .collect();
    if live.is_empty() {
        return ReferenceState::NotInUse;
    }
    // A reference with sequence 0 does not check it.
    let matching: Vec<_> = live
        .iter()
        .filter(|c| sequence == 0 || c.sequence == sequence)
        .collect();
    match matching.split_first() {
        None => ReferenceState::StaleSequence,
        Some((first, rest)) if rest.iter().any(|c| c.fixed != first.fixed) => {
            ReferenceState::Ambiguous
        }
        Some((first, _)) if directory && !first.is_directory => ReferenceState::NotDirectory,
        Some(_) => ReferenceState::Present,
    }
}

/// Sorted half-open `(start, end, record)` claims, swept for clusters two
/// record numbers hold, and merged into what is claimed at all. The last
/// value says whether cross-links were left out past
/// [`MAX_CROSS_LINK_RECORDS`].
fn sweep(claims: &[(u64, u64, u64)]) -> (Vec<(u64, u64)>, Vec<CrossLink>, bool) {
    let mut events: BTreeMap<u64, Vec<(u64, bool)>> = BTreeMap::new();
    for &(start, end, record) in claims {
        events.entry(start).or_default().push((record, true));
        events.entry(end).or_default().push((record, false));
    }
    let mut active: BTreeMap<u64, usize> = BTreeMap::new();
    let mut claimed: Vec<(u64, u64)> = Vec::new();
    let mut links: Vec<CrossLink> = Vec::new();
    let mut listed = 0usize;
    let mut truncated = false;
    let mut points = events.into_iter().peekable();
    while let Some((at, changes)) = points.next() {
        for (record, opens) in changes {
            let count = active.entry(record).or_default();
            if opens {
                *count += 1;
            } else {
                // A run's end sorts after its start, so it was counted.
                *count = count.saturating_sub(1);
                if *count == 0 {
                    active.remove(&record);
                }
            }
        }
        let Some(&(next, _)) = points.peek() else {
            break;
        };
        if active.is_empty() {
            continue;
        }
        match claimed.last_mut() {
            Some((first, count)) if *first + *count == at => *count += next - at,
            _ => claimed.push((at, next - at)),
        }
        if active.len() > 1 && !truncated {
            let records: Vec<u64> = active.keys().copied().collect();
            match links.last_mut() {
                Some(link) if link.first + link.count == at && link.records == records => {
                    link.count += next - at
                }
                _ if listed + records.len() <= MAX_CROSS_LINK_RECORDS => {
                    listed += records.len();
                    links.push(CrossLink {
                        first: at,
                        count: next - at,
                        records,
                    });
                }
                _ => truncated = true,
            }
        }
    }
    (claimed, links, truncated)
}

fn compare_bitmap(claimed: &[(u64, u64)], bitmap: &[u8], clusters: u64) -> BitmapDisagreements {
    let mut result = BitmapDisagreements {
        claimed_but_free: Vec::new(),
        used_but_unclaimed: Vec::new(),
    };
    let mut ranges = claimed.iter().peekable();
    for cluster in 0..clusters.min(bitmap.len() as u64 * 8) {
        while ranges
            .peek()
            .is_some_and(|(first, count)| first + count <= cluster)
        {
            ranges.next();
        }
        let is_claimed = ranges.peek().is_some_and(|(first, _)| *first <= cluster);
        let used = bitmap[(cluster / 8) as usize] & (1 << (cluster % 8)) != 0;
        match (is_claimed, used) {
            (true, false) => push_range(&mut result.claimed_but_free, cluster, 1),
            (false, true) => push_range(&mut result.used_but_unclaimed, cluster, 1),
            _ => {}
        }
    }
    result
}

pub(super) fn reconstruct_relationships(
    boot: &BootParams,
    scan: &CarveScan,
    bitmap: Option<&[u8]>,
) -> Result<Reconstruction, Error> {
    if boot.cluster_size == 0 {
        return Err(Error::invalid("cluster size is zero"));
    }
    let clusters = boot
        .total_sectors
        .checked_mul(u64::from(boot.bytes_per_sector))
        .ok_or_else(|| Error::invalid("volume size overflows"))?
        / boot.cluster_size;
    let mut result = Reconstruction {
        conflicts: Vec::new(),
        names: Vec::new(),
        index_entries: Vec::new(),
        extensions: Vec::new(),
        cross_links: Vec::new(),
        outside: Vec::new(),
        bitmap: None,
        unusable: Vec::new(),
        limitations: vec![
            "carved candidates are physical evidence, not $MFT: records may be stale or \
             missing, and a record whose signature is lost is not found"
                .into(),
        ],
        complete: false,
    };
    let mut slots: Slots<'_> = BTreeMap::new();
    for record in &scan.records {
        let evidence = &record.evidence;
        match evidence.record_number {
            Some(number) if evidence.fixed.is_some() => {
                slots.entry(number).or_default().push(evidence)
            }
            _ => result.unusable.push(evidence.offset),
        }
    }
    for (&record, candidates) in &slots {
        if candidates.len() > 1 {
            result.conflicts.push(SlotConflict {
                record,
                offsets: candidates.iter().map(|c| c.offset).collect(),
                identical: candidates.iter().all(|c| c.fixed == candidates[0].fixed),
            });
        }
    }
    let mut claims = Vec::new();
    // (base record, parent record, parent sequence, name) the records hold.
    let mut held = std::collections::BTreeSet::new();
    for (&number, candidates) in &slots {
        for evidence in candidates.iter().filter(|c| c.in_use) {
            let base = evidence.base_reference & REFERENCE_MASK;
            let owner = if evidence.base_reference == 0 {
                number
            } else {
                let sequence = (evidence.base_reference >> 48) as u16;
                result.extensions.push(ExtensionLink {
                    offset: evidence.offset,
                    base_record: base,
                    base_sequence: sequence,
                    base: state(&slots, base, sequence, false),
                });
                base
            };
            if !evidence.issues.is_empty() {
                result.limitations.push(format!(
                    "the record at {} was read only in part: {}",
                    evidence.offset,
                    evidence.issues.join("; ")
                ));
            }
            for name in evidence.file_names() {
                held.insert((
                    owner,
                    name.parent_record,
                    name.parent_sequence,
                    name.name.clone(),
                ));
                result.names.push(NameLink {
                    record: owner,
                    offset: evidence.offset,
                    parent_record: name.parent_record,
                    parent_sequence: name.parent_sequence,
                    parent: state(&slots, name.parent_record, name.parent_sequence, true),
                    name: name.name,
                });
            }
            for attribute in &evidence.attributes {
                let AttributeValue::NonResident { runs, .. } = &attribute.value else {
                    continue;
                };
                for run in runs {
                    let Some(lcn) = run.lcn else { continue };
                    let end = lcn.saturating_add(run.length);
                    if end > clusters {
                        result.outside.push(RunOutsideVolume {
                            record: owner,
                            lcn,
                            length: run.length,
                        });
                    }
                    if lcn < end.min(clusters) {
                        claims.push((lcn, end.min(clusters), owner));
                    }
                }
            }
        }
    }
    for block in &scan.index_blocks {
        for reason in &block.issues {
            result
                .limitations
                .push(format!("the index block at {}: {reason}", block.offset));
        }
        for entry in &block.entries {
            let child = state(&slots, entry.child_record, entry.child_sequence, false);
            let key = (
                entry.child_record,
                entry.parent_record,
                entry.parent_sequence,
                entry.name.clone(),
            );
            result.index_entries.push(IndexLink {
                offset: block.offset,
                state: match child {
                    ReferenceState::Present if held.contains(&key) => IndexState::Corroborated,
                    ReferenceState::Present => IndexState::NameNotHeld,
                    other => IndexState::Child(other),
                },
                parent: state(&slots, entry.parent_record, entry.parent_sequence, true),
                entry: entry.clone(),
            });
        }
    }
    let (claimed, cross_links, truncated) = sweep(&claims);
    result.cross_links = cross_links;
    if truncated {
        result.limitations.push(format!(
            "cross-links past {MAX_CROSS_LINK_RECORDS} listed record numbers are left out"
        ));
    }
    match bitmap {
        Some(bits) => {
            if (bits.len() as u64) < clusters.div_ceil(8) {
                result.limitations.push(
                    "the $Bitmap given is shorter than the volume; later clusters are not \
                     compared"
                        .into(),
                );
            }
            result.bitmap = Some(compare_bitmap(&claimed, bits, clusters));
        }
        None => result
            .limitations
            .push("no $Bitmap was given to compare the claims with".into()),
    }
    if scan.next.is_some() {
        result
            .limitations
            .push("the scan stopped before the end of its span".into());
    }
    if !scan.unreadable.is_empty() {
        result.limitations.push(format!(
            "{} byte ranges of the scan could not be read",
            scan.unreadable.len()
        ));
    }
    if !result.unusable.is_empty() {
        result.limitations.push(format!(
            "{} candidates could not be read or claim no record number",
            result.unusable.len()
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sweep_names_only_the_clusters_two_records_hold() {
        let (claimed, links, truncated) =
            sweep(&[(0, 4, 1), (2, 6, 2), (2, 3, 1), (8, 9, 3), (8, 9, 3)]);
        assert!(!truncated);
        assert_eq!(claimed, vec![(0, 6), (8, 1)]);
        assert_eq!(
            links,
            vec![CrossLink {
                first: 2,
                count: 2,
                records: vec![1, 2],
            }]
        );
    }

    /// A volume whose bytes from 4096 to 5120 do not read.
    struct BadSpan;

    impl fs_core::BlockRead for BadSpan {
        fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::Result<()> {
            let end = offset + output.len() as u64;
            if offset < 5120 && end > 4096 {
                return Err(fs_core::Error::OutOfBounds {
                    offset,
                    len: output.len() as u64,
                    size: 16 * 1024,
                });
            }
            output.fill(0);
            for (index, byte) in output.iter_mut().enumerate() {
                let at = offset + index as u64;
                if at / 1024 == 6 && at % 1024 < 4 {
                    *byte = b"FILE"[(at % 1024) as usize];
                }
            }
            Ok(())
        }
        fn size_bytes(&self) -> u64 {
            16 * 1024
        }
    }

    #[test]
    fn an_unreadable_span_is_named_and_the_scan_goes_on_past_it() {
        let mut sector = [0u8; 512];
        sector[3..11].copy_from_slice(b"NTFS    ");
        sector[0x0b..0x0d].copy_from_slice(&512u16.to_le_bytes());
        sector[0x0d] = 8; // sectors per cluster
        sector[0x28..0x30].copy_from_slice(&32u64.to_le_bytes());
        sector[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
        sector[0x40] = 0xf6; // 1024-byte records
        sector[0x44] = 1; // one cluster per index block
        let boot = mft_io::parse_boot_sector(&sector).unwrap();
        let volume = crate::volume::RawVolume::open(BadSpan);
        let scan = volume
            .carve_file_records(&boot, CarveRequest::new(0, u64::MAX))
            .unwrap();
        assert_eq!(scan.unreadable, vec![(4096, 1024)]);
        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].evidence.offset, 6144);
        assert!(scan.records[0].evidence.fixed.is_none());
        assert_eq!(scan.next, None);
    }

    #[test]
    fn a_bitmap_comparison_names_both_kinds_of_disagreement() {
        let found = compare_bitmap(&[(1, 2)], &[0b0000_1010], 8);
        assert_eq!(found.claimed_but_free, vec![(2, 1)]);
        assert_eq!(found.used_but_unclaimed, vec![(3, 1)]);
    }
}
