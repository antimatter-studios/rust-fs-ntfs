//! Bounded, resumable, read-only inventory of the MFT.
//!
//! Every call examines at most `max_slots` MFT slots, counting the slots
//! that hold no record: a volume whose live records are sparse cannot turn
//! one nominally bounded batch into a scan of the whole table. The batch
//! returns the first slot it did not read as an explicit cursor, so a
//! caller can stop between batches and resume where it left off.
//!
//! Records are located through `$MFT`'s own mapping pairs
//! ([`mft_io::mft_record_offset_io`]) and read with the update-sequence
//! fixups applied ([`mft_io::apply_fixup_on_read`]), the same path every
//! other reader in this crate uses. Nothing here writes to the volume.
//!
//! A file reference is the 48-bit record number with the record's 16-bit
//! sequence number in the top 16 bits, the layout Windows reports through
//! `FSCTL_GET_NTFS_FILE_RECORD` and `fsutil file queryfileid`. A table
//! whose slot count does not fit in 48 bits is refused rather than
//! truncated.

use crate::attr_io::{find_attribute, AttrType};
use crate::block_io::BlockIo;
use crate::error::Error;
use crate::mft_io::{
    self, apply_fixup_on_read, record_flags, record_sequence, BootParams, MFT_FLAG_DIRECTORY,
    MFT_FLAG_IN_USE,
};

/// Largest record number a file reference can carry.
pub const MAX_RECORD_NUMBER: u64 = (1 << 48) - 1;

/// Offset of the base-record file reference in a file record header.
const OFF_BASE_REFERENCE: usize = 0x20;

/// Where the next batch starts: the first MFT slot not yet examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryCursor {
    pub next_record: u64,
}

impl InventoryCursor {
    /// The cursor for a fresh inventory, at record zero.
    pub const START: InventoryCursor = InventoryCursor { next_record: 0 };
}

/// One `$FILE_NAME` in a record: a hard link and the folder it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryLink {
    /// The parent folder's file reference, sequence included, as stored.
    pub parent_reference: u64,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32 and DOS.
    pub namespace: u8,
    /// The name's UTF-16 code units, unmodified, so a name that is not
    /// valid UTF-16 survives.
    pub name: Vec<u16>,
}

/// One in-use MFT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    pub record_number: u64,
    /// The record header's sequence number, unmodified.
    pub sequence: u16,
    /// `record_number | (sequence << 48)`.
    pub file_reference: u64,
    pub is_directory: bool,
    /// The base record's file reference; zero for a base record.
    pub base_reference: u64,
    /// Every `$FILE_NAME` in this record, in record order. A file's links
    /// can sit in its extension records: join on `base_reference` to see
    /// all of them.
    pub links: Vec<InventoryLink>,
    /// The attributes did not parse to the end mark, or a `$FILE_NAME`
    /// was malformed; `links` holds those read before the fault.
    pub links_damaged: bool,
}

/// The `$FILE_NAME`s of a fixed-up record, and whether every attribute
/// parsed to the end mark. Each length is checked before it is used, so
/// any byte string returns rather than panics.
pub fn decode_links(record: &[u8]) -> (Vec<InventoryLink>, bool) {
    let u16_at = |at: usize| {
        record
            .get(at..at.checked_add(2)?)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |at: usize| {
        record
            .get(at..at.checked_add(4)?)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut links = Vec::new();
    let Some(first) = u16_at(0x14) else {
        return (links, true);
    };
    let mut at = usize::from(first);
    loop {
        let Some(kind) = u32_at(at) else {
            return (links, true);
        };
        if kind == u32::MAX {
            return (links, false);
        }
        let Some(length) = u32_at(at + 4).map(|l| l as usize) else {
            return (links, true);
        };
        let Some(end) = at.checked_add(length) else {
            return (links, true);
        };
        if length < 0x18 || !length.is_multiple_of(8) || end > record.len() {
            return (links, true);
        }
        if kind == AttrType::FileName as u32 {
            match decode_file_name(&record[at..end]) {
                Some(link) => links.push(link),
                None => return (links, true),
            }
        }
        at = end;
    }
}

/// One resident `$FILE_NAME` attribute, or `None` when it is malformed.
fn decode_file_name(attr: &[u8]) -> Option<InventoryLink> {
    if *attr.get(8)? != 0 {
        return None;
    }
    let size = u32::from_le_bytes(attr.get(0x10..0x14)?.try_into().ok()?) as usize;
    let offset = usize::from(u16::from_le_bytes(attr.get(0x14..0x16)?.try_into().ok()?));
    let value = attr.get(offset..offset.checked_add(size)?)?;
    let units = usize::from(*value.get(0x40)?);
    let namespace = *value.get(0x41)?;
    let name = value
        .get(0x42..0x42 + 2 * units)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(InventoryLink {
        parent_reference: u64::from_le_bytes(value.get(..8)?.try_into().ok()?),
        namespace,
        name,
    })
}

/// What one bounded call produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryBatch {
    pub entries: Vec<InventoryEntry>,
    /// Slots examined by this call, used or not. Never more than the bound.
    pub slots_visited: u64,
    /// Slots examined that hold no in-use record.
    pub unused_slots: u64,
    /// Slots whose record failed its fixup check, by record number.
    pub damaged_records: Vec<u64>,
    /// The first slot this call did not examine; `None` once the table is
    /// exhausted.
    pub next: Option<InventoryCursor>,
    /// Slots in the table, from `$MFT`'s `$DATA` length.
    pub total_slots: u64,
}

/// Compose a file reference, refusing a record number that does not fit.
pub fn file_reference(record_number: u64, sequence: u16) -> Result<u64, Error> {
    if record_number > MAX_RECORD_NUMBER {
        return Err(Error::invalid(format!(
            "record number {record_number} does not fit in a 48-bit file reference"
        )));
    }
    Ok(record_number | (u64::from(sequence) << 48))
}

/// How many slots `$MFT` holds, from its unnamed `$DATA` length.
pub fn mft_slot_count_io<T: BlockIo + ?Sized>(io: &mut T) -> Result<(BootParams, u64), Error> {
    let (params, record0) = mft_io::read_mft_record_io(io, 0)?;
    if params.file_record_size == 0 {
        return Err(Error::invalid("file record size is zero"));
    }
    let data = find_attribute(&record0, AttrType::Data, None)
        .ok_or(Error::invalid("$MFT has no unnamed $DATA"))?;
    let length = data
        .non_resident_value_length
        .ok_or(Error::invalid("$MFT's unnamed $DATA is resident"))?;
    if length % params.file_record_size != 0 {
        return Err(Error::invalid(format!(
            "$MFT length {length} is not a multiple of the {}-byte record size",
            params.file_record_size
        )));
    }
    let slots = length / params.file_record_size;
    if slots > MAX_RECORD_NUMBER + 1 {
        return Err(Error::invalid(format!(
            "$MFT holds {slots} slots, more than a file reference can name"
        )));
    }
    Ok((params, slots))
}

/// How a cancellable batch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryOutcome {
    /// The batch reached its bound or the end of the table, exactly as
    /// [`inventory_batch_io`] reports it.
    Complete(InventoryBatch),
    /// The caller cancelled. `resume` is the first slot not read; nothing
    /// before it is lost and nothing from it on was examined. `partial` is
    /// `None` when the cancellation came before the first metadata read,
    /// otherwise it holds the records read so far, with `next` equal to
    /// `Some(resume)`.
    Interrupted {
        partial: Option<InventoryBatch>,
        resume: InventoryCursor,
    },
}

/// Examine at most `max_slots` MFT slots from `cursor` and return the
/// in-use records among them.
pub fn inventory_batch_io<T: BlockIo + ?Sized>(
    io: &mut T,
    cursor: InventoryCursor,
    max_slots: u64,
) -> Result<InventoryBatch, Error> {
    match inventory_batch_cancellable_io(io, cursor, max_slots, &|| false)? {
        InventoryOutcome::Complete(batch) => Ok(batch),
        InventoryOutcome::Interrupted { .. } => {
            unreachable!("a batch that cannot be cancelled was interrupted")
        }
    }
}

/// [`inventory_batch_io`], asking `cancelled` before the first metadata
/// read and again before each record read. A `true` answer stops the batch
/// at once and reports [`InventoryOutcome::Interrupted`] with the first
/// unread slot, so an interrupted batch is never mistaken for a finished
/// table.
pub fn inventory_batch_cancellable_io<T: BlockIo + ?Sized>(
    io: &mut T,
    cursor: InventoryCursor,
    max_slots: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<InventoryOutcome, Error> {
    if max_slots == 0 {
        return Err(Error::invalid("inventory bound must be at least one slot"));
    }
    if cancelled() {
        return Ok(InventoryOutcome::Interrupted {
            partial: None,
            resume: cursor,
        });
    }
    let (params, total_slots) = mft_slot_count_io(io)?;
    if cursor.next_record > total_slots {
        return Err(Error::invalid(format!(
            "inventory cursor {} is past the table's {total_slots} slots",
            cursor.next_record
        )));
    }
    let end = cursor
        .next_record
        .saturating_add(max_slots)
        .min(total_slots);
    let size = usize::try_from(params.file_record_size)
        .map_err(|_| Error::invalid("file record size does not fit in memory"))?;
    let mut batch = InventoryBatch {
        entries: Vec::new(),
        slots_visited: 0,
        unused_slots: 0,
        damaged_records: Vec::new(),
        next: None,
        total_slots,
    };
    let mut buf = vec![0u8; size];
    for record_number in cursor.next_record..end {
        if cancelled() {
            let resume = InventoryCursor {
                next_record: record_number,
            };
            batch.next = Some(resume);
            return Ok(InventoryOutcome::Interrupted {
                partial: Some(batch),
                resume,
            });
        }
        batch.slots_visited += 1;
        let offset = mft_io::mft_record_offset_io(io, &params, record_number)?;
        io.read_exact_at(offset, &mut buf)
            .map_err(|e| format!("read record {record_number}: {e}"))?;
        if &buf[0..4] != b"FILE" {
            batch.unused_slots += 1;
            continue;
        }
        if apply_fixup_on_read(&mut buf, params.bytes_per_sector).is_err() {
            batch.damaged_records.push(record_number);
            continue;
        }
        let flags = record_flags(&buf);
        if flags & MFT_FLAG_IN_USE == 0 {
            batch.unused_slots += 1;
            continue;
        }
        let sequence = record_sequence(&buf);
        let base_reference = u64::from_le_bytes(
            buf[OFF_BASE_REFERENCE..OFF_BASE_REFERENCE + 8]
                .try_into()
                .expect("8 bytes"),
        );
        let (links, links_damaged) = decode_links(&buf);
        batch.entries.push(InventoryEntry {
            record_number,
            sequence,
            file_reference: file_reference(record_number, sequence)?,
            is_directory: flags & MFT_FLAG_DIRECTORY != 0,
            base_reference,
            links,
            links_damaged,
        });
    }
    if end < total_slots {
        batch.next = Some(InventoryCursor { next_record: end });
    }
    Ok(InventoryOutcome::Complete(batch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_io::PathIo;
    use std::path::{Path, PathBuf};

    const SIZE: u64 = 16 * 1024 * 1024;

    fn image(stem: &str) -> PathBuf {
        let path = PathBuf::from(crate::test_scratch::temp_image_path(format!(
            "mft_inventory_{stem}"
        )));
        let file = std::fs::File::create(&path).expect("create image");
        file.set_len(SIZE).expect("size image");
        drop(file);
        let mut io = PathIo::open_rw(&path).expect("open image");
        crate::mkfs::format_filesystem(&mut io, SIZE, 4096, 1024, None, Some(0x609))
            .expect("format");
        path
    }

    fn full_scan(path: &Path, bound: u64) -> (Vec<InventoryEntry>, Vec<InventoryBatch>) {
        let mut io = PathIo::open_ro(path).expect("open");
        let mut cursor = InventoryCursor::START;
        let mut entries = Vec::new();
        let mut batches = Vec::new();
        loop {
            let batch = inventory_batch_io(&mut io, cursor, bound).expect("batch");
            entries.extend(batch.entries.iter().cloned());
            let next = batch.next;
            batches.push(batch);
            match next {
                Some(c) => cursor = c,
                None => break,
            }
        }
        (entries, batches)
    }

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn every_record_carries_its_names_and_parent_references() {
        let path = image("links");
        let (entries, _) = full_scan(&path, 7);
        let root = entries.iter().find(|e| e.record_number == 5).expect("root");
        for (record, name) in [(0, "$MFT"), (5, "."), (6, "$Bitmap")] {
            let entry = entries
                .iter()
                .find(|e| e.record_number == record)
                .expect("system record");
            assert!(
                !entry.links_damaged,
                "record {record} parses to its end mark"
            );
            assert_eq!(entry.links.len(), 1, "record {record} has one name");
            let link = &entry.links[0];
            assert_eq!(link.name, utf16(name), "record {record}");
            assert_eq!(
                link.parent_reference, root.file_reference,
                "record {record} is in the root, sequence included"
            );
            assert_eq!(link.namespace, 3, "a system name is Win32 and DOS");
        }
    }

    #[test]
    fn a_damaged_record_returns_without_panicking_and_says_so() {
        let path = image("links-damaged");
        let mut io = PathIo::open_ro(&path).expect("open");
        let (params, _) = mft_slot_count_io(&mut io).expect("slots");
        let offset = mft_io::mft_record_offset_io(&mut io, &params, 5).expect("offset");
        let mut record = vec![0u8; params.file_record_size as usize];
        io.read_exact_at(offset, &mut record).expect("read");
        apply_fixup_on_read(&mut record, params.bytes_per_sector).expect("fixup");
        let (whole, damaged) = decode_links(&record);
        assert!(!damaged);
        assert_eq!(whole.len(), 1);
        // Every truncation is either whole or flagged, never a panic.
        for cut in 0..record.len() {
            let (links, damaged) = decode_links(&record[..cut]);
            assert!(damaged || links == whole, "cut at {cut}");
            assert!(links.len() <= whole.len());
        }
        // Every single-byte flip returns.
        for at in 0..record.len() {
            let mut bent = record.clone();
            bent[at] ^= 0xFF;
            let _ = decode_links(&bent);
        }
        // A length that runs past the record is damage, not a short read.
        let first = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
        let mut bent = record.clone();
        bent[first + 4..first + 8].copy_from_slice(&0x7FFF_FFF8u32.to_le_bytes());
        assert_eq!(decode_links(&bent), (Vec::new(), true));
    }

    #[test]
    fn zero_bound_is_refused() {
        let path = image("zero");
        let mut io = PathIo::open_ro(&path).expect("open");
        assert!(inventory_batch_io(&mut io, InventoryCursor::START, 0).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cursor_past_the_table_is_refused() {
        let path = image("past");
        let mut io = PathIo::open_ro(&path).expect("open");
        let (_, total) = mft_slot_count_io(&mut io).expect("count");
        let past = InventoryCursor {
            next_record: total + 1,
        };
        assert!(inventory_batch_io(&mut io, past, 1).is_err());
        let at_end = InventoryCursor { next_record: total };
        let batch = inventory_batch_io(&mut io, at_end, 1).expect("end batch");
        assert_eq!(batch.slots_visited, 0);
        assert_eq!(batch.next, None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn every_batch_stays_inside_its_bound_including_unused_slots() {
        let path = image("bound");
        let (_, batches) = full_scan(&path, 3);
        let total = batches[0].total_slots;
        assert!(total > 16, "fresh volume has the reserved records");
        let mut visited = 0;
        for batch in &batches {
            assert!(batch.slots_visited <= 3);
            assert_eq!(
                batch.slots_visited,
                batch.entries.len() as u64
                    + batch.unused_slots
                    + batch.damaged_records.len() as u64
            );
            visited += batch.slots_visited;
        }
        assert_eq!(visited, total, "batches cover every slot exactly once");
        // Records 12..16 are reserved and unused on a fresh volume; a
        // batch over only them returns nothing but still advances.
        let mut io = PathIo::open_ro(&path).expect("open");
        let batch = inventory_batch_io(&mut io, InventoryCursor { next_record: 12 }, 4)
            .expect("reserved batch");
        assert_eq!(batch.slots_visited, 4);
        assert_eq!(batch.next, Some(InventoryCursor { next_record: 16 }));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resumed_batches_match_one_unbounded_batch() {
        let path = image("resume");
        let (small, _) = full_scan(&path, 1);
        let (large, batches) = full_scan(&path, u64::MAX);
        assert_eq!(batches.len(), 1);
        assert_eq!(small, large);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_references_carry_the_record_sequence() {
        let path = image("sequence");
        let (entries, _) = full_scan(&path, 7);
        let mut io = PathIo::open_ro(&path).expect("open");
        for entry in &entries {
            let (_, record) =
                mft_io::read_mft_record_io(&mut io, entry.record_number).expect("read");
            assert_eq!(entry.sequence, record_sequence(&record));
            assert_eq!(
                entry.file_reference & MAX_RECORD_NUMBER,
                entry.record_number
            );
            assert_eq!(entry.file_reference >> 48, u64::from(entry.sequence));
        }
        // $MFT is record 0 and the root directory record 5.
        assert!(entries.iter().any(|e| e.record_number == 0));
        assert!(entries
            .iter()
            .any(|e| e.record_number == 5 && e.is_directory));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_record_number_past_48_bits_is_refused_not_truncated() {
        assert!(file_reference(MAX_RECORD_NUMBER + 1, 1).is_err());
        assert_eq!(
            file_reference(MAX_RECORD_NUMBER, 0xFFFF).expect("fits"),
            u64::MAX
        );
    }

    /// Counts every read and refuses every write.
    struct CountingIo {
        inner: PathIo,
        reads: std::rc::Rc<std::cell::Cell<u64>>,
    }

    impl BlockIo for CountingIo {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            self.reads.set(self.reads.get() + 1);
            self.inner.read_exact_at(offset, buf)
        }
        fn write_all_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<(), String> {
            Err("inventory must not write".into())
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    fn counting(path: &Path) -> (CountingIo, std::rc::Rc<std::cell::Cell<u64>>) {
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let io = CountingIo {
            inner: PathIo::open_ro(path).expect("open"),
            reads: reads.clone(),
        };
        (io, reads)
    }

    #[test]
    fn cancel_before_io_reads_nothing_and_keeps_the_cursor() {
        let path = image("cancel-first");
        let (mut io, reads) = counting(&path);
        let cursor = InventoryCursor { next_record: 7 };
        let outcome = inventory_batch_cancellable_io(&mut io, cursor, 4, &|| true).expect("cancel");
        assert_eq!(
            outcome,
            InventoryOutcome::Interrupted {
                partial: None,
                resume: cursor,
            }
        );
        assert_eq!(reads.get(), 0, "cancelled before the first metadata read");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cancel_mid_batch_resumes_without_loss_or_duplication() {
        let path = image("cancel-mid");
        let (expected, _) = full_scan(&path, u64::MAX);
        // Answer "go on" for the pre-I/O check and five record checks, then
        // cancel before the sixth record read.
        let asked = std::cell::Cell::new(0u32);
        let cancel_after_five = || {
            asked.set(asked.get() + 1);
            asked.get() > 6
        };
        let (mut io, reads) = counting(&path);
        let outcome = inventory_batch_cancellable_io(
            &mut io,
            InventoryCursor::START,
            u64::MAX,
            &cancel_after_five,
        )
        .expect("batch");
        let InventoryOutcome::Interrupted {
            partial: Some(partial),
            resume,
        } = outcome
        else {
            panic!("expected a mid-batch interruption, got {outcome:?}");
        };
        assert_eq!(resume, InventoryCursor { next_record: 5 });
        assert_eq!(partial.next, Some(resume), "interrupted is not finished");
        assert_eq!(partial.slots_visited, 5);
        let reads_at_cancel = reads.get();
        assert_eq!(asked.get(), 7, "no check after the cancel");

        let mut entries = partial.entries.clone();
        let mut cursor = resume;
        loop {
            let batch = inventory_batch_io(&mut io, cursor, 3).expect("resume");
            entries.extend(batch.entries.iter().cloned());
            match batch.next {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert!(reads.get() > reads_at_cancel);
        assert_eq!(entries, expected, "no record lost or repeated");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inventory_leaves_the_volume_bytes_unchanged() {
        let path = image("readonly");
        let before = crate::test_image::snapshot_image(&path).expect("snapshot image");
        let _ = full_scan(&path, 5);
        crate::test_image::assert_images_equal(&path, before.path(), "inventory must not write");
        let _ = std::fs::remove_file(&path);
    }
}
