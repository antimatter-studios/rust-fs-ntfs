//! Replaying `$LogFile`: redoing the transactions NTFS logged and had not
//! yet written home when the volume stopped (#137).
//!
//! [`plan`] reads the log and the blocks it names, and returns every write
//! the replay makes, in memory. It writes nothing. Anything it cannot do
//! completely and as Windows does it is an error, so the caller writes
//! either the whole replay or nothing at all: a partial redo leaves
//! metadata that matches no state the volume was ever in.
//!
//! # What is replayed, and how that was established
//!
//! The ARIES-style restart NTFS performs, as far as five volumes Windows
//! left mid-write need it (`test-disks/windows-interrupted-*`, three of
//! whose logs wrapped between the checkpoint and the capture):
//!
//! * **analysis** from the last checkpoint: the open attribute table and
//!   the dirty page table as the checkpoint dumped them, extended by every
//!   record after it, and the transactions still open at the end. The
//!   first checkpoint after the log was emptied names no start (`0`) and
//!   dumps no tables, and analysis starts at the checkpoint itself
//!   (`test-disks/windows-interrupted-fresh-log`);
//! * **redo** from the oldest dirty page's LSN to the log's last record:
//!   a record is applied when its page is in the dirty page table at or
//!   before the record, and, for an MFT record or an index block, when the
//!   block's own LSN is older than the record's;
//! * **undo** of every transaction still open at the end of the log: its
//!   records, newest first along their undo-next chain, have their undo
//!   operation applied at the same target, after redo and whatever the
//!   page's LSN, since the change may already be on disk. Across
//!   transactions, newest first. Windows' restart does the same and logs
//!   each as a compensation record whose redo is the original's undo
//!   (`test-disks/windows-interrupted-undo`, whose recovered `$LogFile`
//!   holds them). A transaction the checkpoint's transaction table lists
//!   as active is open from the start, its last LSN taken from the table,
//!   so its undo chain may reach records before the checkpoint; the table
//!   entry's offset is the id its records carry
//!   (`test-disks/windows-interrupted-open-at-checkpoint`). A transaction
//!   prepared or committed and not forgotten is refused: no capture has
//!   held one (#653).
//!
//! Every redo operation replayed here was checked against what Windows'
//! own restart produced from the same pre-image (the `.recovered` images):
//! after replay every MFT record, every index block and `$MFT`'s bitmap
//! are what Windows wrote, and `$Bitmap` differs only where Windows
//! allocated clusters after its restart. Operations neither log holds are
//! refused, not guessed at.
//!
//! The semantics that were not obvious, each settled by that comparison:
//!
//! * `UpdateResidentValue` grows the value when the write runs past its
//!   end, and shrinks it when a redo shorter than its undo replaces the
//!   value's tail (`test-disks/windows-interrupted-index-vcn`, where a
//!   directory's index root drops its child VCN); `CreateAttribute` advances the record's next attribute instance;
//!   `UpdateMappingPairs` resizes the attribute and recomputes its highest
//!   VCN from the new runs.
//! * Records whose header carries flag `0x4` may hold less redo data than
//!   their redo length (`UpdateResidentValue`, `ZeroEndOfFileRecord`): the
//!   rest is zeros. That is a resident file's data, which NTFS does not
//!   log; Windows recovers those bytes as zeros too.
//! * In an LFS 2.x log the newest pages are written to the tail-copy area
//!   before their home, so a page is read from whichever valid copy -- home
//!   or tail -- has the highest last LSN.
//!   A tail copy's last LSN names the record that ends on it; when that
//!   record started on the page before, the copy is of the page it ends
//!   on, found from the record's length
//!   (`test-disks/windows-interrupted-tail-continuation`).
//! * The log wraps from its last page to the first page of its record
//!   area, one sequence number up: a record may run across the end, and
//!   the record after the last page's last starts the new lap. The record
//!   area starts after the two restart pages and the 32 tail-copy pages,
//!   whatever its first page holds: a record that wraps may leave on it
//!   only its continuation, whose last LSN names the log's last page
//!   (`test-disks/windows-interrupted-wrap-continuation`, #654).
//! * `DeallocateFileRecordSegment` clears the in-use flag and increments
//!   the record's sequence number, skipping 0.
//! * `SetIndexEntryVcnAllocation` writes the child VCN into the last 8
//!   bytes of the entry it names inside an index block, as
//!   `SetIndexEntryVcnRoot` does in an index root
//!   (`test-disks/windows-interrupted-index-vcn`).
//! * `UpdateRecordDataRoot` overwrites the data of a view index entry in
//!   an index root, which starts at the offset the entry's first two bytes
//!   give: with quota tracking on, `$Quota`'s `$Q` entry for a file's
//!   owner, whose version, flags, bytes charged and (24-byte redo) change
//!   time every allocation updates in place
//!   (`test-disks/windows-interrupted-quota`). It leaves the record's LSN
//!   as it was, as Windows does, so every such redo after the record's
//!   last stamped change is applied.
//! * `UpdateRecordDataAllocation` does the same to a view index entry in
//!   an index block: once a volume's owners outnumber what `$Q`'s root
//!   holds, their entries, and the charges, are in its index blocks. It
//!   leaves the block's LSN as it was too: both of `$Q`'s blocks keep their
//!   LSN on the pre-image and after Windows' restart, which redid many
//!   charges in them (`test-disks/windows-interrupted-quota-spilled`).
//! * `UpdateFileNameRoot` and `UpdateFileNameAllocation`, which refresh
//!   the copy of a file's `$FILE_NAME` an index entry holds, leave the
//!   record's or block's LSN as it was too: on every
//!   `test-disks/windows-interrupted-*` capture, a record or block whose
//!   newest redo is one of them keeps, after Windows' restart, the LSN of
//!   its newest other change, or the pre-image's (#643).
//! * `DeleteIndexEntryAllocation` moves the entries after it down and
//!   leaves the bytes past the block's new end as they were; the block's
//!   update sequence array, which records the end of every sector, shows
//!   it.
//! * A log may grow `$MFT` and fill the records it adds, so the replay's
//!   own `$MFT` -- not the one on disk before it -- says where they are.
//! * On clusters smaller than the 4 KiB page NTFS logs by, a page spans
//!   several clusters. The checkpoint's dirty page table lists it by its
//!   first VCN with an LCN per cluster, 0 for a cluster not yet mapped; a
//!   record names the VCN of the block it changes, which may be any
//!   cluster of the page, and LCNs from there only as far as it writes
//!   (`test-disks/windows-interrupted-small-cluster`, 1 KiB clusters).
//!
//! # Formats
//!
//! LFS restart and record pages, the NTFS client record header, and the
//! restart tables are checked against captured Windows logs in
//! `tests/windows_interrupted_fixture.rs` and the Windows replay matrix.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use crate::error::Error;
use crate::mft_io::{apply_fixup_on_read_magic, apply_fixup_on_write_magic, BootParams};

/// Log pages are protected with a 512-byte update sequence stride.
pub(crate) const LFS_STRIDE: u16 = 512;
/// Size of an LFS record header; the client data follows it.
pub(crate) const RECORD_HEADER: usize = 0x30;
/// Log pages an LFS 2.x log keeps for tail copies, between its two restart
/// pages and its record area.
const TAIL_COPY_PAGES: usize = 32;
/// LFS record types.
pub(crate) const LFS_CLIENT_RECORD: u32 = 1;
pub(crate) const LFS_CLIENT_RESTART: u32 = 2;
/// Record page flag: a record ends on this page.
pub(crate) const PAGE_RECORD_END: u32 = 1;
/// Record header flag on records whose redo data may be shorter than its
/// declared length, the rest being zeros.
const RECORD_REDO_ZEROS: u16 = 0x4;
/// A restart-table entry in use.
pub(crate) const ENTRY_ALLOCATED: u32 = 0xFFFF_FFFF;
/// Open attribute table entry size Windows 8 and later write, the only
/// one these tables were checked on.
pub(crate) const OPEN_ATTRIBUTE_ENTRY: usize = 0x28;
/// Transaction table entry size, and the state of a transaction neither
/// prepared nor committed.
pub(crate) const TRANSACTION_ENTRY: usize = 0x28;
const TRANSACTION_ACTIVE: u8 = 1;

// NTFS log operations (redo and undo codes share one numbering).
const NOOP: u16 = 0x00;
pub(crate) const COMPENSATION: u16 = 0x01;
const INITIALIZE_FILE_RECORD: u16 = 0x02;
const DEALLOCATE_FILE_RECORD: u16 = 0x03;
const WRITE_END_OF_FILE_RECORD_SEGMENT: u16 = 0x04;
const CREATE_ATTRIBUTE: u16 = 0x05;
const DELETE_ATTRIBUTE: u16 = 0x06;
pub(crate) const UPDATE_RESIDENT_VALUE: u16 = 0x07;
const UPDATE_NONRESIDENT_VALUE: u16 = 0x08;
const UPDATE_MAPPING_PAIRS: u16 = 0x09;
const DELETE_DIRTY_CLUSTERS: u16 = 0x0A;
const SET_NEW_ATTRIBUTE_SIZES: u16 = 0x0B;
const ADD_INDEX_ENTRY_ROOT: u16 = 0x0C;
const DELETE_INDEX_ENTRY_ROOT: u16 = 0x0D;
const ADD_INDEX_ENTRY_ALLOCATION: u16 = 0x0E;
const DELETE_INDEX_ENTRY_ALLOCATION: u16 = 0x0F;
const WRITE_END_OF_INDEX_BUFFER: u16 = 0x10;
const SET_INDEX_ENTRY_VCN_ROOT: u16 = 0x11;
const SET_INDEX_ENTRY_VCN_ALLOCATION: u16 = 0x12;
const UPDATE_FILE_NAME_ROOT: u16 = 0x13;
const UPDATE_FILE_NAME_ALLOCATION: u16 = 0x14;
const SET_BITS_IN_NONRESIDENT_BITMAP: u16 = 0x15;
const CLEAR_BITS_IN_NONRESIDENT_BITMAP: u16 = 0x16;
const HOT_FIX: u16 = 0x17;
const END_TOP_LEVEL_ACTION: u16 = 0x18;
const PREPARE_TRANSACTION: u16 = 0x19;
const COMMIT_TRANSACTION: u16 = 0x1A;
pub(crate) const FORGET_TRANSACTION: u16 = 0x1B;
pub(crate) const OPEN_NONRESIDENT_ATTRIBUTE: u16 = 0x1C;
pub(crate) const OPEN_ATTRIBUTE_TABLE_DUMP: u16 = 0x1D;
pub(crate) const TRANSACTION_TABLE_DUMP: u16 = 0x20;
const UPDATE_RECORD_DATA_ROOT: u16 = 0x21;
const UPDATE_RECORD_DATA_ALLOCATION: u16 = 0x22;
const UPDATE_RELATIVE_DATA_IN_INDEX: u16 = 0x23;
const UPDATE_RELATIVE_DATA_IN_INDEX2: u16 = 0x24;
const ZERO_END_OF_FILE_RECORD: u16 = 0x25;

/// Operations on an MFT record (`$MFT`'s `$DATA`).
const ON_FILE_RECORD: &[u16] = &[
    INITIALIZE_FILE_RECORD,
    DEALLOCATE_FILE_RECORD,
    CREATE_ATTRIBUTE,
    DELETE_ATTRIBUTE,
    UPDATE_RESIDENT_VALUE,
    UPDATE_MAPPING_PAIRS,
    SET_NEW_ATTRIBUTE_SIZES,
    ADD_INDEX_ENTRY_ROOT,
    DELETE_INDEX_ENTRY_ROOT,
    SET_INDEX_ENTRY_VCN_ROOT,
    UPDATE_FILE_NAME_ROOT,
    UPDATE_RECORD_DATA_ROOT,
    ZERO_END_OF_FILE_RECORD,
];
/// Operations on an index block (`$INDEX_ALLOCATION`).
const ON_INDEX_BLOCK: &[u16] = &[
    ADD_INDEX_ENTRY_ALLOCATION,
    DELETE_INDEX_ENTRY_ALLOCATION,
    WRITE_END_OF_INDEX_BUFFER,
    SET_INDEX_ENTRY_VCN_ALLOCATION,
    UPDATE_FILE_NAME_ALLOCATION,
    UPDATE_RECORD_DATA_ALLOCATION,
];

fn op_name(op: u16) -> &'static str {
    const NAMES: [&str; 38] = [
        "Noop",
        "CompensationLogRecord",
        "InitializeFileRecordSegment",
        "DeallocateFileRecordSegment",
        "WriteEndOfFileRecordSegment",
        "CreateAttribute",
        "DeleteAttribute",
        "UpdateResidentValue",
        "UpdateNonresidentValue",
        "UpdateMappingPairs",
        "DeleteDirtyClusters",
        "SetNewAttributeSizes",
        "AddIndexEntryRoot",
        "DeleteIndexEntryRoot",
        "AddIndexEntryAllocation",
        "DeleteIndexEntryAllocation",
        "WriteEndOfIndexBuffer",
        "SetIndexEntryVcnRoot",
        "SetIndexEntryVcnAllocation",
        "UpdateFileNameRoot",
        "UpdateFileNameAllocation",
        "SetBitsInNonresidentBitMap",
        "ClearBitsInNonresidentBitMap",
        "HotFix",
        "EndTopLevelAction",
        "PrepareTransaction",
        "CommitTransaction",
        "ForgetTransaction",
        "OpenNonresidentAttribute",
        "OpenAttributeTableDump",
        "AttributeNamesDump",
        "DirtyPageTableDump",
        "TransactionTableDump",
        "UpdateRecordDataRoot",
        "UpdateRecordDataAllocation",
        "UpdateRelativeDataInIndex",
        "UpdateRelativeDataInIndex2",
        "ZeroEndOfFileRecord",
    ];
    NAMES.get(op as usize).copied().unwrap_or("unknown")
}

fn refuse(why: impl std::fmt::Display) -> Error {
    refuse_until(137, why)
}

/// A refusal of a shape no capture has held yet, naming the open issue
/// that waits for one, so the message outlives #137.
fn refuse_until(issue: u32, why: impl std::fmt::Display) -> Error {
    Error::io(format!(
        "$LogFile cannot be replayed in full ({why}), so nothing was replayed \
         (rust-fs-ntfs#{issue})"
    ))
}

/// The refusal of a redo operation replay does not perform, naming the
/// issue that waits for a capture holding one.
fn unperformed(lsn: u64, op: u16) -> Error {
    let issue = match op {
        WRITE_END_OF_FILE_RECORD_SEGMENT => 650,
        DELETE_DIRTY_CLUSTERS => 651,
        UPDATE_RELATIVE_DATA_IN_INDEX | UPDATE_RELATIVE_DATA_IN_INDEX2 => 652,
        HOT_FIX => 1158,
        // A code NTFS does not define: a damaged log, not missing work.
        _ => 137,
    };
    refuse_until(
        issue,
        format!(
            "LSN {lsn:#x} holds a {} ({op:#x}) redo, which replay does not perform yet",
            op_name(op)
        ),
    )
}

pub(crate) fn u16_at(b: &[u8], off: usize) -> Result<u16, Error> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| refuse(format!("a field at {off:#x} is past its structure")))
}
pub(crate) fn u32_at(b: &[u8], off: usize) -> Result<u32, Error> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| refuse(format!("a field at {off:#x} is past its structure")))
}
pub(crate) fn u64_at(b: &[u8], off: usize) -> Result<u64, Error> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| refuse(format!("a field at {off:#x} is past its structure")))
}
fn put(b: &mut [u8], off: usize, data: &[u8]) -> Result<(), Error> {
    let end = off
        .checked_add(data.len())
        .filter(|&e| e <= b.len())
        .ok_or_else(|| {
            refuse(format!(
                "a write of {} bytes at {off:#x} runs past a {}-byte block",
                data.len(),
                b.len()
            ))
        })?;
    b[off..end].copy_from_slice(data);
    Ok(())
}
fn put_u32(b: &mut [u8], off: usize, v: u32) -> Result<(), Error> {
    put(b, off, &v.to_le_bytes())
}
fn put_u64(b: &mut [u8], off: usize, v: u64) -> Result<(), Error> {
    put(b, off, &v.to_le_bytes())
}

/// Shift `b[at..used]` up by `data.len()` and write `data` at `at`.
fn insert(b: &mut [u8], at: usize, used: usize, data: &[u8]) -> Result<(), Error> {
    if at > used || used + data.len() > b.len() {
        return Err(refuse(format!(
            "an insert of {} bytes at {at:#x} does not fit a block using {used:#x} of {:#x}",
            data.len(),
            b.len()
        )));
    }
    b.copy_within(at..used, at + data.len());
    b[at..at + data.len()].copy_from_slice(data);
    Ok(())
}

/// Remove `n` bytes at `at` from `b[..used]`, shifting the rest down.
fn remove(b: &mut [u8], at: usize, n: usize, used: usize) -> Result<(), Error> {
    if at.checked_add(n).is_none_or(|e| e > used) || used > b.len() {
        return Err(refuse(format!(
            "a removal of {n} bytes at {at:#x} runs past the {used:#x} bytes in use"
        )));
    }
    b.copy_within(at + n..used, at);
    b[used - n..used].fill(0);
    Ok(())
}

/// [`remove`], leaving the `n` bytes before `used` as they were.
fn shift_down(b: &mut [u8], at: usize, n: usize, used: usize) -> Result<(), Error> {
    if at.checked_add(n).is_none_or(|e| e > used) || used > b.len() {
        return Err(refuse(format!(
            "a removal of {n} bytes at {at:#x} runs past the {used:#x} bytes in use"
        )));
    }
    b.copy_within(at + n..used, at);
    Ok(())
}

/// Reads `buf.len()` bytes of `$LogFile` at a log offset.
pub type ReadLog<'a> = dyn Fn(u64, &mut [u8]) -> Result<(), Error> + 'a;

/// Where a [`Log`]'s pages come from.
pub(crate) enum LogSource<'a> {
    /// The whole log, already in memory: every valid page copy is kept.
    Slice(&'a [u8]),
    /// A log of `len` bytes read on demand at log offsets: only the restart
    /// and tail-copy pages are kept, and a record-area page is read, one
    /// page at a time, when a record needs it.
    Read { len: usize, read: &'a ReadLog<'a> },
}

impl LogSource<'_> {
    fn len(&self) -> usize {
        match self {
            LogSource::Slice(bytes) => bytes.len(),
            LogSource::Read { len, .. } => *len,
        }
    }

    /// The `n` bytes at `at`, or `None` when they run past the log.
    fn bytes(&self, at: usize, n: usize) -> Result<Option<Vec<u8>>, Error> {
        if at.checked_add(n).is_none_or(|end| end > self.len()) {
            return Ok(None);
        }
        match self {
            LogSource::Slice(bytes) => Ok(Some(bytes[at..at + n].to_vec())),
            LogSource::Read { read, .. } => {
                let mut buf = vec![0; n];
                read(at as u64, &mut buf)?;
                Ok(Some(buf))
            }
        }
    }
}

/// The log, with every valid copy of every record page: held in memory for
/// a [`LogSource::Slice`], read when needed for a [`LogSource::Read`].
pub(crate) struct Log<'a> {
    source: LogSource<'a>,
    len: usize,
    pub(crate) log_page: usize,
    seq_bits: u32,
    pub(crate) data_offset: usize,
    /// The first page of the record area: where the log continues when it
    /// wraps past its end, its sequence number one higher.
    pub(crate) first_page: usize,
    /// The oldest LSN the newest restart area's client still needs, when a
    /// client has the log open.
    pub(crate) oldest: Option<u64>,
    /// Home page offset -> (last LSN, whether this copy sits at that
    /// offset, page with fixups undone), one per valid copy: the page
    /// itself and any tail copy of it.
    pub(crate) copies: HashMap<usize, Vec<(u64, bool, Vec<u8>)>>,
    /// The LSN of the last record the log holds.
    pub(crate) newest: u64,
}

impl Log<'_> {
    pub(crate) fn offset(&self, lsn: u64) -> usize {
        ((lsn << self.seq_bits) >> (self.seq_bits - 3)) as usize
    }
    pub(crate) fn lsn(&self, wrap: u64, offset: usize) -> u64 {
        (wrap << (64 - self.seq_bits)) | (offset as u64 >> 3)
    }
    pub(crate) fn wrap(&self, lsn: u64) -> u64 {
        lsn >> (64 - self.seq_bits)
    }

    /// The newest valid copy of the page at `home` that already holds `lsn`.
    ///
    /// The newest copy wins; between copies equally new, the one at its
    /// home. Two tail copies equally new and different are refused.
    pub(crate) fn page(&self, home: usize, lsn: u64) -> Result<Cow<'_, [u8]>, Error> {
        let mut candidates: Vec<(u64, bool, Cow<'_, [u8]>)> = self
            .copies
            .get(&home)
            .map(|c| {
                c.iter()
                    .filter(|(last, _, _)| *last >= lsn)
                    .map(|(last, at_home, page)| (*last, *at_home, Cow::Borrowed(page.as_slice())))
                    .collect()
            })
            .unwrap_or_default();
        // A record-area page read on demand is the copy at its home.
        if matches!(self.source, LogSource::Read { .. }) && home >= self.first_page {
            if let Some((last, page)) = record_page(&self.source, home, self.log_page)? {
                if last >= lsn {
                    candidates.push((last, true, Cow::Owned(page)));
                }
            }
        }
        let best = candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, (last, at_home, _))| (*last, *at_home))
            .map(|(index, _)| index)
            .ok_or_else(|| {
                refuse(format!(
                    "no valid copy of the log page at {home:#x} holds LSN {lsn:#x}"
                ))
            })?;
        let (best_last, best_home) = (candidates[best].0, candidates[best].1);
        if !best_home
            && candidates.iter().any(|(last, at_home, page)| {
                *last == best_last && !at_home && *page != candidates[best].2
            })
        {
            return Err(refuse(format!(
                "two different tail copies of the log page at {home:#x} are equally new"
            )));
        }
        Ok(candidates.swap_remove(best).2)
    }

    /// The record at `lsn`: its header and its client data, and the LSN
    /// of the record after it.
    pub(crate) fn record(&self, lsn: u64) -> Result<([u8; RECORD_HEADER], Vec<u8>, u64), Error> {
        self.record_bounded(lsn, self.len)
    }

    fn record_bounded(
        &self,
        lsn: u64,
        max_record_bytes: usize,
    ) -> Result<([u8; RECORD_HEADER], Vec<u8>, u64), Error> {
        let at = self.offset(lsn);
        let lps = self.log_page;
        let (mut home, within) = (at - at % lps, at % lps);
        if lsn == 0 || at >= self.len || within < self.data_offset || within + RECORD_HEADER > lps {
            return Err(refuse(format!(
                "LSN {lsn:#x} is outside a record data area"
            )));
        }
        let page = self.page(home, lsn)?;
        if u64_at(&page, within)? != lsn || within + RECORD_HEADER > lps {
            return Err(refuse(format!(
                "the record at LSN {lsn:#x} is not where it says"
            )));
        }
        let mut header = [0u8; RECORD_HEADER];
        header.copy_from_slice(&page[within..within + RECORD_HEADER]);
        let len = u32_at(&header, 0x18)? as usize;
        if len > self.len || len > max_record_bytes {
            return Err(refuse(format!(
                "the record at LSN {lsn:#x} claims {len} bytes, exceeding the log or record budget {max_record_bytes}"
            )));
        }
        let mut data =
            page[within + RECORD_HEADER..(within + RECORD_HEADER + len).min(lps)].to_vec();
        let mut end = within + RECORD_HEADER + data.len();
        // Whether the log wrapped between this record's start and the next.
        let mut wrapped = false;
        while data.len() < len {
            home += lps;
            if home + lps > self.len {
                // The record continues on the record area's first page.
                home = self.first_page;
                wrapped = true;
            }
            let page = self.page(home, lsn)?;
            let take = (len - data.len()).min(lps - self.data_offset);
            data.extend_from_slice(&page[self.data_offset..self.data_offset + take]);
            end = self.data_offset + take;
        }
        // The next record starts 8-aligned after this one, on the next
        // page when fewer than a record header's bytes remain on this one.
        let mut next = home + end.div_ceil(8) * 8;
        if lps - next % lps < RECORD_HEADER {
            next = next - next % lps + lps;
        }
        if next >= self.len {
            // Past the last page: the next record starts the record area's
            // first page.
            next = self.first_page;
            wrapped = true;
        }
        if next.is_multiple_of(lps) {
            next += self.data_offset;
        }
        Ok((
            header,
            data,
            self.lsn(self.wrap(lsn) + u64::from(wrapped), next),
        ))
    }
}

/// The parts of a restart area replay needs.
struct Restart {
    current_lsn: u64,
    seq_bits: u32,
    log_page: usize,
    data_offset: usize,
    file_size: u64,
    major: i16,
    /// The in-use client's restart LSN: its last checkpoint.
    checkpoint: Option<u64>,
    /// The oldest LSN that client still needs.
    oldest: Option<u64>,
}

/// The record page at `at`, its fixups undone, and its last LSN; `None`
/// when it is not a valid `RCRD` page.
fn record_page(
    source: &LogSource<'_>,
    at: usize,
    lps: usize,
) -> Result<Option<(u64, Vec<u8>)>, Error> {
    let Some(mut page) = source.bytes(at, lps)? else {
        return Ok(None);
    };
    if &page[..4] != b"RCRD" || apply_fixup_on_read_magic(&mut page, LFS_STRIDE, b"RCRD").is_err() {
        return Ok(None);
    }
    Ok(Some((u64_at(&page, 0x08)?, page)))
}

fn restart(source: &LogSource<'_>, at: usize, sps: usize) -> Result<Restart, Error> {
    let mut page = source
        .bytes(at, sps)?
        .ok_or_else(|| refuse(format!("no restart page at {at:#x}")))?;
    apply_fixup_on_read_magic(&mut page, LFS_STRIDE, b"RSTR")
        .map_err(|e| refuse(format!("restart page at {at:#x}: {e}")))?;
    let ra = u16_at(&page, 0x18)? as usize;
    let clients = u16_at(&page, ra + 0x08)?;
    let in_use = u16_at(&page, ra + 0x0C)?;
    let (oldest, checkpoint) = if in_use == 0xFFFF {
        (None, None)
    } else {
        if in_use >= clients {
            return Err(refuse(format!("in-use client {in_use} of {clients}")));
        }
        let client = ra + u16_at(&page, ra + 0x16)? as usize + in_use as usize * 0xA0;
        (
            Some(u64_at(&page, client)?),
            Some(u64_at(&page, client + 0x08)?),
        )
    };
    Ok(Restart {
        current_lsn: u64_at(&page, ra)?,
        seq_bits: u32_at(&page, ra + 0x10)?,
        log_page: u32_at(&page, 0x14)? as usize,
        data_offset: u16_at(&page, ra + 0x26)? as usize,
        file_size: u64_at(&page, ra + 0x18)?,
        major: u16_at(&page, 0x1C)? as i16,
        checkpoint,
        oldest,
    })
}

/// A block of metadata the replay has read, and changed, in memory.
struct Block {
    /// `FILE` or `INDX`.
    magic: &'static [u8; 4],
    /// With fixups undone, when it read as a block of its kind.
    bytes: Vec<u8>,
    /// Whether it read as one (a torn or never-written block does not).
    valid: bool,
    changed: bool,
    /// Rolled back already, by a replay that stopped before it emptied the
    /// log: it carries [`undone_lsn`]'s stamp.
    undone: bool,
    /// The MFT record number, for a `FILE` block.
    record: Option<u64>,
}

/// A dirty page: the oldest LSN that may not be on disk, and the LCN of
/// each of its clusters from the VCN it is entered under (`None` for a
/// page first dirtied after the checkpoint).
type DirtyPage = (u64, Option<Vec<u64>>);

/// One logged page of a raw attribute (a bitmap, a non-resident value),
/// addressed by its offset in the page. Its clusters need not be
/// contiguous, so each is read and kept on its own, by LCN.
struct RawPage<'a, 'r> {
    raw: &'a mut BTreeMap<u64, Vec<u8>>,
    read: &'a mut ReadVolume<'r>,
    /// The page's clusters, in order.
    lcns: &'a [u64],
    cluster_size: u64,
}

impl RawPage<'_, '_> {
    fn byte(&mut self, at: usize) -> Result<&mut u8, Error> {
        let cluster = self.cluster_size as usize;
        let lcn = *self
            .lcns
            .get(at / cluster)
            .ok_or_else(|| refuse(format!("byte {at:#x} is past its page")))?;
        let bytes = match self.raw.entry(lcn) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let mut buf = vec![0u8; cluster];
                (self.read)(lcn * self.cluster_size, &mut buf)?;
                e.insert(buf)
            }
        };
        Ok(&mut bytes[at % cluster])
    }
}

/// Reads `buf.len()` bytes of the volume at a byte offset.
pub type ReadVolume<'a> = dyn FnMut(u64, &mut [u8]) -> Result<(), Error> + 'a;

/// Every write a full replay makes, none of them made yet.
#[derive(Debug, Default)]
pub struct Plan {
    /// Device byte offset -> bytes to write there (fixups applied).
    pub writes: BTreeMap<u64, Vec<u8>>,
    /// Every MFT record the replay writes, by number, and the device byte
    /// offset the log put it at. The caller checks each against where this
    /// volume's `$MFT` has that record before writing anything: a log that
    /// is not this volume's must not be replayed onto it.
    pub mft_records: Vec<(u64, u64)>,
    /// Every MFT record the log names whose block reads as one, by number and the
    /// device byte offset the log puts it at, changed by this replay or not. A record already carrying the log's LSN, because an earlier
    /// replay stopped after writing it, is not changed again, and its `$MFTMirr`
    /// copy may still be the one that replay stopped before writing.
    pub mirror_records: Vec<(u64, u64)>,
    /// Records read from the oldest dirty page to the log's end.
    pub records: u64,
    /// Redo operations applied.
    pub applied: u64,
    /// The checkpoint the analysis started from, and the last LSN.
    pub checkpoint: u64,
    pub last_lsn: u64,
}

/// The LSN a block carries once undo has rolled it back: one past the
/// log's last. No record has it, since a record's LSN counts 8-byte units
/// and every record is longer, so a rerun of a replay that stopped part-way
/// can tell a block it already rolled back from one it has not (#137). It
/// is also past every redo record, so redo leaves the block alone too.
fn undone_lsn(last_lsn: u64) -> u64 {
    last_lsn + 1
}

/// Shared read-only page selection and fixup validation for replay and inspection.
pub(crate) fn read_log(log: &[u8]) -> Result<(Log<'_>, Option<u64>), Error> {
    read_log_from(LogSource::Slice(log))
}

/// [`read_log`] over a log read a page at a time: the same page selection
/// and the same refusals, holding only the restart and tail-copy pages.
pub(crate) fn read_log_from(source: LogSource<'_>) -> Result<(Log<'_>, Option<u64>), Error> {
    let log_len = source.len();
    // ---- the restart area ------------------------------------------------
    let head = source.bytes(0, 0x14.min(log_len))?.unwrap_or_default();
    let sps = u32_at(&head, 0x10)? as usize;
    if !(512..=65536).contains(&sps) || !sps.is_power_of_two() {
        return Err(refuse(format!("a system page size of {sps}")));
    }
    let ra = match (restart(&source, 0, sps), restart(&source, sps, sps)) {
        (Ok(a), Ok(b)) => {
            if b.current_lsn > a.current_lsn {
                b
            } else {
                a
            }
        }
        (Ok(a), Err(_)) | (Err(_), Ok(a)) => a,
        (Err(a), Err(_)) => return Err(a),
    };
    if ra.major != 2 {
        return Err(refuse_until(
            1159,
            format!(
                "LFS version {}, and replay has been checked only on the 2.x logs Windows 8 \
                 and later write",
                ra.major
            ),
        ));
    }
    let lps = ra.log_page;
    if !(512..=65536).contains(&lps)
        || !lps.is_power_of_two()
        || !(3..64).contains(&ra.seq_bits)
        || ra.data_offset < 0x28
        || ra.data_offset >= lps
        || ra.file_size != log_len as u64
    {
        return Err(refuse(format!(
            "log geometry: page {lps}, data offset {:#x}, {} sequence bits, file size {} of {}",
            ra.data_offset, ra.seq_bits, ra.file_size, log_len
        )));
    }

    // ---- every valid copy of every record page ---------------------------
    let whole = matches!(source, LogSource::Slice(_));
    let record_area = 2 * sps + TAIL_COPY_PAGES * lps;
    let mut l = Log {
        source,
        len: log_len,
        log_page: lps,
        seq_bits: ra.seq_bits,
        data_offset: ra.data_offset,
        first_page: 0,
        oldest: ra.oldest,
        copies: HashMap::new(),
        newest: 0,
    };
    // A page names its home through its last LSN. Only a page in the tail
    // area -- before the record area -- is a copy of another page: in the record area, a page no record starts on
    // carries the LSN of the record spanning into it, which names the page
    // before it.
    //
    // Read on demand, a record-area page is kept only for the scan's
    // newest LSN: [`Log::page`] reads it again at its home when needed.
    let mut pages = Vec::new();
    let mut at = 2 * sps;
    while at + lps <= log_len {
        if let Some((last, page)) = record_page(&l.source, at, lps)? {
            if u32_at(&page, 0x10)? & PAGE_RECORD_END != 0 {
                l.newest = l.newest.max(u64_at(&page, 0x20)?);
            }
            if whole || at < record_area {
                let home = l.offset(last);
                pages.push((at, home - home % lps, last, page));
            }
        }
        at += lps;
    }
    // The record area is where the layout puts it, not the first page found
    // at its own home: the first page may hold only the continuation of a
    // record that wrapped, its last LSN naming the log's last page (#654).
    if record_area + lps > log_len {
        return Err(refuse(format!(
            "log geometry: no record area after the tail copies in a log of {log_len} bytes"
        )));
    }
    l.first_page = record_area;
    // A tail copy's last LSN names the record that ENDS on it. When that
    // record ends before the offset it starts at, it started on an earlier
    // page, and the copy is of the page it ends on: placed once every
    // copy of its start page is known, from the record's length.
    let mut ends_elsewhere = Vec::new();
    for (at, home, last, page) in pages {
        if home != at && at < record_area {
            let within = l.offset(last) % lps;
            if u32_at(&page, 0x10)? & PAGE_RECORD_END != 0
                && u64_at(&page, 0x20)? == last
                && (u16_at(&page, 0x18)? as usize) <= within
            {
                ends_elsewhere.push((home, last, page.clone()));
            } else {
                l.copies
                    .entry(home)
                    .or_default()
                    .push((last, false, page.clone()));
            }
        }
        l.copies.entry(at).or_default().push((last, true, page));
    }
    let mut placed = Vec::new();
    for (start, last, page) in ends_elsewhere {
        // A start page no copy holds leaves this copy unplaced, and the
        // record unreadable, which the walk refuses by name.
        let Ok(len) = l
            .page(start, last)
            .and_then(|p| u32_at(&p, l.offset(last) % lps + 0x18))
        else {
            continue;
        };
        if len as usize > log_len {
            continue;
        }
        let Some(on_start) = lps.checked_sub(l.offset(last) % lps + RECORD_HEADER) else {
            continue;
        };
        let rest = (len as usize).saturating_sub(on_start);
        let mut home = start;
        for _ in 0..rest.div_ceil(lps - l.data_offset).max(1) {
            home += lps;
            if home + lps > log_len {
                home = l.first_page;
            }
        }
        placed.push((home, last, page));
    }
    for (home, last, page) in placed {
        l.copies.entry(home).or_default().push((last, false, page));
    }
    Ok((l, ra.checkpoint))
}

/// Plan the replay of `log` -- the whole of `$LogFile`'s `$DATA` -- over
/// the volume `read` reads, whose geometry is `params`. Writes nothing.
pub fn plan(log: &[u8], params: &BootParams, read: &mut ReadVolume<'_>) -> Result<Plan, Error> {
    let (l, checkpoint) = read_log(log)?;
    let checkpoint = checkpoint.ok_or_else(|| refuse("no client has the log open"))?;
    // ---- the checkpoint and the tables it dumped -------------------------
    let (header, body, _) = l.record(checkpoint)?;
    if u32_at(&header, 0x20)? != LFS_CLIENT_RESTART || body.len() < 0x40 {
        return Err(refuse(format!(
            "the checkpoint at LSN {checkpoint:#x} is not one"
        )));
    }
    if u32_at(&body, 0x00)? != 1 {
        return Err(refuse(format!(
            "an NTFS restart area of version {}, and replay has been checked only on 1",
            u32_at(&body, 0x00)?
        )));
    }
    // The first checkpoint after the log was emptied has nothing before it
    // to start from: its start is 0 and it dumped no tables, so analysis
    // starts at the checkpoint itself
    // (`test-disks/windows-interrupted-fresh-log`).
    let start = match u64_at(&body, 0x08)? {
        0 => checkpoint,
        s => s,
    };
    let table = |lsn: u64, op: u16| -> Result<Option<Vec<u8>>, Error> {
        if lsn == 0 {
            return Ok(None);
        }
        let (_, data, _) = l.record(lsn)?;
        if u16_at(&data, 0x00)? != op {
            return Err(refuse(format!(
                "the table at LSN {lsn:#x} is not a {}",
                op_name(op)
            )));
        }
        let (off, len) = (u16_at(&data, 0x04)? as usize, u16_at(&data, 0x06)? as usize);
        data.get(off..off + len)
            .map(|t| Some(t.to_vec()))
            .ok_or_else(|| refuse(format!("the table at LSN {lsn:#x} is truncated")))
    };
    let entries = |t: &[u8]| -> Result<Vec<(usize, Vec<u8>)>, Error> {
        let (size, count) = (u16_at(t, 0)? as usize, u16_at(t, 2)? as usize);
        let mut out = Vec::new();
        for i in 0..count {
            let at = 0x18 + i * size;
            let e = t
                .get(at..at + size)
                .ok_or_else(|| refuse("a restart table entry past its table"))?;
            if u32_at(e, 0)? == ENTRY_ALLOCATED {
                out.push((at, e.to_vec()));
            }
        }
        Ok(out)
    };
    // Target attribute (an offset into this table) -> (type, MFT record).
    let mut open: HashMap<u16, (u32, u64)> = HashMap::new();
    if let Some(t) = table(u64_at(&body, 0x10)?, OPEN_ATTRIBUTE_TABLE_DUMP)? {
        if u16_at(&t, 0)? as usize != OPEN_ATTRIBUTE_ENTRY {
            return Err(refuse(format!(
                "open attribute entries of {} bytes, and replay has been checked only on {}",
                u16_at(&t, 0)?,
                OPEN_ATTRIBUTE_ENTRY
            )));
        }
        for (at, e) in entries(&t)? {
            open.insert(
                at as u16,
                (u32_at(&e, 0x08)?, u64_at(&e, 0x10)? & 0xFFFF_FFFF_FFFF),
            );
        }
    }
    // (target attribute, VCN of the page's first cluster) -> (oldest LSN,
    // the LCN of each of the page's clusters). A page spans more than one
    // cluster when clusters are smaller than the page NTFS logs by.
    let mut dirty: HashMap<(u16, u64), DirtyPage> = HashMap::new();
    if let Some(t) = table(u64_at(&body, 0x20)?, 0x1F)? {
        for (_, e) in entries(&t)? {
            let count = u32_at(&e, 0x0C)? as usize;
            let lcns = (0..count)
                .map(|i| u64_at(&e, 0x20 + 8 * i))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| refuse("a dirty page whose clusters run past its entry"))?;
            if lcns.is_empty() {
                return Err(refuse_until(654, "a dirty page of no clusters"));
            }
            // A record names the VCN of the block it changes, which may be
            // any cluster of the page, so each cluster is entered under its
            // own VCN with the page's LCNs from there on.
            let (target, vcn, oldest) = (
                u32_at(&e, 0x04)? as u16,
                u64_at(&e, 0x10)?,
                u64_at(&e, 0x18)?,
            );
            for (key, lcns) in page_clusters(target, vcn, &lcns)? {
                dirty.insert(key, (oldest, Some(lcns)));
            }
        }
    }
    // Transactions open at the checkpoint, by their offset in the table,
    // which is the id their records carry: (whether there is anything to
    // undo, the LSN of their last record).
    let mut checkpoint_transactions: Vec<(u32, (bool, u64))> = Vec::new();
    if let Some(t) = table(u64_at(&body, 0x28)?, TRANSACTION_TABLE_DUMP)? {
        if (u16_at(&t, 0)? as usize) < TRANSACTION_ENTRY {
            return Err(refuse(format!(
                "transaction entries of {} bytes",
                u16_at(&t, 0)?
            )));
        }
        for (at, e) in entries(&t)? {
            if e[0x04] != TRANSACTION_ACTIVE {
                return Err(refuse_until(
                    653,
                    format!(
                        "the checkpoint lists transaction {at} in state {}, and only active \
                         ones have been seen",
                        e[0x04]
                    ),
                ));
            }
            let undo_next = u64_at(&e, 0x18)?;
            checkpoint_transactions.push((at as u32, (undo_next != 0, u64_at(&e, 0x10)?)));
        }
    }

    // ---- every record from the oldest dirty page to the end --------------
    let redo_start = dirty
        .values()
        .map(|d| d.0)
        .min()
        .unwrap_or(start)
        .min(start);
    let mut records = Vec::new();
    let mut lsn = redo_start;
    loop {
        let (header, data, next) = l.record(lsn)?;
        records.push((lsn, header, data));
        if lsn >= l.newest {
            break;
        }
        if next <= lsn {
            return Err(refuse(format!(
                "the record after LSN {lsn:#x} goes backwards"
            )));
        }
        lsn = next;
    }
    if lsn != l.newest {
        return Err(refuse(format!(
            "the records stop at LSN {lsn:#x}, not at the last one, {:#x}",
            l.newest
        )));
    }

    // ---- analysis, from the checkpoint's start ---------------------------
    // Transaction -> (whether anything in it is to be undone, its last
    // record's LSN).
    let mut open_transactions: BTreeMap<u32, (bool, u64)> =
        checkpoint_transactions.into_iter().collect();
    for (lsn, header, data) in &records {
        if *lsn < start || u32_at(header, 0x20)? != LFS_CLIENT_RECORD {
            continue;
        }
        let (redo, undo) = (u16_at(data, 0)?, u16_at(data, 2)?);
        let transaction = u32_at(header, 0x24)?;
        if redo == FORGET_TRANSACTION {
            open_transactions.remove(&transaction);
        } else {
            if matches!(redo, PREPARE_TRANSACTION | COMMIT_TRANSACTION) {
                return Err(refuse_until(
                    653,
                    format!(
                        "transaction {transaction} is prepared or committed at LSN {lsn:#x} \
                         and not forgotten, which no capture has shown"
                    ),
                ));
            }
            let t = open_transactions.entry(transaction).or_default();
            t.0 |= !matches!(undo, NOOP | COMPENSATION);
            t.1 = *lsn;
        }
        if redo == OPEN_NONRESIDENT_ATTRIBUTE {
            let e = redo_data(header, data)?;
            if e.len() < OPEN_ATTRIBUTE_ENTRY {
                return Err(refuse(format!(
                    "a short open attribute entry at LSN {lsn:#x}"
                )));
            }
            open.insert(
                u16_at(data, 0x0C)?,
                (u32_at(&e, 0x08)?, u64_at(&e, 0x10)? & 0xFFFF_FFFF_FFFF),
            );
        } else if u16_at(data, 0x0E)? > 0 {
            dirty
                .entry((u16_at(data, 0x0C)?, u64_at(data, 0x18)?))
                .or_insert((*lsn, None));
        }
    }
    // ---- undo, gathered: every transaction still open at the log's end
    // is rolled back, its records newest first along their undo-next chain.
    // Each becomes a record whose redo is the original's undo, applied
    // after redo whatever the page's LSN, since the change it reverses may
    // already be on disk. Across transactions, newest first.
    let mut undo = Vec::new();
    for (&transaction, &(to_undo, last)) in &open_transactions {
        if !to_undo {
            continue;
        }
        let mut lsn = last;
        while lsn != 0 {
            let (header, data, _) = l.record(lsn)?;
            if u32_at(&header, 0x20)? != LFS_CLIENT_RECORD || u32_at(&header, 0x24)? != transaction
            {
                return Err(refuse(format!(
                    "transaction {transaction}'s undo chain reaches LSN {lsn:#x}, which is \
                     not its record"
                )));
            }
            if !matches!(u16_at(&data, 2)?, NOOP | COMPENSATION) {
                undo.push((lsn, undo_as_redo(&header, &data)?));
            }
            let next = u64_at(&header, 0x10)?;
            if next >= lsn {
                return Err(refuse(format!(
                    "transaction {transaction}'s undo chain goes forward at LSN {lsn:#x}"
                )));
            }
            lsn = next;
        }
    }
    undo.sort_by_key(|u| std::cmp::Reverse(u.0));

    // ---- redo ------------------------------------------------------------
    let cluster = params.cluster_size as usize;
    let bps = params.bytes_per_sector;
    let mut blocks: BTreeMap<u64, Block> = BTreeMap::new();
    let mut raw: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut applied = 0u64;
    let undo: Vec<_> = undo
        .into_iter()
        .map(|(lsn, (header, data))| (lsn, header, data))
        .collect();
    let all = records
        .iter()
        .map(|r| (r, false))
        .chain(undo.iter().map(|r| (r, true)));
    for ((lsn, header, data), undoing) in all {
        let lsn = *lsn;
        if u32_at(header, 0x20)? != LFS_CLIENT_RECORD {
            continue;
        }
        let op = u16_at(data, 0)?;
        if matches!(
            op,
            NOOP | COMPENSATION
                | END_TOP_LEVEL_ACTION
                | PREPARE_TRANSACTION
                | COMMIT_TRANSACTION
                | FORGET_TRANSACTION
                | OPEN_NONRESIDENT_ATTRIBUTE
        ) || (OPEN_ATTRIBUTE_TABLE_DUMP..=TRANSACTION_TABLE_DUMP).contains(&op)
        {
            continue;
        }
        let supported = ON_FILE_RECORD.contains(&op)
            || ON_INDEX_BLOCK.contains(&op)
            || matches!(
                op,
                UPDATE_NONRESIDENT_VALUE
                    | SET_BITS_IN_NONRESIDENT_BITMAP
                    | CLEAR_BITS_IN_NONRESIDENT_BITMAP
            );
        if !supported {
            return Err(unperformed(lsn, op));
        }
        let target = u16_at(data, 0x0C)?;
        let vcn = u64_at(data, 0x18)?;
        let page_entry = dirty.get(&(target, vcn));
        if !undoing && page_entry.is_none_or(|(oldest, _)| lsn < *oldest) {
            continue;
        }
        let dirty_lcns = page_entry.and_then(|(_, l)| l.as_ref());
        // The page's clusters, from its first VCN: one LCN each. A page
        // spans several when clusters are smaller than the page.
        let lcns = (0..u16_at(data, 0x0E)? as usize)
            .map(|i| u64_at(data, 0x20 + 8 * i))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| refuse(format!("LSN {lsn:#x} names more clusters than it holds")))?;
        if lcns.is_empty() {
            return Err(refuse(format!(
                "LSN {lsn:#x} names no cluster for its page"
            )));
        }
        // A record names the page's clusters only as far as it writes, and
        // the checkpoint has 0 for a cluster of the page not yet mapped:
        // the two must agree wherever both name one.
        if let Some(d) = dirty_lcns {
            if !lcns_agree(&lcns, d) {
                return Err(refuse(format!(
                    "LSN {lsn:#x} names LCNs {lcns:x?} for a page the checkpoint has at {d:x?}"
                )));
            }
        }
        let &(attr_type, file) = open.get(&target).ok_or_else(|| {
            refuse(format!(
                "LSN {lsn:#x} names attribute {target:#x}, which is not open"
            ))
        })?;
        let page_len = lcns.len() * cluster;
        let in_page = u16_at(data, 0x14)? as usize * 512;
        let (record_off, attr_off) = (u16_at(data, 0x10)? as usize, u16_at(data, 0x12)? as usize);
        let redo = redo_data(header, data)?;

        if op == SET_BITS_IN_NONRESIDENT_BITMAP
            || op == CLEAR_BITS_IN_NONRESIDENT_BITMAP
            || (op == UPDATE_NONRESIDENT_VALUE && attr_type != 0xA0)
        {
            if (attr_type, file) == (0x80, 0) || attr_type == 0xA0 {
                return Err(refuse(format!(
                    "LSN {lsn:#x} writes raw bytes into an MFT record or index block"
                )));
            }
            let mut page = RawPage {
                raw: &mut raw,
                read: &mut *read,
                lcns: &lcns,
                cluster_size: params.cluster_size,
            };
            if op == UPDATE_NONRESIDENT_VALUE {
                let at = in_page + record_off + attr_off;
                if at + redo.len() > page_len {
                    return Err(refuse(format!(
                        "LSN {lsn:#x} writes {} bytes at {at:#x}, past its {page_len}-byte page",
                        redo.len()
                    )));
                }
                for (i, b) in redo.iter().enumerate() {
                    *page.byte(at + i)? = *b;
                }
            } else {
                let (first, count) = (u32_at(&redo, 0)? as usize, u32_at(&redo, 4)? as usize);
                if in_page + (first + count).div_ceil(8) > page_len {
                    return Err(refuse(format!(
                        "LSN {lsn:#x} sets bits past its page ({first}+{count})"
                    )));
                }
                for bit in first..first + count {
                    let byte = page.byte(in_page + bit / 8)?;
                    if op == SET_BITS_IN_NONRESIDENT_BITMAP {
                        *byte |= 1 << (bit % 8);
                    } else {
                        *byte &= !(1 << (bit % 8));
                    }
                }
            }
            applied += 1;
            continue;
        }

        // An MFT record or an index block: read once, LSN-checked.
        let (magic, size): (&'static [u8; 4], usize) = if ON_FILE_RECORD.contains(&op) {
            if (attr_type, file) != (0x80, 0) {
                return Err(refuse(format!(
                    "LSN {lsn:#x}'s {} names attribute {attr_type:#x} of record {file}, not \
                     $MFT's data",
                    op_name(op)
                )));
            }
            (b"FILE", params.file_record_size as usize)
        } else {
            if attr_type != 0xA0 {
                return Err(refuse(format!(
                    "LSN {lsn:#x}'s {} names attribute {attr_type:#x}, not an index allocation",
                    op_name(op)
                )));
            }
            (b"INDX", params.index_block_size as usize)
        };
        if u16_at(data, 0x16)? as usize * 512 != size || in_page + size > page_len {
            return Err(refuse(format!(
                "LSN {lsn:#x} names a {}-byte block at {in_page:#x} in a {page_len}-byte \
                 page, where this volume's blocks are {size} bytes",
                u16_at(data, 0x16)? as usize * 512
            )));
        }
        // The clusters the block itself lies in. It is read and written as
        // one run, so they must follow each other on disk.
        let spans = &lcns[in_page / cluster..=(in_page + size - 1) / cluster];
        if spans.windows(2).any(|w| w[1] != w[0].wrapping_add(1)) {
            return Err(refuse(format!(
                "LSN {lsn:#x} names a block across clusters {spans:x?}, which are not \
                 contiguous"
            )));
        }
        if let Some(lcn) = spans.iter().find(|l| raw.contains_key(l)) {
            return Err(refuse(format!(
                "LCN {lcn:#x} is written both as raw bytes and as {}",
                std::str::from_utf8(magic).unwrap_or("?")
            )));
        }
        let base = spans[0]
            .checked_mul(params.cluster_size)
            .and_then(|b| b.checked_add((in_page % cluster) as u64))
            .ok_or_else(|| refuse(format!("LSN {lsn:#x} names LCN {:#x}", spans[0])))?;
        let block = match blocks.entry(base) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let mut bytes = vec![0u8; size];
                read(base, &mut bytes)?;
                let mut fixed = bytes.clone();
                let valid = apply_fixup_on_read_magic(&mut fixed, bps, magic).is_ok();
                // Checked, as `base` is above: `vcn` is the log record's
                // own `target_vcn`, and the product wrapped in release to
                // name the wrong record for the block replay writes (#507).
                let record = if magic == b"FILE" {
                    let at = vcn
                        .checked_mul(params.cluster_size)
                        .and_then(|b| b.checked_add(in_page as u64))
                        .ok_or_else(|| refuse(format!("LSN {lsn:#x} names VCN {vcn:#x}")))?;
                    Some(at / params.file_record_size)
                } else {
                    None
                };
                let undone = valid && u64_at(&fixed, 0x08)? == undone_lsn(l.newest);
                e.insert(Block {
                    magic,
                    bytes: if valid { fixed } else { bytes },
                    valid,
                    changed: false,
                    undone,
                    record,
                })
            }
        };
        let initialises = (op == INITIALIZE_FILE_RECORD && redo.get(..4) == Some(b"FILE"))
            || (op == UPDATE_NONRESIDENT_VALUE
                && record_off + attr_off == 0
                && redo.get(..4) == Some(b"INDX"));
        if block.valid {
            if !undoing && u64_at(&block.bytes, 0x08)? >= lsn {
                continue;
            }
            // An undo is not idempotent: applied twice, a deleted index
            // entry is put back twice. A block this replay already rolled
            // back, before a stop, is left as it is.
            if undoing && block.undone {
                continue;
            }
        } else if !initialises {
            return Err(refuse(format!(
                "the {} block at byte {base:#x} does not read as one (torn, or never written), \
                 and LSN {lsn:#x}'s {} does not rewrite it whole",
                std::str::from_utf8(magic).unwrap_or("?"),
                op_name(op)
            )));
        } else {
            // Nothing of a torn or never-written block survives its
            // initialisation.
            block.bytes.fill(0);
        }
        if magic == b"FILE" {
            let undo_len = u16_at(data, 0x0A)? as usize;
            redo_file_record(&mut block.bytes, op, record_off, attr_off, &redo, undo_len)
        } else {
            redo_index_block(&mut block.bytes, op, record_off + attr_off, &redo)
        }
        .map_err(|e| e.context(format!("LSN {lsn:#x}, {}", op_name(op))))?;
        // Windows writes a view index entry's data in place and leaves the
        // record's or block's LSN as it was: `$Quota`'s record, and `$Q`'s
        // index blocks, keep an LSN older than every UpdateRecordDataRoot
        // or UpdateRecordDataAllocation they hold, on the pre-image and
        // after Windows' restart (`test-disks/windows-interrupted-quota`,
        // `test-disks/windows-interrupted-quota-spilled`). Its restart does
        // the same when it redoes the `$FILE_NAME` copy an index entry
        // holds: on every `test-disks/windows-interrupted-*` capture, a
        // record or block whose newest redo is an UpdateFileNameRoot or
        // UpdateFileNameAllocation keeps the LSN of its newest other change,
        // or the pre-image's. Undo still stamps it, so that a rerun can tell
        // a block it rolled back.
        let keeps_lsn = matches!(op, UPDATE_RECORD_DATA_ROOT | UPDATE_RECORD_DATA_ALLOCATION)
            || (!undoing && matches!(op, UPDATE_FILE_NAME_ROOT | UPDATE_FILE_NAME_ALLOCATION));
        if !keeps_lsn {
            put_u64(
                &mut block.bytes,
                0x08,
                if undoing { undone_lsn(l.newest) } else { lsn },
            )?;
        }
        block.valid = true;
        block.changed = true;
        applied += 1;
    }

    // ---- the writes ------------------------------------------------------
    let mut plan = Plan {
        records: records.len() as u64,
        applied,
        checkpoint,
        last_lsn: l.newest,
        ..Plan::default()
    };
    for (at, mut block) in blocks {
        if !block.changed {
            if let (Some(n), true) = (block.record, block.valid && block.magic == b"FILE") {
                plan.mirror_records.push((n, at));
            }
            continue;
        }
        apply_fixup_on_write_magic(&mut block.bytes, bps, block.magic)
            .map_err(|e| refuse(format!("the block at byte {at:#x}: {e}")))?;
        if let Some(n) = block.record {
            plan.mft_records.push((n, at));
            plan.mirror_records.push((n, at));
        }
        plan.writes.insert(at, block.bytes);
    }
    for (lcn, bytes) in raw {
        plan.writes.insert(lcn * params.cluster_size, bytes);
    }
    Ok(plan)
}

/// A dirty-page cluster's key (target attribute, VCN) and the page's LCNs
/// from it on.
type PageCluster = ((u16, u64), Vec<u64>);

/// Each cluster of a dirty page the checkpoint lists, keyed by its own VCN
/// with the page's LCNs from it on: a record names the VCN of the block it
/// changes, which may be any cluster of the page.
fn page_clusters(target: u16, vcn: u64, lcns: &[u64]) -> Result<Vec<PageCluster>, Error> {
    (0..lcns.len())
        .map(|i| {
            let at = vcn.checked_add(i as u64).ok_or_else(|| {
                refuse(format!(
                    "a dirty page of {} clusters from VCN {vcn:#x}, past the last VCN",
                    lcns.len()
                ))
            })?;
            Ok(((target, at), lcns[i..].to_vec()))
        })
        .collect()
}

/// Whether a record's LCNs agree with the page's from the record's VCN on:
/// a record names clusters only as far as it writes, and the checkpoint
/// has 0 for a cluster of the page not yet mapped.
fn lcns_agree(record: &[u64], page: &[u64]) -> bool {
    // A cluster past the page's end is one the checkpoint never mapped.
    record.len() <= page.len()
        && !record
            .iter()
            .zip(page)
            .any(|(&mine, &theirs)| theirs != 0 && mine != theirs)
}

/// A client record turned round for undo: its undo operation and data as
/// the redo, and its redo's as the undo, so the redo path applies the
/// undo at the same target. Every byte of undo data must be present: the
/// log leaves out zeros only from redo data.
fn undo_as_redo(
    header: &[u8; RECORD_HEADER],
    data: &[u8],
) -> Result<([u8; RECORD_HEADER], Vec<u8>), Error> {
    let mut header = *header;
    let flags = u16_at(&header, 0x28)? & !RECORD_REDO_ZEROS;
    put(&mut header, 0x28, &flags.to_le_bytes())?;
    let mut data = data.to_vec();
    for (a, b) in [(0x00, 0x02), (0x04, 0x08), (0x06, 0x0A)] {
        let (x, y) = (u16_at(&data, a)?, u16_at(&data, b)?);
        put(&mut data, a, &y.to_le_bytes())?;
        put(&mut data, b, &x.to_le_bytes())?;
    }
    Ok((header, data))
}

/// The redo data of a client record, with any zeros the log left out.
pub(crate) fn redo_data(header: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let (off, len) = (u16_at(data, 0x04)? as usize, u16_at(data, 0x06)? as usize);
    let have = data.get(off..).map_or(&[][..], |d| &d[..d.len().min(len)]);
    if have.len() < len {
        let op = u16_at(data, 0)?;
        let zeros = u16_at(header, 0x28)? & RECORD_REDO_ZEROS != 0
            && matches!(op, UPDATE_RESIDENT_VALUE | ZERO_END_OF_FILE_RECORD);
        if !zeros {
            return Err(refuse(format!(
                "a {} record holds {} of its {len} bytes of redo data",
                op_name(op),
                have.len()
            )));
        }
    }
    let mut out = have.to_vec();
    out.resize(len, 0);
    Ok(out)
}

/// Redo one operation on an MFT record (fixups undone). `a` is the
/// attribute's offset in the record, `off` the offset within it;
/// `undo_len` is the length of the bytes the redo replaces.
fn redo_file_record(
    rec: &mut [u8],
    op: u16,
    a: usize,
    off: usize,
    data: &[u8],
    undo_len: usize,
) -> Result<(), Error> {
    let used = u32_at(rec, 0x18)? as usize;
    if used > rec.len() && op != INITIALIZE_FILE_RECORD {
        return Err(refuse(format!("a record claiming {used:#x} bytes in use")));
    }
    let set_used = |rec: &mut [u8], v: usize| put_u32(rec, 0x18, v as u32);
    // Resize the attribute at `a` from its length to `new_len`, moving
    // everything after it.
    let resize = |rec: &mut [u8], used: usize, new_len: usize| -> Result<usize, Error> {
        let len = u32_at(rec, a + 4)? as usize;
        if new_len > len {
            insert(rec, a + len, used, &vec![0u8; new_len - len])?;
        } else if new_len < len {
            remove(rec, a + new_len, len - new_len, used)?;
        }
        put_u32(rec, a + 4, new_len as u32)?;
        Ok(used + new_len - len)
    };
    match op {
        // Overwrites the record's first bytes and leaves the rest: undoing
        // a deallocation, Windows' restart logs one of 24 bytes, the
        // header up to its in-use flag, and the record keeps its
        // attributes (`test-disks/windows-interrupted-open-at-checkpoint`).
        INITIALIZE_FILE_RECORD => {
            put(rec, 0, data)?;
        }
        DEALLOCATE_FILE_RECORD => {
            // Out of use, and a new sequence number, so a reference to the
            // file that was here no longer matches it; 0 is skipped.
            let flags = u16_at(rec, 0x16)?;
            put(rec, 0x16, &(flags & !1).to_le_bytes())?;
            let sequence = match u16_at(rec, 0x10)?.wrapping_add(1) {
                0 => 1,
                s => s,
            };
            put(rec, 0x10, &sequence.to_le_bytes())?;
        }
        CREATE_ATTRIBUTE => {
            insert(rec, a, used, data)?;
            set_used(rec, used + data.len())?;
            let instance = u16_at(rec, a + 0x0E)?;
            if instance >= u16_at(rec, 0x28)? {
                put(rec, 0x28, &(instance + 1).to_le_bytes())?;
            }
        }
        DELETE_ATTRIBUTE => {
            let len = u32_at(rec, a + 4)? as usize;
            remove(rec, a, len, used)?;
            set_used(rec, used - len)?;
        }
        // Over a non-resident attribute, the bytes are its header: Windows
        // logs one when it marks a file's `$DATA` compressed. Its 0x10 and
        // 0x14 are the lowest VCN, not a value's length and offset, so it
        // is overwritten in place and nothing moves
        // (`test-disks/windows-interrupted-freed`, #1231).
        UPDATE_RESIDENT_VALUE if rec.get(a + 8).is_some_and(|&b| b != 0) => {
            if off + data.len() > u32_at(rec, a + 4)? as usize {
                return Err(refuse(
                    "a non-resident attribute's header written past its end",
                ));
            }
            put(rec, a + off, data)?;
        }
        UPDATE_RESIDENT_VALUE => {
            let (vo, vl) = (
                u16_at(rec, a + 0x14)? as usize,
                u32_at(rec, a + 0x10)? as usize,
            );
            let end = off + data.len();
            if end > vo + vl {
                let used = resize(rec, used, end.div_ceil(8) * 8)?;
                put_u32(rec, a + 0x10, (end - vo) as u32)?;
                set_used(rec, used)?;
            } else if data.len() < undo_len {
                // Fewer bytes in place of the value's tail: the value now
                // ends where the redo does.
                if off + undo_len != vo + vl {
                    return Err(refuse(format!(
                        "{} bytes in place of {undo_len} that do not end the value",
                        data.len()
                    )));
                }
                let used = resize(rec, used, end.div_ceil(8) * 8)?;
                put_u32(rec, a + 0x10, (end - vo) as u32)?;
                set_used(rec, used)?;
            }
            put(rec, a + off, data)?;
        }
        UPDATE_MAPPING_PAIRS => {
            let used = resize(rec, used, (off + data.len()).div_ceil(8) * 8)?;
            set_used(rec, used)?;
            put(rec, a + off, data)?;
            // The highest VCN follows from the runs.
            let end = a + u32_at(rec, a + 4)? as usize;
            let mut at = a + u16_at(rec, a + 0x20)? as usize;
            let mut clusters = 0u64;
            while at < end && rec[at] != 0 {
                let (ln, on) = ((rec[at] & 15) as usize, (rec[at] >> 4) as usize);
                let bytes = rec
                    .get(at + 1..at + 1 + ln)
                    .ok_or_else(|| refuse("mapping pairs past their attribute"))?;
                clusters += bytes
                    .iter()
                    .rev()
                    .fold(0u64, |v, b| (v << 8) | u64::from(*b));
                at += 1 + ln + on;
            }
            let lowest = u64_at(rec, a + 0x10)?;
            put_u64(rec, a + 0x18, (lowest + clusters).wrapping_sub(1))?;
        }
        SET_NEW_ATTRIBUTE_SIZES => {
            if data.len() > 24 && (u16_at(rec, a + 0x20)? as usize) < 0x48 {
                return Err(refuse(
                    "a total-allocated size for an attribute without one",
                ));
            }
            put_u64(rec, a + 0x28, u64_at(data, 0)?)?;
            put_u64(rec, a + 0x38, u64_at(data, 8)?)?;
            put_u64(rec, a + 0x30, u64_at(data, 16)?)?;
            if data.len() > 24 {
                put_u64(rec, a + 0x40, u64_at(data, 24)?)?;
            }
        }
        ADD_INDEX_ENTRY_ROOT | DELETE_INDEX_ENTRY_ROOT => {
            let header = a + u16_at(rec, a + 0x14)? as usize + 0x10;
            let delta = if op == ADD_INDEX_ENTRY_ROOT {
                insert(rec, a + off, used, data)?;
                data.len() as i64
            } else {
                let len = u16_at(rec, a + off + 8)? as usize;
                remove(rec, a + off, len, used)?;
                -(len as i64)
            };
            for field in [a + 4, a + 0x10, header + 4, header + 8] {
                let v = u32_at(rec, field)? as i64 + delta;
                put_u32(rec, field, v as u32)?;
            }
            set_used(rec, (used as i64 + delta) as usize)?;
        }
        SET_INDEX_ENTRY_VCN_ROOT => {
            let entry_len = u16_at(rec, a + off + 8)? as usize;
            put(rec, a + off + entry_len - 8, data)?;
        }
        UPDATE_FILE_NAME_ROOT => put(rec, a + off + 0x18, data)?,
        UPDATE_RECORD_DATA_ROOT => put_view_entry_data(rec, a + off, data)?,
        ZERO_END_OF_FILE_RECORD => put(rec, a + off, data)?,
        _ => unreachable!("only file-record operations reach here"),
    }
    Ok(())
}

/// Redo one operation on an index block (fixups undone), at byte `pos`.
fn redo_index_block(b: &mut [u8], op: u16, pos: usize, data: &[u8]) -> Result<(), Error> {
    const HEADER: usize = 0x18;
    if op == UPDATE_NONRESIDENT_VALUE {
        return put(b, pos, data);
    }
    let total = u32_at(b, HEADER + 4)? as usize;
    let used = HEADER + total;
    match op {
        ADD_INDEX_ENTRY_ALLOCATION => {
            insert(b, pos, used, data)?;
            put_u32(b, HEADER + 4, (total + data.len()) as u32)?;
        }
        DELETE_INDEX_ENTRY_ALLOCATION => {
            let len = u16_at(b, pos + 8)? as usize;
            // Windows moves the entries after it down and leaves the bytes
            // past the new end as they were, and the block's update
            // sequence array records them, so they are not zeroed here.
            shift_down(b, pos, len, used)?;
            put_u32(b, HEADER + 4, (total - len) as u32)?;
        }
        WRITE_END_OF_INDEX_BUFFER => {
            put(b, pos, data)?;
            put_u32(b, HEADER + 4, (pos + data.len() - HEADER) as u32)?;
        }
        SET_INDEX_ENTRY_VCN_ALLOCATION => {
            // The child VCN is the entry's last 8 bytes, as in the root.
            let entry_len = u16_at(b, pos + 8)? as usize;
            if entry_len < 0x18 || data.len() != 8 {
                return Err(refuse(format!(
                    "a child VCN of {} bytes for a {entry_len}-byte index entry",
                    data.len()
                )));
            }
            put(b, pos + entry_len - 8, data)?;
        }
        UPDATE_FILE_NAME_ALLOCATION => put(b, pos + 0x18, data)?,
        UPDATE_RECORD_DATA_ALLOCATION => put_view_entry_data(b, pos, data)?,
        _ => unreachable!("only index-block operations reach here"),
    }
    Ok(())
}

/// Overwrite the start of the data of the view index entry at `entry` --
/// `$Quota`'s `$Q`, `$ObjId`'s `$O` -- which keeps its data at the offset
/// its first two bytes give, for the length the next two give.
fn put_view_entry_data(b: &mut [u8], entry: usize, data: &[u8]) -> Result<(), Error> {
    let (at, len) = (u16_at(b, entry)? as usize, u16_at(b, entry + 2)? as usize);
    if data.len() > len {
        return Err(refuse(format!(
            "{} bytes of data for a view index entry holding {len}",
            data.len()
        )));
    }
    put(b, entry + at, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(flags: u16, op: u16, redo: &[u8], declared: u16) -> ([u8; RECORD_HEADER], Vec<u8>) {
        let mut header = [0u8; RECORD_HEADER];
        header[0x28..0x2A].copy_from_slice(&flags.to_le_bytes());
        let mut data = vec![0u8; 0x28];
        data[0..2].copy_from_slice(&op.to_le_bytes());
        data[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        data[6..8].copy_from_slice(&declared.to_le_bytes());
        data.extend_from_slice(redo);
        (header, data)
    }

    #[test]
    fn left_out_redo_bytes_are_zeros_only_where_the_log_says_so() {
        // Windows' logs leave a resident file's data out of the record and
        // flag it 0x4; the value is recovered as zeros, as Windows does.
        let (h, d) = record(0x6, UPDATE_RESIDENT_VALUE, &[], 700);
        assert_eq!(redo_data(&h, &d).unwrap(), vec![0u8; 700]);
        // Without the flag, a short record is a damaged one.
        let (h, d) = record(0x2, UPDATE_RESIDENT_VALUE, &[1, 2], 700);
        assert!(redo_data(&h, &d).is_err());
        // And only for the operations it was seen on.
        let (h, d) = record(0x6, CREATE_ATTRIBUTE, &[1, 2], 700);
        assert!(redo_data(&h, &d).is_err());
        // A whole record is taken as it is.
        let (h, d) = record(0x0, CREATE_ATTRIBUTE, &[1, 2, 3], 3);
        assert_eq!(redo_data(&h, &d).unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn a_change_that_does_not_fit_its_block_is_refused_not_clamped() {
        let mut b = vec![0u8; 16];
        assert!(insert(&mut b, 4, 12, &[9; 8]).is_err());
        assert!(remove(&mut b, 10, 8, 12).is_err());
        assert!(put(&mut b, 12, &[1; 8]).is_err());
        insert(&mut b, 4, 8, &[9; 4]).unwrap();
        assert_eq!(&b[..12], &[0, 0, 0, 0, 9, 9, 9, 9, 0, 0, 0, 0]);
        remove(&mut b, 4, 4, 12).unwrap();
        assert_eq!(b, vec![0u8; 16]);
    }

    #[test]
    fn a_view_index_entry_has_its_data_overwritten_and_no_more() {
        // A `$Q` entry at 0x88 into an index root at 0x1b8: data at 0x14,
        // 0x40 bytes of it, as on `test-disks/windows-interrupted-quota`.
        let mut rec = vec![0u8; 1024];
        rec[0x18..0x1C].copy_from_slice(&0x300u32.to_le_bytes());
        let (a, off) = (0x1b8, 0x88);
        rec[a + off..a + off + 2].copy_from_slice(&0x14u16.to_le_bytes());
        rec[a + off + 2..a + off + 4].copy_from_slice(&0x40u16.to_le_bytes());
        let before = rec.clone();
        // More data than the entry holds is refused, and nothing written.
        assert!(
            redo_file_record(&mut rec, UPDATE_RECORD_DATA_ROOT, a, off, &[7; 0x41], 0x41).is_err()
        );
        assert_eq!(rec, before);
        redo_file_record(&mut rec, UPDATE_RECORD_DATA_ROOT, a, off, &[7; 24], 24).unwrap();
        assert_eq!(&rec[a + off + 0x14..a + off + 0x14 + 24], &[7; 24]);
        assert_eq!(&rec[..a + off + 0x14], &before[..a + off + 0x14]);
        assert_eq!(&rec[a + off + 0x14 + 24..], &before[a + off + 0x14 + 24..]);
    }

    #[test]
    fn a_view_index_entry_in_an_index_block_has_its_data_overwritten_and_no_more() {
        // A `$Q` entry at 0x88 into an index block: data at 0x14, 0x40
        // bytes of it, as on `test-disks/windows-interrupted-quota-spilled`.
        let mut b = vec![0u8; 4096];
        b[0x1C..0x20].copy_from_slice(&0x200u32.to_le_bytes());
        let pos = 0x88;
        b[pos..pos + 2].copy_from_slice(&0x14u16.to_le_bytes());
        b[pos + 2..pos + 4].copy_from_slice(&0x40u16.to_le_bytes());
        let before = b.clone();
        // More data than the entry holds is refused, and nothing written.
        assert!(redo_index_block(&mut b, UPDATE_RECORD_DATA_ALLOCATION, pos, &[7; 0x41]).is_err());
        assert_eq!(b, before);
        redo_index_block(&mut b, UPDATE_RECORD_DATA_ALLOCATION, pos, &[7; 16]).unwrap();
        assert_eq!(&b[pos + 0x14..pos + 0x14 + 16], &[7; 16]);
        assert_eq!(&b[..pos + 0x14], &before[..pos + 0x14]);
        assert_eq!(&b[pos + 0x14 + 16..], &before[pos + 0x14 + 16..]);
    }

    #[test]
    fn a_resident_value_shrinks_when_a_shorter_redo_replaces_its_tail() {
        // A record holding one resident attribute at 0x38: 0x20 bytes of
        // header and name, a 0x38-byte value, the end marker after it.
        let mut rec = vec![0u8; 1024];
        let a = 0x38;
        rec[0x18..0x1C].copy_from_slice(&((a + 0x58 + 8) as u32).to_le_bytes());
        rec[a..a + 4].copy_from_slice(&0x90u32.to_le_bytes());
        rec[a + 4..a + 8].copy_from_slice(&0x58u32.to_le_bytes());
        rec[a + 0x10..a + 0x14].copy_from_slice(&0x38u32.to_le_bytes());
        rec[a + 0x14..a + 0x16].copy_from_slice(&0x20u16.to_le_bytes());
        rec[a + 0x20..a + 0x58].fill(0xAA);
        rec[a + 0x58..a + 0x5C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // Short of the value's end, a shorter redo is not understood.
        let mut other = rec.clone();
        assert!(
            redo_file_record(&mut other, UPDATE_RESIDENT_VALUE, a, 0x30, &[1; 28], 36).is_err()
        );
        // 28 bytes in place of the last 36: the value loses 8.
        redo_file_record(&mut rec, UPDATE_RESIDENT_VALUE, a, 0x34, &[1; 28], 36).unwrap();
        assert_eq!(u32_at(&rec, a + 4).unwrap(), 0x50);
        assert_eq!(u32_at(&rec, a + 0x10).unwrap(), 0x30);
        assert_eq!(u32_at(&rec, 0x18).unwrap() as usize, a + 0x50 + 8);
        assert_eq!(&rec[a + 0x34..a + 0x50], &[1; 28]);
        assert_eq!(u32_at(&rec, a + 0x50).unwrap(), 0xFFFF_FFFF);
    }

    #[test]
    fn a_dirty_page_running_past_the_last_vcn_is_refused() {
        // Two clusters from VCN u64::MAX: the second has no VCN to be
        // entered under, so the entry is refused, not wrapped to VCN 0.
        assert!(page_clusters(0x18, u64::MAX, &[0x10, 0x11]).is_err());
        let keys = page_clusters(0x18, 0x24, &[0x8c, 0x8d]).unwrap();
        assert_eq!(keys[1], ((0x18, 0x25), vec![0x8d]));
    }

    #[test]
    fn a_record_naming_clusters_past_its_page_is_refused() {
        // From the page's last cluster a record can name only that one; a
        // second LCN is one the checkpoint never mapped, and a raw redo
        // would write through it.
        assert!(!lcns_agree(&[0x8e, 0x8f], &[0x8e]));
        assert!(lcns_agree(&[0x8c], &[0x8c, 0x8d, 0x8e, 0]));
        assert!(lcns_agree(&[0x8c, 0x8d], &[0x8c, 0]));
        assert!(!lcns_agree(&[0x8c], &[0x8d]));
    }

    #[test]
    fn a_log_that_is_not_lfs_is_refused() {
        let params = BootParams {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            cluster_size: 4096,
            mft_lcn: 4,
            mft_mirror_lcn: 2,
            file_record_size: 1024,
            total_sectors: 0,
            serial_number: 0,
            index_block_size: 4096,
            oem_id: *b"NTFS    ",
        };
        let mut read = |_: u64, _: &mut [u8]| -> Result<(), Error> {
            panic!("nothing on the volume is read for a log that does not parse")
        };
        let err = plan(&vec![0u8; 65536], &params, &mut read).unwrap_err();
        assert!(err.contains("$LogFile"), "{err}");
    }

    #[test]
    fn each_redo_replay_does_not_perform_names_the_issue_waiting_for_it() {
        // #137 tracked them all; each now has an open issue of its own,
        // waiting for a capture that holds the operation.
        for (op, issue) in [
            (WRITE_END_OF_FILE_RECORD_SEGMENT, "(rust-fs-ntfs#650)"),
            (DELETE_DIRTY_CLUSTERS, "(rust-fs-ntfs#651)"),
            (UPDATE_RELATIVE_DATA_IN_INDEX, "(rust-fs-ntfs#652)"),
            (UPDATE_RELATIVE_DATA_IN_INDEX2, "(rust-fs-ntfs#652)"),
            (HOT_FIX, "(rust-fs-ntfs#1158)"),
        ] {
            let err = unperformed(0x1234, op).to_string();
            assert!(err.contains(op_name(op)) && err.ends_with(issue), "{err}");
        }
        let err = unperformed(0x1234, 0x30).to_string();
        assert!(err.ends_with("(rust-fs-ntfs#137)"), "{err}");
    }
}

/// A read-only view of one `$LogFile` client record: the fields replay
/// already decodes from the record header and the start of its client data,
/// exposed for inspection. Nothing here is replay authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordView {
    pub lsn: u64,
    pub client_previous_lsn: u64,
    pub client_undo_next_lsn: u64,
    pub client_data_length: u32,
    pub seq_number: u16,
    pub client_index: u16,
    pub record_type: u32,
    pub transaction_id: u32,
    pub flags: u16,
    pub redo_operation: u16,
    pub undo_operation: u16,
    pub redo_offset: u16,
    pub redo_length: u16,
    pub undo_offset: u16,
    pub undo_length: u16,
}

/// Read one record without changing the source, refusing client data larger
/// than `max_record_bytes` before allocating its assembled buffer.
///
/// Uses replay's LFS 2.x geometry, fixups, tail-copy selection and continuation
/// handling. Scans the supplied log once, retaining at most a constant multiple
/// of its length in page copies; callers must bound the input slice size too.
/// This is strict lookup, not a forensic walk or replay authority. For client
/// restart records, only header fields have record-header meaning: the operation
/// fields are raw words from checkpoint data, not NTFS operation codes. Full-field
/// independent decoding remains unmet (#607).
pub fn record_at_lsn(log: &[u8], lsn: u64, max_record_bytes: usize) -> Result<RecordView, Error> {
    let (pages, _) = read_log(log)?;
    let (header, data, _) = pages.record_bounded(lsn, max_record_bytes)?;
    RecordView::parse(&header, &data)
}

/// One record a [`walk_records`] read, and where it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedRecord {
    pub view: RecordView,
    /// Byte offset of the record's header in `$LogFile`, at its home page.
    pub offset: u64,
    /// The LSN the log puts the next record at.
    pub next_lsn: u64,
}

/// What a [`walk_records`] read: the records, in LSN order; whether it
/// reached the log's newest record; and, when a record could not be read,
/// why, with everything read before it kept.
#[derive(Debug)]
pub struct RecordWalk {
    pub records: Vec<WalkedRecord>,
    pub complete: bool,
    pub stopped: Option<Error>,
}

/// The records from `from` forward in LSN order, read-only, up to `limit`
/// records and the log's newest (#607). By default the walk starts where
/// replay's analysis does: the in-use client's checkpoint start, or the
/// checkpoint itself when that is zero.
///
/// It reads through replay's own page model, so the geometry, fixups,
/// tail-copy choice and continuation pages are the ones replay trusts, and
/// a record whose client data exceeds `max_record_bytes` is refused before
/// it is assembled. A record that cannot be read ends the walk with the
/// reason in [`RecordWalk::stopped`]; reaching `limit` ends it incomplete
/// with no error. Opening the log is the only error returned: a log that is
/// not LFS 2.x is refused as [`record_at_lsn`] refuses it. Nothing here is
/// replay authority.
pub fn walk_records(
    log: &[u8],
    from: Option<u64>,
    limit: usize,
    max_record_bytes: usize,
) -> Result<RecordWalk, Error> {
    let (l, checkpoint) = read_log(log)?;
    walk_log(&l, checkpoint, from, limit, max_record_bytes)
}

/// [`walk_records`] over a log of `len` bytes that `read` reads at log
/// offsets, a page at a time: the log is never held whole, and no read is
/// larger than one of its pages.
pub fn walk_records_read(
    len: usize,
    read: &ReadLog<'_>,
    from: Option<u64>,
    limit: usize,
    max_record_bytes: usize,
) -> Result<RecordWalk, Error> {
    let (l, checkpoint) = read_log_from(LogSource::Read { len, read })?;
    walk_log(&l, checkpoint, from, limit, max_record_bytes)
}

fn walk_log(
    l: &Log<'_>,
    checkpoint: Option<u64>,
    from: Option<u64>,
    limit: usize,
    max_record_bytes: usize,
) -> Result<RecordWalk, Error> {
    let mut walk = RecordWalk {
        records: Vec::new(),
        complete: false,
        stopped: None,
    };
    let start = match from {
        Some(lsn) => lsn,
        None => {
            let checkpoint = checkpoint.ok_or_else(|| refuse("no client has the log open"))?;
            match l.record_bounded(checkpoint, max_record_bytes) {
                Ok((header, body, _))
                    if u32_at(&header, 0x20)? == LFS_CLIENT_RESTART && body.len() >= 0x10 =>
                {
                    match u64_at(&body, 0x08)? {
                        0 => checkpoint,
                        start => start,
                    }
                }
                Ok(_) => checkpoint,
                Err(e) => {
                    walk.stopped = Some(e);
                    return Ok(walk);
                }
            }
        }
    };
    let mut lsn = start;
    while walk.records.len() < limit {
        let (header, data, next) = match l.record_bounded(lsn, max_record_bytes) {
            Ok(record) => record,
            Err(e) => {
                walk.stopped = Some(e);
                return Ok(walk);
            }
        };
        let view = match RecordView::parse(&header, &data) {
            Ok(view) => view,
            Err(e) => {
                walk.stopped = Some(e);
                return Ok(walk);
            }
        };
        walk.records.push(WalkedRecord {
            view,
            offset: l.offset(lsn) as u64,
            next_lsn: next,
        });
        if lsn == l.newest {
            walk.complete = true;
            return Ok(walk);
        }
        if lsn > l.newest {
            walk.stopped = Some(refuse(format!(
                "the record at LSN {lsn:#x} is past the newest, {:#x}",
                l.newest
            )));
            return Ok(walk);
        }
        if next <= lsn {
            walk.stopped = Some(refuse(format!(
                "the record after LSN {lsn:#x} goes backwards"
            )));
            return Ok(walk);
        }
        lsn = next;
    }
    Ok(walk)
}

impl RecordView {
    /// Decodes a record header (`0x30` bytes) and its client data. Refuses
    /// a header or client data too short to hold the fields.
    pub fn parse(header: &[u8], data: &[u8]) -> Result<Self, Error> {
        if header.len() < RECORD_HEADER {
            return Err(refuse(format!(
                "a record header holds {} bytes",
                header.len()
            )));
        }
        Ok(Self {
            lsn: u64_at(header, 0x00)?,
            client_previous_lsn: u64_at(header, 0x08)?,
            client_undo_next_lsn: u64_at(header, 0x10)?,
            client_data_length: u32_at(header, 0x18)?,
            seq_number: u16_at(header, 0x1C)?,
            client_index: u16_at(header, 0x1E)?,
            record_type: u32_at(header, 0x20)?,
            transaction_id: u32_at(header, 0x24)?,
            flags: u16_at(header, 0x28)?,
            redo_operation: u16_at(data, 0x00)?,
            undo_operation: u16_at(data, 0x02)?,
            redo_offset: u16_at(data, 0x04)?,
            redo_length: u16_at(data, 0x06)?,
            undo_offset: u16_at(data, 0x08)?,
            undo_length: u16_at(data, 0x0A)?,
        })
    }

    /// The operation's name, `"unknown"` for a code replay does not know.
    pub fn redo_name(&self) -> &'static str {
        op_name(self.redo_operation)
    }
}

#[cfg(test)]
mod record_view_tests {
    use super::*;

    #[test]
    fn windows_checkpoint_record_matches_its_restart_lsn() {
        use sha2::{Digest, Sha256};
        // LFS 2.0 capture, independently graded by the checkpoint oracle CI.
        // Windows provenance and its restart LSN: tests/logfile_state.rs.
        let out = std::process::Command::new("gzip")
            .args(["-dc", "test-disks/windows-interrupted-logfile-1.bin.gz"])
            .output()
            .expect("install gzip to read the Windows capture");
        assert!(out.status.success(), "gzip: {:?}", out.stderr);
        assert_eq!(
            format!("{:x}", Sha256::digest(&out.stdout)),
            "e6a36b92ace6fa15378af53d9239b1df0aacdf931e4c721d10ce287259d638eb"
        );
        let before = out.stdout.clone();
        let view = record_at_lsn(&out.stdout, 0x33e791, out.stdout.len())
            .expect("Windows checkpoint must be inspectable");
        assert_eq!(view.lsn, 0x33e791);
        assert_eq!(view.record_type, 2);
        assert_eq!(out.stdout, before);
    }

    #[test]
    fn windows_lfs1_checkpoint_is_still_refused() {
        use sha2::{Digest, Sha256};
        let out = std::process::Command::new("gzip")
            .args(["-dc", "test-disks/windows-clean-logfile.bin.gz"])
            .output()
            .expect("install gzip to read the Windows capture");
        assert!(out.status.success(), "gzip: {:?}", out.stderr);
        assert_eq!(
            format!("{:x}", Sha256::digest(&out.stdout)),
            "b5b8d7ed7dacde1c0a6a7304d8d13038706efedd78a066fc67f5c3c624ba8a54"
        );
        let before = out.stdout.clone();
        let error = record_at_lsn(&out.stdout, 0x184415, out.stdout.len()).unwrap_err();
        assert!(error.to_string().contains("LFS version 1"), "{error}");
        assert!(error.to_string().contains("(rust-fs-ntfs#1159)"), "{error}");
        assert_eq!(out.stdout, before);
    }

    /// The LFS 2.0 Windows capture the checkpoint test reads, verified.
    fn interrupted_capture() -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let out = std::process::Command::new("gzip")
            .args(["-dc", "test-disks/windows-interrupted-logfile-1.bin.gz"])
            .output()
            .expect("install gzip to read the Windows capture");
        assert!(out.status.success(), "gzip: {:?}", out.stderr);
        assert_eq!(
            format!("{:x}", Sha256::digest(&out.stdout)),
            "e6a36b92ace6fa15378af53d9239b1df0aacdf931e4c721d10ce287259d638eb"
        );
        out.stdout
    }

    /// A walk from the in-use client's checkpoint start reads every record
    /// to the log's newest, in LSN order, each where its predecessor said
    /// the next one starts, each the record strict lookup reads at its LSN,
    /// and passes the checkpoint at the restart LSN Windows wrote (#607).
    #[test]
    fn a_walk_from_the_checkpoint_start_reads_every_record_in_order() {
        let log = interrupted_capture();
        let before = log.clone();
        let walk = walk_records(&log, None, 100_000, log.len()).expect("the capture opens");
        assert!(walk.stopped.is_none(), "{:?}", walk.stopped);
        assert!(walk.complete, "the walk reached the newest record");
        let lsns: Vec<u64> = walk.records.iter().map(|r| r.view.lsn).collect();
        assert!(lsns.len() > 1, "{lsns:x?}");
        assert!(lsns.windows(2).all(|w| w[0] < w[1]), "LSNs rise: {lsns:x?}");
        for pair in walk.records.windows(2) {
            assert_eq!(pair[0].next_lsn, pair[1].view.lsn, "{:x?}", pair[0].view);
        }
        let checkpoint = walk
            .records
            .iter()
            .find(|r| r.view.lsn == 0x33e791)
            .expect("the walk passes the checkpoint Windows wrote");
        assert_eq!(checkpoint.view.record_type, 2);
        for r in &walk.records {
            assert!((r.offset as usize) < log.len(), "{r:x?}");
            assert_eq!(
                r.view,
                record_at_lsn(&log, r.view.lsn, log.len()).unwrap(),
                "the walk and strict lookup agree at {:#x}",
                r.view.lsn
            );
        }
        assert_eq!(log, before, "a walk changes nothing");
    }

    /// A walk ends at its record limit, incomplete with no error, or at the
    /// first record it cannot read, with what it read before kept and the
    /// reason named. A record past the byte budget is refused before it is
    /// assembled.
    #[test]
    fn a_walk_stops_at_its_limit_or_its_first_bad_record_and_says_which() {
        let log = interrupted_capture();
        let limited = walk_records(&log, None, 2, log.len()).unwrap();
        assert_eq!(limited.records.len(), 2);
        assert!(!limited.complete && limited.stopped.is_none());
        let from = walk_records(&log, Some(0x33e791), 1, log.len()).unwrap();
        assert_eq!(from.records[0].view.lsn, 0x33e791);
        let bad = walk_records(&log, Some(0x33e791 + 1), 10, log.len()).unwrap();
        assert!(bad.records.is_empty() && !bad.complete);
        assert!(bad.stopped.is_some(), "an LSN no record sits at is named");
        let tight = walk_records(&log, Some(0x33e791), 10, 8).unwrap();
        assert!(tight.records.is_empty() && !tight.complete);
        let why = tight.stopped.expect("the budget refuses the checkpoint");
        assert!(why.to_string().contains("budget"), "{why}");
    }

    /// An LFS 1.x log is refused by the walk as strict lookup refuses it.
    #[test]
    fn a_walk_refuses_an_lfs1_log_as_lookup_does() {
        let out = std::process::Command::new("gzip")
            .args(["-dc", "test-disks/windows-clean-logfile.bin.gz"])
            .output()
            .expect("install gzip to read the Windows capture");
        assert!(out.status.success(), "gzip: {:?}", out.stderr);
        let error = walk_records(&out.stdout, None, 10, out.stdout.len()).unwrap_err();
        assert!(error.to_string().contains("LFS version 1"), "{error}");
    }

    #[test]
    fn record_view_reads_header_and_operation_fields() {
        let mut h = [0u8; RECORD_HEADER];
        h[0x00..0x08].copy_from_slice(&0x1122u64.to_le_bytes());
        h[0x08..0x10].copy_from_slice(&0x1100u64.to_le_bytes());
        h[0x10..0x18].copy_from_slice(&0x10F0u64.to_le_bytes());
        h[0x18..0x1C].copy_from_slice(&0x40u32.to_le_bytes());
        h[0x20..0x24].copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
        h[0x24..0x28].copy_from_slice(&0x18u32.to_le_bytes());
        let mut d = [0u8; 0x40];
        d[0..2].copy_from_slice(&0x07u16.to_le_bytes());
        d[2..4].copy_from_slice(&0x07u16.to_le_bytes());
        d[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        d[6..8].copy_from_slice(&0x08u16.to_le_bytes());
        let v = RecordView::parse(&h, &d).unwrap();
        assert_eq!(
            (v.lsn, v.client_previous_lsn, v.client_undo_next_lsn),
            (0x1122, 0x1100, 0x10F0)
        );
        assert_eq!((v.record_type, v.transaction_id), (LFS_CLIENT_RECORD, 0x18));
        assert_eq!(
            (v.redo_operation, v.redo_offset, v.redo_length),
            (0x07, 0x28, 0x08)
        );
        assert!(RecordView::parse(&h[..0x20], &d).is_err());
        assert!(RecordView::parse(&h, &d[..4]).is_err());
    }
}
