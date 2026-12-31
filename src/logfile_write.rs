//! Writing `$LogFile`: recording a metadata change the way NTFS records it,
//! so that a restart can redo it, or undo it, whatever reached the disk
//! (#581).
//!
//! The first slice of a native journal writer: **one change to a resident
//! value in an MFT record**, logged as Windows logs one -- an
//! `UpdateResidentValue` record holding the new bytes (redo) and the old
//! (undo), then a `ForgetTransaction` that ends its transaction -- and
//! appended, in memory, after the last record of an LFS 2.x log.
//! [`append_resident_update`] returns the LSN the changed record has to
//! carry once the change itself is written home;
//! [`append_abandoned_resident_update`] records the same change rolled
//! back by a compensation record before its transaction ends.
//!
//! # What is established, and how
//!
//! * Both records are byte for byte what Windows writes. Every
//!   `UpdateResidentValue` Windows wrote whole, and every
//!   `ForgetTransaction`, on the record pages of
//!   `test-disks/windows-interrupted-logfile-1` is encoded again from its
//!   fields and compared with Windows' bytes (`tests` below).
//! * Appended to the log of `test-disks/windows-interrupted-1`, the change
//!   is redone by this crate's replay ([`crate::logfile_replay::plan`]):
//!   the record it names is written with the new bytes and the update's
//!   LSN, and every other write that replay makes is unchanged
//!   (`tests/logfile_write.rs`). That is this crate's reader agreeing with
//!   this crate's writer. Windows' restart recovering a log this module
//!   wrote is not shown yet (#581).
//!
//! # The layout, as the Windows records show it
//!
//! * The client data starts with a 0x20-byte header, then one LCN per
//!   cluster of the page the record changes. A record that names no page
//!   still has room for one, filled with ones.
//! * The redo data follows the LCNs; the undo data follows the redo data,
//!   8-aligned; the client data ends 8-aligned after the undo data.
//! * An `UpdateResidentValue` record's undo-next LSN is its previous LSN:
//!   undoing it leads to the record before it in its transaction.
//! * A `ForgetTransaction` has `CompensationLogRecord` for its undo, no
//!   undo-next LSN, flag `0x2` in its record header, and `0x18` and `2` in
//!   the target-attribute and block-size fields, which replay does not
//!   read for it. Windows leaves the record and attribute offsets of a few
//!   of them uninitialised; this writes zeros there, as it does in most.
//! * A record longer than what is left of its log page continues from the
//!   data offset of each page after it, and carries flag `0x1` in its
//!   header. A page it starts on or runs into names it as its last LSN;
//!   only the page it ends on names it as the last record to end there,
//!   with where the next one starts (the multi-page records of
//!   `test-disks/windows-interrupted-logfile-1`, such as LSN `0x3045ed`).
//! * A record that runs past the log's last page continues on the first
//!   page of the record area, after the tail copies, one sequence number
//!   higher for the record that follows it. The wrapped record keeps the
//!   LSN it started with.
//! * A transaction's id is the offset of its entry in the transaction
//!   table: `0x18` for the first, then one 0x28-byte entry after another.
//! * A change rolled back before its transaction ends
//!   ([`append_abandoned_resident_update`]) is followed by a
//!   `CompensationLogRecord`: the original's header fields and LCNs, its
//!   undo operation and undo bytes as the redo, `0x1` as the undo, an undo
//!   offset just past the redo with the original's redo length and no bytes
//!   there, the original's undo-next LSN, and flag `0x2` only when its redo
//!   is empty. Every compensation Windows wrote whole in
//!   `test-disks/windows-interrupted-logfile-1`, for six operations, is
//!   encoded again from the record it rolls back and compared with Windows'
//!   bytes; Windows wrote none for an `UpdateResidentValue` there, so that
//!   one follows the rule the six share.
//!
//! # Room is reserved before anything is written
//!
//! The log is circular: past the end of a log that has wrapped lie the
//! oldest records a restart still needs. A record that runs past the log's
//! end continues on the first page of the record area in the next lap, and
//! the reservation counts pages through that wrap. Before it writes, an
//! append reserves room for its change **and for rolling it back** -- the
//! compensation and the forget after it -- short of the page holding the
//! oldest LSN the NTFS client needs, as the newest restart area names it.
//! Without that room the append is refused as a full log, and the log is
//! left as it was. The older restart area's oldest LSN is not protected:
//! Windows overwrites it too (`test-disks/logfile-checkpoint-4`, whose page
//! at 0x1f6000 holds a later pass than the LSN `0x2beda7` its older area
//! names there).
//!
//! Room to roll back other transactions still open in the log, and to write
//! the next checkpoint, is not reserved yet (#1587).
//!
//! # What is not written yet, and refused (#581)
//!
//! * A log that is not LFS 2.x. Windows leaves a cleanly dismounted
//!   volume's log at LFS 1.x, flagged clean, and writes a 2.x log with a
//!   fresh checkpoint when it mounts the volume. That handoff is not
//!   written yet, so this cannot yet journal a change to a volume Windows
//!   detached cleanly.
//! * A log whose restart area marks the volume clean: a restart would not
//!   read the records after it.
//! * A log in which `$MFT`'s `$DATA` is not an open attribute: the
//!   `OpenNonresidentAttribute` record that opens it is not written yet.
//! * Device I/O. The log is changed in memory only: writing its pages in
//!   order, through the tail copies that protect a page being rewritten,
//!   and flushing them before the change itself is written, are later
//!   slices.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::logfile::{CleanBecause, LogfileState};
use crate::logfile_replay::{
    read_log, redo_data, u16_at, u32_at, u64_at, Log, COMPENSATION, ENTRY_ALLOCATED,
    FORGET_TRANSACTION, LFS_CLIENT_RECORD, LFS_CLIENT_RESTART, LFS_STRIDE, OPEN_ATTRIBUTE_ENTRY,
    OPEN_ATTRIBUTE_TABLE_DUMP, OPEN_NONRESIDENT_ATTRIBUTE, PAGE_RECORD_END, RECORD_HEADER,
    TRANSACTION_ENTRY, TRANSACTION_TABLE_DUMP, UPDATE_RESIDENT_VALUE,
};
use crate::mft_io::apply_fixup_on_write_magic;

/// The NTFS client header that starts a client record's data, before its
/// LCNs.
const CLIENT_HEADER: usize = 0x20;
/// The first transaction table entry's offset, the first transaction id.
const FIRST_TRANSACTION: u32 = 0x18;
/// Record header flag: the record's client data continues on the next log
/// page.
const MULTI_PAGE: u16 = 0x1;
/// Record header flag Windows sets on every `ForgetTransaction`.
const FORGET_FLAGS: u16 = 0x2;
/// What Windows writes in a `ForgetTransaction`'s target-attribute and
/// block-size fields, on every one the captures hold.
const FORGET_TARGET_ATTRIBUTE: u16 = 0x18;
const FORGET_BLOCK_SECTORS: u16 = 2;
/// `$MFT`'s `$DATA`: attribute type and file record number.
const MFT_DATA: (u32, u64) = (0x80, 0);

/// A change to a resident value in an MFT record: the fields of the
/// `UpdateResidentValue` record that logs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentUpdate {
    /// The VCN, in `$MFT`'s `$DATA`, of the first cluster of the page
    /// that holds the record.
    pub target_vcn: u64,
    /// The LCN of each cluster of that page from `target_vcn`, as far as
    /// the record reaches.
    pub lcns: Vec<u64>,
    /// Where the record starts in the page, in 512-byte units.
    pub cluster_block_offset: u16,
    /// The MFT record's size in bytes.
    pub record_size: u32,
    /// The attribute's offset in the record.
    pub record_offset: u16,
    /// The change's offset in the attribute (not in its value).
    pub attribute_offset: u16,
    /// The bytes written there.
    pub redo: Vec<u8>,
    /// The bytes they replace.
    pub undo: Vec<u8>,
}

/// What [`append_resident_update`] appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journaled {
    /// The transaction's id: its entry's offset in the transaction table.
    pub transaction: u32,
    /// The `UpdateResidentValue` record's LSN: the LSN the changed MFT
    /// record carries once the change is written home.
    pub update: u64,
    /// The `ForgetTransaction` record's LSN, now the log's last.
    pub forget: u64,
    /// The byte offset in the log of each page written.
    pub pages: Vec<usize>,
}

/// What [`append_abandoned_resident_update`] appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abandoned {
    /// The transaction's id: its entry's offset in the transaction table.
    pub transaction: u32,
    /// The `UpdateResidentValue` record's LSN.
    pub update: u64,
    /// The `CompensationLogRecord`'s LSN: the LSN the MFT record carries
    /// once the old bytes are written home again.
    pub compensation: u64,
    /// The `ForgetTransaction` record's LSN, now the log's last.
    pub forget: u64,
    /// The byte offset in the log of each page written.
    pub pages: Vec<usize>,
}

fn unwritten(why: impl std::fmt::Display) -> Error {
    Error::io(format!(
        "$LogFile cannot record this change ({why}), so nothing was written to it \
         (rust-fs-ntfs#581)"
    ))
}

fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
    b[at..at + bytes.len()].copy_from_slice(bytes);
}

/// One client record: the LFS record header and the NTFS client data.
struct Client<'a> {
    redo_op: u16,
    undo_op: u16,
    target_attribute: u16,
    lcns: &'a [u64],
    record_offset: u16,
    attribute_offset: u16,
    cluster_block_offset: u16,
    block_sectors: u16,
    target_vcn: u64,
    redo: &'a [u8],
    undo: &'a [u8],
}

/// The client data of `c`, laid out as Windows lays it out.
fn client_data(c: &Client<'_>) -> Result<Vec<u8>, Error> {
    let redo_offset = CLIENT_HEADER + 8 * c.lcns.len().max(1);
    let undo_offset = redo_offset + c.redo.len().div_ceil(8) * 8;
    let len = (undo_offset + c.undo.len()).div_ceil(8) * 8;
    let field = |n: usize, what: &str| {
        u16::try_from(n).map_err(|_| unwritten(format!("{what} of {n} bytes")))
    };
    let mut d = vec![0u8; len];
    put(&mut d, 0x00, &c.redo_op.to_le_bytes());
    put(&mut d, 0x02, &c.undo_op.to_le_bytes());
    put(
        &mut d,
        0x04,
        &field(redo_offset, "a redo offset")?.to_le_bytes(),
    );
    put(
        &mut d,
        0x06,
        &field(c.redo.len(), "redo data")?.to_le_bytes(),
    );
    put(
        &mut d,
        0x08,
        &field(undo_offset, "an undo offset")?.to_le_bytes(),
    );
    put(
        &mut d,
        0x0A,
        &field(c.undo.len(), "undo data")?.to_le_bytes(),
    );
    put(&mut d, 0x0C, &c.target_attribute.to_le_bytes());
    put(&mut d, 0x0E, &field(c.lcns.len(), "a page")?.to_le_bytes());
    put(&mut d, 0x10, &c.record_offset.to_le_bytes());
    put(&mut d, 0x12, &c.attribute_offset.to_le_bytes());
    put(&mut d, 0x14, &c.cluster_block_offset.to_le_bytes());
    put(&mut d, 0x16, &c.block_sectors.to_le_bytes());
    put(&mut d, 0x18, &c.target_vcn.to_le_bytes());
    if c.lcns.is_empty() {
        d[CLIENT_HEADER..CLIENT_HEADER + 8].fill(0xFF);
    }
    for (i, lcn) in c.lcns.iter().enumerate() {
        put(&mut d, CLIENT_HEADER + 8 * i, &lcn.to_le_bytes());
    }
    put(&mut d, redo_offset, c.redo);
    put(&mut d, undo_offset, c.undo);
    Ok(d)
}

/// The LFS record header for client data `data`, then the data.
fn record(
    lsn: u64,
    previous: u64,
    undo_next: u64,
    client: [u8; 4],
    transaction: u32,
    flags: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut r = vec![0u8; RECORD_HEADER];
    put(&mut r, 0x00, &lsn.to_le_bytes());
    put(&mut r, 0x08, &previous.to_le_bytes());
    put(&mut r, 0x10, &undo_next.to_le_bytes());
    put(&mut r, 0x18, &(data.len() as u32).to_le_bytes());
    put(&mut r, 0x1C, &client);
    put(&mut r, 0x20, &LFS_CLIENT_RECORD.to_le_bytes());
    put(&mut r, 0x24, &transaction.to_le_bytes());
    put(&mut r, 0x28, &flags.to_le_bytes());
    r.extend_from_slice(data);
    r
}

/// The `UpdateResidentValue` record logging `u` at `lsn`, after `previous`
/// in its transaction (0 for its first record).
fn update_resident_value(
    lsn: u64,
    previous: u64,
    client: [u8; 4],
    transaction: u32,
    target_attribute: u16,
    u: &ResidentUpdate,
) -> Result<Vec<u8>, Error> {
    if u.lcns.is_empty() {
        return Err(unwritten("a resident update that names no cluster"));
    }
    if u.record_size == 0 || !u.record_size.is_multiple_of(512) {
        return Err(unwritten(format!(
            "an MFT record of {} bytes",
            u.record_size
        )));
    }
    let block_sectors = u16::try_from(u.record_size / 512)
        .map_err(|_| unwritten(format!("an MFT record of {} bytes", u.record_size)))?;
    let data = client_data(&Client {
        redo_op: UPDATE_RESIDENT_VALUE,
        undo_op: UPDATE_RESIDENT_VALUE,
        target_attribute,
        lcns: &u.lcns,
        record_offset: u.record_offset,
        attribute_offset: u.attribute_offset,
        cluster_block_offset: u.cluster_block_offset,
        block_sectors,
        target_vcn: u.target_vcn,
        redo: &u.redo,
        undo: &u.undo,
    })?;
    Ok(record(
        lsn,
        previous,
        previous,
        client,
        transaction,
        0,
        &data,
    ))
}

/// The `ForgetTransaction` record ending `transaction` at `lsn`, after
/// its last record, `previous`.
fn forget_transaction(lsn: u64, previous: u64, client: [u8; 4], transaction: u32) -> Vec<u8> {
    let data = client_data(&Client {
        redo_op: FORGET_TRANSACTION,
        undo_op: COMPENSATION,
        target_attribute: FORGET_TARGET_ATTRIBUTE,
        lcns: &[],
        record_offset: 0,
        attribute_offset: 0,
        cluster_block_offset: 0,
        block_sectors: FORGET_BLOCK_SECTORS,
        target_vcn: 0,
        redo: &[],
        undo: &[],
    })
    .expect("a ForgetTransaction holds no data to overflow a field");
    record(lsn, previous, 0, client, transaction, FORGET_FLAGS, &data)
}

/// Record header flag Windows sets on a record whose redo data is empty,
/// such as a compensation record for a change that had no undo bytes.
const EMPTY_REDO: u16 = 0x2;

/// The `CompensationLogRecord` that rolls back `original` (its header,
/// then its client data) at `lsn`, after `previous` in its transaction,
/// as Windows writes one (`tests` below): the original's header fields and
/// LCNs; its undo operation and undo bytes as the redo; `0x1` as the undo
/// operation; an undo offset just past the redo, with the original's redo
/// length but no bytes there; and the original's undo-next LSN, so that a
/// restart undoing the transaction steps past the change this already
/// rolled back.
fn compensation(lsn: u64, previous: u64, original: &[u8]) -> Result<Vec<u8>, Error> {
    let (header, data) = original.split_at(RECORD_HEADER.min(original.len()));
    if header.len() < RECORD_HEADER || data.len() < CLIENT_HEADER {
        return Err(unwritten(
            "a compensation for a record shorter than its headers",
        ));
    }
    let lcns = u16_at(data, 0x0E)? as usize;
    let (undo_offset, undo_len) = (u16_at(data, 0x08)? as usize, u16_at(data, 0x0A)? as usize);
    let undo = data
        .get(undo_offset..undo_offset + undo_len)
        .ok_or_else(|| unwritten("a compensation for a record whose undo runs past it"))?;
    let lcn_end = CLIENT_HEADER + 8 * lcns.max(1);
    let lcns_bytes = data
        .get(CLIENT_HEADER..lcn_end)
        .ok_or_else(|| unwritten("a compensation for a record whose LCNs run past it"))?;
    let redo_offset = lcn_end;
    let next_offset = redo_offset + undo_len.div_ceil(8) * 8;
    let field = |n: usize, what: &str| {
        u16::try_from(n).map_err(|_| unwritten(format!("{what} of {n} bytes")))
    };
    let mut d = vec![0u8; next_offset];
    put(&mut d, 0x00, &data[0x02..0x04]);
    put(&mut d, 0x02, &COMPENSATION.to_le_bytes());
    put(
        &mut d,
        0x04,
        &field(redo_offset, "a redo offset")?.to_le_bytes(),
    );
    put(&mut d, 0x06, &data[0x0A..0x0C]);
    put(
        &mut d,
        0x08,
        &field(next_offset, "an undo offset")?.to_le_bytes(),
    );
    put(&mut d, 0x0A, &data[0x06..0x08]);
    put(&mut d, 0x0C, &data[0x0C..CLIENT_HEADER]);
    put(&mut d, CLIENT_HEADER, lcns_bytes);
    put(&mut d, redo_offset, undo);
    let mut client = [0u8; 4];
    client.copy_from_slice(&header[0x1C..0x20]);
    let flags = if undo.is_empty() { EMPTY_REDO } else { 0 };
    Ok(record(
        lsn,
        previous,
        u64_at(header, 0x10)?,
        client,
        u32_at(header, 0x24)?,
        flags,
        &d,
    ))
}

/// The allocated entries of the restart table the record at `lsn` dumps,
/// by their offset in the table.
fn table(l: &Log<'_>, lsn: u64, op: u16) -> Result<Vec<(usize, Vec<u8>)>, Error> {
    let (_, data, _) = l.record(lsn)?;
    if u16_at(&data, 0)? != op {
        return Err(unwritten(format!(
            "the checkpoint's table at LSN {lsn:#x} is not of operation {op:#x}"
        )));
    }
    let (off, len) = (u16_at(&data, 4)? as usize, u16_at(&data, 6)? as usize);
    let t = data
        .get(off..off + len)
        .ok_or_else(|| unwritten(format!("the table at LSN {lsn:#x} is truncated")))?;
    let (size, count) = (u16_at(t, 0)? as usize, u16_at(t, 2)? as usize);
    let mut out = Vec::new();
    for i in 0..count {
        let at = 0x18 + i * size;
        let e = t
            .get(at..at + size)
            .ok_or_else(|| unwritten(format!("an entry past the table at LSN {lsn:#x}")))?;
        if u32_at(e, 0)? == ENTRY_ALLOCATED {
            out.push((at, e.to_vec()));
        }
    }
    Ok(out)
}

/// What a restart would know at the end of the log: the open attributes,
/// by their offset in the open attribute table, as (type, file record);
/// the transactions not forgotten; the client id the log's records carry;
/// the LSN analysis starts from; and the LSN after the last record.
struct Analysis {
    open: BTreeMap<u16, (u32, u64)>,
    transactions: BTreeSet<u32>,
    client: [u8; 4],
    start: u64,
    after: u64,
}

/// Analysis, from the last checkpoint's start to the last record, as
/// [`crate::logfile_replay::plan`] performs it.
fn analyse(l: &Log<'_>, checkpoint: u64) -> Result<Analysis, Error> {
    let (header, body, _) = l.record(checkpoint)?;
    if u32_at(&header, 0x20)? != LFS_CLIENT_RESTART || body.len() < 0x30 {
        return Err(unwritten(format!(
            "the checkpoint at LSN {checkpoint:#x} is not one"
        )));
    }
    let mut client = [0u8; 4];
    client.copy_from_slice(&header[0x1C..0x20]);
    let start = match u64_at(&body, 0x08)? {
        0 => checkpoint,
        s => s,
    };
    let mut open = BTreeMap::new();
    let dump = u64_at(&body, 0x10)?;
    if dump != 0 {
        for (at, e) in table(l, dump, OPEN_ATTRIBUTE_TABLE_DUMP)? {
            if e.len() != OPEN_ATTRIBUTE_ENTRY {
                return Err(unwritten(format!(
                    "open attribute entries of {} bytes",
                    e.len()
                )));
            }
            open.insert(
                at as u16,
                (u32_at(&e, 0x08)?, u64_at(&e, 0x10)? & 0xFFFF_FFFF_FFFF),
            );
        }
    }
    let mut transactions = BTreeSet::new();
    let dump = u64_at(&body, 0x28)?;
    if dump != 0 {
        for (at, _) in table(l, dump, TRANSACTION_TABLE_DUMP)? {
            transactions.insert(at as u32);
        }
    }
    let mut lsn = start;
    let after = loop {
        let (header, data, next) = l.record(lsn)?;
        if u32_at(&header, 0x20)? == LFS_CLIENT_RECORD {
            let transaction = u32_at(&header, 0x24)?;
            let redo = u16_at(&data, 0)?;
            if redo == FORGET_TRANSACTION {
                transactions.remove(&transaction);
            } else {
                transactions.insert(transaction);
            }
            if redo == OPEN_NONRESIDENT_ATTRIBUTE {
                let e = redo_data(&header, &data)?;
                if e.len() < OPEN_ATTRIBUTE_ENTRY {
                    return Err(unwritten(format!(
                        "a short open attribute entry at LSN {lsn:#x}"
                    )));
                }
                open.insert(
                    u16_at(&data, 0x0C)?,
                    (u32_at(&e, 0x08)?, u64_at(&e, 0x10)? & 0xFFFF_FFFF_FFFF),
                );
            }
        }
        if lsn >= l.newest {
            break next;
        }
        if next <= lsn {
            return Err(unwritten(format!(
                "the record after LSN {lsn:#x} goes backwards"
            )));
        }
        lsn = next;
    };
    if lsn != l.newest {
        return Err(unwritten(format!(
            "the records stop at LSN {lsn:#x}, not at the last one, {:#x}",
            l.newest
        )));
    }
    Ok(Analysis {
        open,
        transactions,
        client,
        start,
        after,
    })
}

/// Refuse `pieces` when one lies on or past the page of `oldest`, the oldest
/// record a restart needs, a whole record area further on.
fn reserve(l: &Log<'_>, log_len: usize, oldest: u64, pieces: &[Piece]) -> Result<(), Error> {
    let area = (log_len - l.first_page) as u64;
    let at = l.offset(oldest);
    let within = at
        .checked_sub(l.first_page)
        .ok_or_else(|| unwritten(format!("LSN {oldest:#x} is before the record pages")))?;
    let limit = l.wrap(oldest) * area + (within - within % l.log_page) as u64 + area;
    for piece in pieces {
        let ring = piece.home.checked_sub(l.first_page).ok_or_else(|| {
            unwritten(format!(
                "log offset {:#x} is before the record pages",
                piece.home
            ))
        })?;
        if piece.lap * area + ring as u64 >= limit {
            return Err(unwritten(format!(
                "the log is full: the change and its rollback would overwrite LSN {oldest:#x}, \
                 which a restart still needs, and the checkpoint that frees it is not written yet"
            )));
        }
    }
    Ok(())
}

/// One piece of a record on one log page: the lap the page is in, the page's
/// offset in the log, the piece's offset in the page, and the range of the
/// record's bytes it holds.
struct Piece {
    lap: u64,
    home: usize,
    within: usize,
    bytes: std::ops::Range<usize>,
}

/// Where a record of `len` bytes at `lsn` goes -- the piece of it on each
/// log page, the header on the first, the rest continuing from the data
/// offset of each page after it, and onto the first record page in the next
/// lap after the log's last -- and the LSN of the record after it, placed as
/// [`crate::logfile_replay`] reads them.
fn place(l: &Log<'_>, log_len: usize, lsn: u64, len: usize) -> Result<(Vec<Piece>, u64), Error> {
    let (lps, data_offset) = (l.log_page, l.data_offset);
    let at = l.offset(lsn);
    let (mut home, within) = (at - at % lps, at % lps);
    if within < data_offset || within + RECORD_HEADER > lps || home + lps > log_len {
        return Err(unwritten(format!(
            "LSN {lsn:#x} is outside the log's record pages"
        )));
    }
    let mut lap = l.wrap(lsn);
    let take = len.min(lps - within);
    let mut pieces = vec![Piece {
        lap,
        home,
        within,
        bytes: 0..take,
    }];
    let (mut done, mut end) = (take, within + take);
    while done < len {
        home += lps;
        if home + lps > log_len {
            home = l.first_page;
            lap += 1;
        }
        let take = (len - done).min(lps - data_offset);
        pieces.push(Piece {
            lap,
            home,
            within: data_offset,
            bytes: done..done + take,
        });
        (done, end) = (done + take, data_offset + take);
    }
    let mut next = home + end.div_ceil(8) * 8;
    if lps - next % lps < RECORD_HEADER {
        next = next - next % lps + lps;
    }
    if next >= log_len {
        next = l.first_page;
        lap += 1;
    }
    if next.is_multiple_of(lps) {
        next += data_offset;
    }
    Ok((pieces, l.lsn(lap, next)))
}

/// Record `update` -- a change to a resident value in an MFT record -- in
/// `log`, the whole of `$LogFile`'s `$DATA`, after its last record: an
/// `UpdateResidentValue` in a transaction of its own, ended by a
/// `ForgetTransaction`. In memory: nothing is written to a device.
///
/// Either both records are appended, and read back, or `log` is left as
/// it was and the refusal says why (see the module documentation for what
/// is refused).
pub fn append_resident_update(log: &mut [u8], update: &ResidentUpdate) -> Result<Journaled, Error> {
    let (transaction, lsns, pages) = append(log, update, false)?;
    Ok(Journaled {
        transaction,
        update: lsns[0],
        forget: lsns[1],
        pages,
    })
}

/// Record `update` in `log` as [`append_resident_update`] does, and roll
/// it back before its transaction ends: the `UpdateResidentValue`, then
/// the `CompensationLogRecord` that writes the old bytes back, then the
/// `ForgetTransaction`. A restart redoes both, so the record is left as it
/// was, and undoes neither, wherever the log was cut after the
/// compensation. In memory: nothing is written to a device.
///
/// Either all three records are appended, and read back, or `log` is left
/// as it was and the refusal says why.
pub fn append_abandoned_resident_update(
    log: &mut [u8],
    update: &ResidentUpdate,
) -> Result<Abandoned, Error> {
    let (transaction, lsns, pages) = append(log, update, true)?;
    Ok(Abandoned {
        transaction,
        update: lsns[0],
        compensation: lsns[1],
        forget: lsns[2],
        pages,
    })
}

/// Append `update`'s transaction, rolled back first when `abandon`, and
/// return its id, its records' LSNs in order and the pages written.
fn append(
    log: &mut [u8],
    update: &ResidentUpdate,
    abandon: bool,
) -> Result<(u32, Vec<u64>, Vec<usize>), Error> {
    if let LogfileState::Clean(CleanBecause::MarkedClean) = crate::logfile::state(log) {
        return Err(unwritten(
            "the restart area marks the volume clean, so a restart would not read the log",
        ));
    }
    let ((transaction, lsns), pages) = {
        let (l, checkpoint) =
            read_log(log).map_err(|e| unwritten(format!("the log does not read: {e}")))?;
        let checkpoint = checkpoint.ok_or_else(|| unwritten("no client has the log open"))?;
        let a = analyse(&l, checkpoint)?;
        let target = a
            .open
            .iter()
            .find(|&(_, &open)| open == MFT_DATA)
            .map(|(&at, _)| at)
            .ok_or_else(|| {
                unwritten("$MFT's $DATA is not open in the log, and opening it is not written yet")
            })?;
        let transaction = (0..)
            .map(|k| FIRST_TRANSACTION + k * TRANSACTION_ENTRY as u32)
            .find(|t| !a.transactions.contains(t))
            .expect("a transaction table has a free entry");

        // Each record, at the LSN after the one before it.
        let mut records: Vec<(u64, Vec<u8>, Vec<Piece>)> = Vec::new();
        let first = update_resident_value(a.after, 0, a.client, transaction, target, update)?;
        let (pieces, mut next) = place(&l, log.len(), a.after, first.len())?;
        records.push((a.after, first, pieces));
        // Room for the change and for rolling it back, whichever is asked
        // for: a change the log cannot take back is not recorded.
        let oldest = l.oldest.map_or(a.start, |lsn| lsn.min(a.start));
        let clr = compensation(next, a.after, &records[0].1)?;
        let (clr_pieces, after_clr) = place(&l, log.len(), next, clr.len())?;
        let end = forget_transaction(after_clr, next, a.client, transaction).len();
        let (end_pieces, _) = place(&l, log.len(), after_clr, end)?;
        for pieces in [&records[0].2, &clr_pieces, &end_pieces] {
            reserve(&l, log.len(), oldest, pieces)?;
        }
        if abandon {
            records.push((next, clr, clr_pieces));
            next = after_clr;
        }
        let previous = records.last().expect("the update is recorded").0;
        let forget = forget_transaction(next, previous, a.client, transaction);
        let (pieces, _) = place(&l, log.len(), next, forget.len())?;
        records.push((next, forget, pieces));
        // A record that continues on the next page says so in its header.
        for (_, bytes, pieces) in &mut records {
            if pieces.len() > 1 {
                let flags = u16_at(bytes, 0x28)? | MULTI_PAGE;
                put(bytes, 0x28, &flags.to_le_bytes());
            }
        }

        // The page the last record starts on: the header every page this
        // writes is modelled on.
        let newest_at = l.offset(l.newest);
        let template = &*l.page(newest_at - newest_at % l.log_page, l.newest)?;
        let usa = u16_at(template, 0x04)? as usize;
        let mut pages: BTreeMap<(u64, usize), Vec<u8>> = BTreeMap::new();
        let lsns: Vec<u64> = records.iter().map(|r| r.0).collect();
        for (lsn, bytes, pieces) in records {
            let last = pieces.len() - 1;
            for (
                i,
                Piece {
                    lap,
                    home,
                    within,
                    bytes: range,
                },
            ) in pieces.into_iter().enumerate()
            {
                let piece_len = range.len();
                let page = match pages.entry((lap, home)) {
                    Entry::Occupied(e) => e.into_mut(),
                    // The page the last record ends on, records before
                    // this one on it already.
                    Entry::Vacant(e) if within > l.data_offset => {
                        e.insert(l.page(home, l.newest)?.to_vec())
                    }
                    Entry::Vacant(e) => {
                        let mut page = vec![0u8; l.log_page];
                        page[..0x08].copy_from_slice(&template[..0x08]);
                        let flags = u32_at(template, 0x10)? & !PAGE_RECORD_END;
                        put(&mut page, 0x10, &flags.to_le_bytes());
                        page[usa..usa + 2].copy_from_slice(&template[usa..usa + 2]);
                        e.insert(page)
                    }
                };
                put(page, within, &bytes[range]);
                // The newest record on the page, starting on it or running
                // into it from the page before, as Windows names it.
                put(page, 0x08, &lsn.to_le_bytes());
                if i == last {
                    // Its last record, the last to end on it, and where
                    // the next one starts.
                    let flags = u32_at(page, 0x10)? | PAGE_RECORD_END;
                    put(page, 0x10, &flags.to_le_bytes());
                    put(page, 0x18, &((within + piece_len) as u16).to_le_bytes());
                    put(page, 0x20, &lsn.to_le_bytes());
                }
            }
        }
        // The pages went out in one I/O, in order.
        let count = pages.len() as u16;
        for (position, page) in pages.values_mut().enumerate() {
            put(page, 0x14, &count.to_le_bytes());
            put(page, 0x16, &(position as u16 + 1).to_le_bytes());
        }
        ((transaction, lsns), pages)
    };

    let written: Vec<usize> = pages.keys().map(|&(_, home)| home).collect();
    let mut out = log.to_vec();
    for ((_, home), mut page) in pages {
        apply_fixup_on_write_magic(&mut page, LFS_STRIDE, b"RCRD")
            .map_err(|e| unwritten(format!("the log page at {home:#x}: {e}")))?;
        out[home..home + page.len()].copy_from_slice(&page);
    }
    // Read back as a restart reads it: each record follows the one before
    // it, and the forget is the new last.
    let (l, _) = read_log(&out).map_err(|e| unwritten(format!("the log written: {e}")))?;
    for pair in lsns.windows(2) {
        let (_, _, next) = l.record(pair[0])?;
        if next != pair[1] {
            return Err(unwritten(format!(
                "the record after LSN {:#x} is at {next:#x}, not at {:#x}",
                pair[0], pair[1]
            )));
        }
    }
    let forget = *lsns.last().expect("a transaction has records");
    if l.newest != forget {
        return Err(unwritten(format!(
            "the log written ends at LSN {:#x}, not at {forget:#x}",
            l.newest
        )));
    }
    log.copy_from_slice(&out);
    Ok((transaction, lsns, written))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `$LogFile` Windows wrote, from `test-disks`, checked by hash.
    fn windows_log(name: &str, sha: &str) -> Vec<u8> {
        capture(&format!("test-disks/{name}.bin.gz"), sha)
    }

    fn capture(path: &str, sha: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let out = std::process::Command::new("gzip")
            .args(["-dc", path])
            .output()
            .expect("install gzip to read the Windows captures");
        assert!(out.status.success(), "gzip -dc {path}: {:?}", out.stderr);
        assert_eq!(format!("{:x}", Sha256::digest(&out.stdout)), sha, "{path}");
        out.stdout
    }

    fn interrupted_logfile_1() -> Vec<u8> {
        windows_log(
            "windows-interrupted-logfile-1",
            "e6a36b92ace6fa15378af53d9239b1df0aacdf931e4c721d10ce287259d638eb",
        )
    }

    /// Every client record whose header and data lie whole on a record
    /// page, at its own place in the log: (LSN, header, client data), as
    /// Windows wrote them.
    fn whole_records(log: &[u8]) -> Vec<(u64, Vec<u8>, Vec<u8>)> {
        let (l, _) = read_log(log).unwrap();
        let lps = l.log_page;
        let mut out = Vec::new();
        for (&at, copies) in &l.copies {
            for (_, at_home, page) in copies {
                if !at_home {
                    continue;
                }
                for w in (l.data_offset..lps - RECORD_HEADER).step_by(8) {
                    let lsn = u64_at(page, w).unwrap();
                    if lsn == 0 || l.offset(lsn) != at + w {
                        continue;
                    }
                    let len = u32_at(page, w + 0x18).unwrap() as usize;
                    if u32_at(page, w + 0x20).unwrap() != LFS_CLIENT_RECORD
                        || len < CLIENT_HEADER
                        || w + RECORD_HEADER + len > lps
                    {
                        continue;
                    }
                    out.push((
                        lsn,
                        page[w..w + RECORD_HEADER].to_vec(),
                        page[w + RECORD_HEADER..w + RECORD_HEADER + len].to_vec(),
                    ));
                }
            }
        }
        out
    }

    fn client_of(header: &[u8]) -> [u8; 4] {
        header[0x1C..0x20].try_into().unwrap()
    }

    /// The alignment gaps of a record, as ranges of the record (header then
    /// data): the bytes after the LCN array, the redo value and the undo
    /// value up to the next 8-byte boundary that no field claims. Every
    /// other byte is a live field. A value or array that runs past the
    /// record, or two that overlap, is an error.
    fn alignment_gaps(header_len: usize, data: &[u8]) -> Result<Vec<(usize, usize)>, String> {
        let field = |at| {
            u16_at(data, at)
                .map(|v| v as usize)
                .map_err(|_| format!("no field at {at:#x}"))
        };
        let lcn_end = CLIENT_HEADER + 8 * field(0x0E)?;
        let mut live = vec![(0, lcn_end)];
        for (off, len) in [(0x04, 0x06), (0x08, 0x0A)] {
            let (at, n) = (field(off)?, field(len)?);
            if n != 0 {
                live.push((at, at + n));
            }
        }
        live.sort();
        let mut gaps = Vec::new();
        for (i, &(start, end)) in live.iter().enumerate() {
            if end > data.len() {
                return Err(format!(
                    "field {start:#x}..{end:#x} runs past the {}-byte data",
                    data.len()
                ));
            }
            let next = live.get(i + 1).map_or(data.len(), |n| n.0);
            if next < end {
                return Err(format!(
                    "fields {start:#x}..{end:#x} and {next:#x}.. overlap"
                ));
            }
            let aligned = end.next_multiple_of(8).min(next);
            if aligned < next {
                return Err(format!(
                    "bytes {aligned:#x}..{next:#x} belong to no field and are not alignment"
                ));
            }
            if end < aligned {
                gaps.push((header_len + end, header_len + aligned));
            }
        }
        Ok(gaps)
    }

    /// Ours against Windows' record: equal lengths, every live byte equal,
    /// and our alignment gaps zero. Windows' gaps hold whatever its buffer
    /// held before (a capture shows FILETIME-like and 0xff fragments), so
    /// they are not compared. Returns whether Windows' gaps were non-zero.
    fn compare_live(ours: &[u8], windows: &[u8], header_len: usize) -> Result<bool, String> {
        if ours.len() != windows.len() {
            return Err(format!("{} bytes, want {}", ours.len(), windows.len()));
        }
        let gaps = alignment_gaps(header_len, &windows[header_len..])?;
        let in_gap = |i: usize| gaps.iter().any(|&(a, b)| (a..b).contains(&i));
        let mut windows_slack = false;
        for i in 0..ours.len() {
            if in_gap(i) {
                if ours[i] != 0 {
                    return Err(format!(
                        "our alignment byte {i:#x} is {:#04x}, want 0",
                        ours[i]
                    ));
                }
                windows_slack |= windows[i] != 0;
            } else if ours[i] != windows[i] {
                return Err(format!(
                    "live byte {i:#x} is {:#04x}, Windows wrote {:#04x}",
                    ours[i], windows[i]
                ));
            }
        }
        Ok(windows_slack)
    }

    #[test]
    fn an_append_wraps_from_the_log_s_last_page_onto_its_first() {
        let before = capture(
            "test-disks/logfile-checkpoint-1.logfile.gz",
            "08a408ba75b597af55c5cc9d304b9eaa0af7a2b07c5c95f65a5d42cc8aac5703",
        );
        let mut log = before.clone();
        let round = ResidentUpdate {
            redo: vec![0x5a; 2000],
            undo: vec![0xa5; 2000],
            ..update()
        };
        let j = append_resident_update(&mut log, &round).unwrap();
        let (l, _) = read_log(&log).unwrap();
        let lps = l.log_page;
        assert_eq!(l.newest, j.forget);
        assert_eq!(l.wrap(j.forget), l.wrap(j.update) + 1, "the append wrapped");
        let last_page = log.len() - lps;
        assert!(j.pages.contains(&last_page), "{:x?}", j.pages);
        assert!(j.pages.contains(&l.first_page), "{:x?}", j.pages);
        assert_eq!(j.pages[0], last_page);
        let (flags, redo, undo) = read_back(&log, j.update);
        assert_eq!(flags & MULTI_PAGE, MULTI_PAGE);
        assert_eq!((redo, undo), (round.redo.clone(), round.undo.clone()));
        assert!(crate::logfile::state(&log).needs_replay());
    }

    #[test]
    fn an_update_resident_value_record_is_byte_for_byte_what_windows_writes() {
        let log = interrupted_logfile_1();
        let (mut seen, mut slack) = (0, 0);
        for (lsn, header, data) in whole_records(&log) {
            // Flag 0x4 marks a record Windows left resident file data out
            // of, which this writer never does.
            if u16_at(&data, 0).unwrap() != UPDATE_RESIDENT_VALUE
                || u16_at(&header, 0x28).unwrap() != 0
            {
                continue;
            }
            let field = |at| u16_at(&data, at).unwrap() as usize;
            let (redo, undo) = (
                data[field(0x04)..field(0x04) + field(0x06)].to_vec(),
                data[field(0x08)..field(0x08) + field(0x0A)].to_vec(),
            );
            let update = ResidentUpdate {
                target_vcn: u64_at(&data, 0x18).unwrap(),
                lcns: (0..field(0x0E))
                    .map(|i| u64_at(&data, CLIENT_HEADER + 8 * i).unwrap())
                    .collect(),
                cluster_block_offset: field(0x14) as u16,
                record_size: field(0x16) as u32 * 512,
                record_offset: field(0x10) as u16,
                attribute_offset: field(0x12) as u16,
                redo,
                undo,
            };
            let ours = update_resident_value(
                lsn,
                u64_at(&header, 0x08).unwrap(),
                client_of(&header),
                u32_at(&header, 0x24).unwrap(),
                field(0x0C) as u16,
                &update,
            )
            .unwrap();
            // Every live byte is Windows' own; the alignment gaps after the
            // LCN array and the redo and undo values are ours to zero. 33
            // of the 689 records carry non-zero bytes in those gaps that no
            // field claims, so an exact comparison of them demanded
            // Windows' leftover buffer contents.
            let header_len = header.len();
            match compare_live(&ours, &[header, data].concat(), header_len) {
                Ok(windows_slack) => slack += usize::from(windows_slack),
                Err(why) => panic!("LSN {lsn:#x}: {why}"),
            }
            seen += 1;
        }
        // Counted independently of this crate, by a Python walk of the
        // same pages with the same rule.
        assert_eq!(seen, 689, "UpdateResidentValue records compared");
        assert_eq!(
            slack, 33,
            "records whose alignment gaps Windows left non-zero"
        );
    }

    #[test]
    fn the_resident_value_comparison_refuses_any_live_difference() {
        let log = interrupted_logfile_1();
        let (header, data) = whole_records(&log)
            .into_iter()
            .map(|(_, h, d)| (h, d))
            .find(|(h, d)| {
                u16_at(d, 0).ok() == Some(UPDATE_RESIDENT_VALUE)
                    && u16_at(h, 0x28).ok() == Some(0)
                    && alignment_gaps(h.len(), d).is_ok_and(|gaps| {
                        gaps.iter().any(|&(a, b)| {
                            [h.clone(), d.clone()].concat()[a..b]
                                .iter()
                                .any(|&x| x != 0)
                        })
                    })
            })
            .expect("a captured record with non-zero alignment gaps");
        let windows = [header.clone(), data.clone()].concat();
        let hl = header.len();
        let gaps = alignment_gaps(hl, &data).unwrap();
        let mut ours = windows.clone();
        for &(a, b) in &gaps {
            ours[a..b].fill(0);
        }
        assert_eq!(
            compare_live(&ours, &windows, hl),
            Ok(true),
            "Windows' non-zero gaps"
        );

        let field = |at| u16_at(&data, at).unwrap() as usize;
        for (what, at) in [
            ("record header", 0x08),
            ("client header", hl + 0x18),
            ("LCN", hl + CLIENT_HEADER),
            ("redo value", hl + field(0x04)),
            ("undo value", hl + field(0x08)),
        ] {
            let mut changed = ours.clone();
            changed[at] ^= 0x01;
            assert!(
                compare_live(&changed, &windows, hl).is_err(),
                "{what} byte {at:#x} changed"
            );
        }
        let mut dirty = ours.clone();
        dirty[gaps[0].0] = 0xff;
        assert!(
            compare_live(&dirty, &windows, hl).is_err(),
            "our non-zero gap"
        );
        assert!(
            compare_live(&ours[..ours.len() - 8], &windows, hl).is_err(),
            "a short record"
        );

        let mut past = data.clone();
        past[0x04..0x06].copy_from_slice(&(data.len() as u16).to_le_bytes());
        assert!(
            alignment_gaps(hl, &past).is_err(),
            "a redo value past the record"
        );
        let mut overlap = data.clone();
        overlap[0x08..0x0A].copy_from_slice(&(field(0x04) as u16).to_le_bytes());
        overlap[0x0A..0x0C].copy_from_slice(&8u16.to_le_bytes());
        assert!(
            alignment_gaps(hl, &overlap).is_err(),
            "undo overlapping redo"
        );
    }

    #[test]
    fn a_forget_transaction_record_is_byte_for_byte_what_windows_writes() {
        let log = interrupted_logfile_1();
        let (mut seen, mut uninitialised) = (0, 0);
        for (lsn, header, data) in whole_records(&log) {
            if u16_at(&data, 0).unwrap() != FORGET_TRANSACTION {
                continue;
            }
            let mut want = [header.clone(), data.clone()].concat();
            if data[0x10..0x14] != [0; 4] {
                // Record and attribute offsets Windows left uninitialised:
                // the rest of the record is still compared.
                want[RECORD_HEADER + 0x10..RECORD_HEADER + 0x14].fill(0);
                uninitialised += 1;
            } else {
                seen += 1;
            }
            let ours = forget_transaction(
                lsn,
                u64_at(&header, 0x08).unwrap(),
                client_of(&header),
                u32_at(&header, 0x24).unwrap(),
            );
            assert_eq!(ours, want, "LSN {lsn:#x}");
        }
        assert_eq!(
            (seen, uninitialised),
            (2689, 2),
            "ForgetTransaction records compared"
        );
    }

    #[test]
    fn a_compensation_record_is_byte_for_byte_what_windows_writes() {
        // Every compensation Windows wrote whole in the capture, other than a
        // forget's and a no-op's, encoded again from the record it rolls
        // back: the latest record of its transaction before it with its
        // undo-next LSN and the undo operation it redoes.
        let log = interrupted_logfile_1();
        let records = whole_records(&log);
        let mut ops = BTreeSet::new();
        for (lsn, header, data) in &records {
            let redo = u16_at(data, 0).unwrap();
            if u16_at(data, 2).unwrap() != COMPENSATION || matches!(redo, 0 | FORGET_TRANSACTION) {
                continue;
            }
            let transaction = u32_at(header, 0x24).unwrap();
            let undo_next = u64_at(header, 0x10).unwrap();
            let Some((_, oh, od)) = records
                .iter()
                .filter(|(o, h, d)| {
                    o < lsn
                        && u32_at(h, 0x24).unwrap() == transaction
                        && u64_at(h, 0x10).unwrap() == undo_next
                        && u16_at(d, 2).unwrap() == redo
                })
                .max_by_key(|r| r.0)
            else {
                continue;
            };
            let ours = compensation(
                *lsn,
                u64_at(header, 0x08).unwrap(),
                &[&oh[..], &od[..]].concat(),
            )
            .unwrap();
            let windows = [&header[..], &data[..]].concat();
            assert_eq!(ours, windows, "the compensation at LSN {lsn:#x}");
            ops.insert(redo);
        }
        // CreateAttribute, DeleteAttribute, SetNewAttributeSizes,
        // AddIndexEntryAllocation and both bitmap operations: six kinds,
        // each rolled back by Windows.
        assert_eq!(
            ops,
            BTreeSet::from([0x05, 0x06, 0x0B, 0x0E, 0x15, 0x16]),
            "kinds compared"
        );
    }

    #[test]
    fn an_abandoned_update_is_rolled_back_by_a_compensation_before_its_forget() {
        let before = interrupted_logfile_1();
        let mut log = before.clone();
        let a = append_abandoned_resident_update(&mut log, &update()).unwrap();
        let (old, _) = read_log(&before).unwrap();
        let (l, _) = read_log(&log).unwrap();
        assert_eq!(l.newest, a.forget);
        assert_eq!(l.record(old.newest).unwrap().2, a.update);
        assert_eq!(l.record(a.update).unwrap().2, a.compensation);
        assert_eq!(l.record(a.compensation).unwrap().2, a.forget);

        let (h, d, _) = l.record(a.compensation).unwrap();
        assert_eq!(u32_at(&h, 0x24).unwrap(), a.transaction);
        // After the update; nothing left to undo once it is compensated.
        assert_eq!(
            (u64_at(&h, 0x08).unwrap(), u64_at(&h, 0x10).unwrap()),
            (a.update, 0)
        );
        assert_eq!(
            (u16_at(&d, 0).unwrap(), u16_at(&d, 2).unwrap()),
            (UPDATE_RESIDENT_VALUE, COMPENSATION)
        );
        // It writes the old bytes back where the update wrote the new.
        assert_eq!(redo_data(&h, &d).unwrap(), vec![0x22; 8]);
        let (_, ud, _) = l.record(a.update).unwrap();
        assert_eq!(d[0x0C..0x28], ud[0x0C..0x28]);

        let (h, d, _) = l.record(a.forget).unwrap();
        assert_eq!(
            (u64_at(&h, 0x08).unwrap(), u16_at(&d, 0).unwrap()),
            (a.compensation, FORGET_TRANSACTION)
        );
        let lps = l.log_page;
        for at in (0..log.len()).step_by(lps) {
            if !a.pages.contains(&at) {
                assert_eq!(log[at..at + lps], before[at..at + lps], "page {at:#x}");
            }
        }
    }

    fn update() -> ResidentUpdate {
        // A `$STANDARD_INFORMATION` modification time, where the first
        // `UpdateResidentValue` in the capture changes one.
        ResidentUpdate {
            target_vcn: 0x12,
            lcns: vec![0x2a62],
            cluster_block_offset: 4,
            record_size: 1024,
            record_offset: 0x38,
            attribute_offset: 0x20,
            redo: vec![0x11; 8],
            undo: vec![0x22; 8],
        }
    }

    #[test]
    fn an_update_is_appended_after_a_windows_log_s_last_record_and_reads_back() {
        let before = interrupted_logfile_1();
        let mut log = before.clone();
        let j = append_resident_update(&mut log, &update()).unwrap();

        let (old, _) = read_log(&before).unwrap();
        let (l, _) = read_log(&log).unwrap();
        assert_eq!(l.newest, j.forget);
        // The old last record is as it was, and the update follows it.
        let (h0, d0, next0) = old.record(old.newest).unwrap();
        let (h1, d1, next1) = l.record(old.newest).unwrap();
        assert_eq!((h1, d1), (h0, d0));
        assert_eq!((next1, next0), (j.update, j.update));
        // Transaction 0x40 is still open at the end of this log; 0x18 is
        // the first free entry.
        assert_eq!(j.transaction, 0x18);

        let (h, d, next) = l.record(j.update).unwrap();
        assert_eq!(next, j.forget);
        assert_eq!(u32_at(&h, 0x20).unwrap(), LFS_CLIENT_RECORD);
        assert_eq!(u32_at(&h, 0x24).unwrap(), j.transaction);
        assert_eq!(
            (u64_at(&h, 0x08).unwrap(), u64_at(&h, 0x10).unwrap()),
            (0, 0)
        );
        assert_eq!(
            (u16_at(&d, 0).unwrap(), u16_at(&d, 2).unwrap()),
            (UPDATE_RESIDENT_VALUE, UPDATE_RESIDENT_VALUE)
        );
        // `$MFT`'s `$DATA`, opened after the checkpoint, at 0x18.
        assert_eq!(u16_at(&d, 0x0C).unwrap(), 0x18);
        assert_eq!(redo_data(&h, &d).unwrap(), vec![0x11; 8]);

        let (h, d, _) = l.record(j.forget).unwrap();
        assert_eq!(u32_at(&h, 0x24).unwrap(), j.transaction);
        assert_eq!(
            (u64_at(&h, 0x08).unwrap(), u64_at(&h, 0x10).unwrap()),
            (j.update, 0)
        );
        assert_eq!(u16_at(&d, 0).unwrap(), FORGET_TRANSACTION);

        // Nothing but the pages it names changed; the restart area did not.
        let lps = l.log_page;
        for at in (0..log.len()).step_by(lps) {
            if !j.pages.contains(&at) {
                assert_eq!(log[at..at + lps], before[at..at + lps], "page {at:#x}");
            }
        }
        assert_eq!(j.pages.len(), 1, "both records fit the last record's page");
        assert!(crate::logfile::state(&log).needs_replay());
    }

    /// The pieces of the record at `lsn`, read back: its header flags and
    /// redo and undo data.
    fn read_back(log: &[u8], lsn: u64) -> (u16, Vec<u8>, Vec<u8>) {
        let (l, _) = read_log(log).unwrap();
        let (h, d, _) = l.record(lsn).unwrap();
        let (undo_at, undo_len) = (u16_at(&d, 8).unwrap() as usize, u16_at(&d, 10).unwrap());
        (
            u16_at(&h, 0x28).unwrap(),
            redo_data(&h, &d).unwrap(),
            d[undo_at..undo_at + undo_len as usize].to_vec(),
        )
    }

    #[test]
    fn a_record_longer_than_its_page_continues_on_the_pages_after_it() {
        let before = interrupted_logfile_1();
        let mut log = before.clone();
        let big = ResidentUpdate {
            redo: (0..3000).map(|i| i as u8).collect(),
            undo: (0..3000).map(|i| (i as u8).wrapping_mul(7)).collect(),
            ..update()
        };
        let j = append_resident_update(&mut log, &big).unwrap();
        let (flags, redo, undo) = read_back(&log, j.update);
        assert_eq!(flags & MULTI_PAGE, MULTI_PAGE, "the update spans pages");
        assert_eq!((redo, undo), (big.redo.clone(), big.undo.clone()));
        assert!(j.pages.len() >= 2, "{:x?}", j.pages);
        let lps = read_log(&log).unwrap().0.log_page;
        assert!(j.pages.windows(2).all(|w| w[1] == w[0] + lps));
        let (l, _) = read_log(&log).unwrap();
        assert_eq!(l.newest, j.forget);
        assert_eq!(read_back(&log, j.forget).0 & MULTI_PAGE, 0);
        // Pages the update only runs into name it, and no record ends there.
        let first = j.pages[0];
        assert_eq!(
            u64_at(&l.page(first, j.update).unwrap(), 0x08).unwrap(),
            j.update
        );
        for at in (0..log.len()).step_by(lps) {
            if !j.pages.contains(&at) {
                assert_eq!(log[at..at + lps], before[at..at + lps], "page {at:#x}");
            }
        }
    }

    #[test]
    fn appends_run_across_a_page_boundary_as_windows_records_do() {
        let mut log = interrupted_logfile_1();
        let mut spanned = None;
        for n in 0..200u8 {
            let u = ResidentUpdate {
                redo: vec![n; 8],
                undo: vec![!n; 8],
                ..update()
            };
            let j = append_resident_update(&mut log, &u).unwrap();
            for lsn in [j.update, j.forget] {
                let (flags, redo, undo) = read_back(&log, lsn);
                if lsn == j.update {
                    assert_eq!((redo, undo), (u.redo.clone(), u.undo.clone()));
                }
                if flags & MULTI_PAGE != 0 {
                    spanned.get_or_insert(lsn);
                }
            }
            if spanned.is_some() {
                break;
            }
        }
        assert!(spanned.is_some(), "no append ran across a page boundary");
    }

    #[test]
    fn what_is_not_written_yet_is_refused_and_the_log_left_as_it_was() {
        let before = interrupted_logfile_1();

        let mut log = before.clone();
        // A record named by no cluster, and one of no whole sector.
        for bad in [
            ResidentUpdate {
                lcns: vec![],
                ..update()
            },
            ResidentUpdate {
                record_size: 1000,
                ..update()
            },
        ] {
            let err = append_resident_update(&mut log, &bad).unwrap_err();
            assert!(err.ends_with("(rust-fs-ntfs#581)"), "{err}");
            assert!(log == before);
        }

        // An LFS 1.x log, as Windows leaves a volume it detached cleanly.
        let clean = windows_log(
            "windows-clean-logfile",
            "b5b8d7ed7dacde1c0a6a7304d8d13038706efedd78a066fc67f5c3c624ba8a54",
        );
        let mut log = clean.clone();
        let err = append_resident_update(&mut log, &update()).unwrap_err();
        assert!(err.ends_with("(rust-fs-ntfs#581)"), "{err}");
        assert!(log == clean);

        // An empty log.
        let mut log = vec![0xFF; 65536];
        assert!(append_resident_update(&mut log, &update()).is_err());
        assert!(log == vec![0xFF; 65536]);
    }
}
