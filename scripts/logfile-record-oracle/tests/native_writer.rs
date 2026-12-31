//! The records this crate's journal writer appends are read by the pinned
//! independent decoder as the change they were written to be (#1587,
//! RECOVERY-01's resident vertical slice).
//!
//! `fs_ntfs::logfile_write::append_resident_update` appends one
//! `UpdateResidentValue` and the `ForgetTransaction` that ends its
//! transaction after the last record of Windows-authored capture 1. The
//! expected values come from the update the test asks for and the LSNs the
//! writer reports; every actual value comes from `ntfslog`'s public
//! `LogRecord` and `Update` fields. No field is read back through this
//! crate's own log reader. This proves the independent decoder agrees with
//! the writer's layout, not that Windows' restart recovers the log.

use std::process::Command;

use fs_ntfs::logfile_write::{
    append_abandoned_resident_update, append_resident_update, ResidentUpdate,
};
use ntfslog::{Body, LogRecord, Operation};
use sha2::{Digest, Sha256};

const CAPTURE: &str = "test-disks/windows-interrupted-logfile-1.bin.gz";
const CAPTURE_SHA256: &str = "e6a36b92ace6fa15378af53d9239b1df0aacdf931e4c721d10ce287259d638eb";

/// A Windows log that has wrapped: its records run on from the log's last
/// page to its first ones, and end at 0x37000, with the NTFS client's oldest
/// LSN still ahead of them, at 0x1f3a88.
const WRAPPED: &str = "test-disks/logfile-checkpoint-4.logfile.gz";
const WRAPPED_SHA256: &str = "dc211e05cbc08be366188e994e59858928cd69a90f3adc170e8f996cd48ffe40";

/// A Windows log whose newest record ends on its last page, with room after
/// the log's end before the page the NTFS client's oldest LSN is on.
const AT_END: &str = "test-disks/logfile-checkpoint-1.logfile.gz";
const AT_END_SHA256: &str = "08a408ba75b597af55c5cc9d304b9eaa0af7a2b07c5c95f65a5d42cc8aac5703";

fn capture() -> Vec<u8> {
    windows_log(CAPTURE, CAPTURE_SHA256)
}

fn windows_log(name: &str, sha: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../").to_owned() + name;
    let out = Command::new("gzip")
        .arg("-dc")
        .arg(&path)
        .output()
        .expect("install gzip to read the immutable Windows capture");
    assert!(out.status.success(), "gzip -dc {path}: {:?}", out.stderr);
    assert_eq!(format!("{:x}", Sha256::digest(&out.stdout)), sha);
    out.stdout
}

fn update() -> ResidentUpdate {
    // A `$STANDARD_INFORMATION` modification time in MFT record 0x4a.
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

fn only<'a>(records: &'a [LogRecord], lsn: u64, what: &str) -> &'a LogRecord {
    let found: Vec<_> = records.iter().filter(|r| r.lsn == lsn).collect();
    assert_eq!(
        found.len(),
        1,
        "the independent decoder should read the {what} at {lsn:#x} exactly once: {found:#?}"
    );
    found[0]
}

#[test]
fn the_independent_decoder_reads_a_native_resident_update_and_its_forget() {
    let before = capture();
    let mut log = before.clone();
    let want = update();
    let j = append_resident_update(&mut log, &want).unwrap_or_else(|e| panic!("append: {e}"));

    let old = ntfslog::parse(&before);
    let new = ntfslog::parse(&log);
    assert!(
        old.records
            .iter()
            .all(|r| r.lsn != j.update && r.lsn != j.forget),
        "the capture already held an LSN the writer reports as new"
    );
    // Only the live log is compared: records no older than the independent
    // NTFS client's oldest LSN. Records from an earlier pass that lie after
    // the live end on the page the writer completes are overwritten, as
    // Windows overwrites them, and the newest record, which the capture
    // holds in a tail copy, is then read from its own page: `offset` is
    // where a record was read, so it is not compared.
    let oldest = old
        .restart()
        .and_then(|r| r.area.clients.iter().find(|c| c.name == "NTFS"))
        .expect("fixture blocker: no NTFS client in the capture's restart area")
        .oldest_lsn;
    let live = |records: &[LogRecord]| -> Vec<LogRecord> {
        let mut v: Vec<_> = records
            .iter()
            .filter(|r| r.lsn >= oldest)
            .map(|r| LogRecord {
                offset: 0,
                ..r.clone()
            })
            .collect();
        v.sort_by_key(|r| r.lsn);
        v.dedup();
        v
    };
    let (was, now) = (live(&old.records), live(&new.records));
    // Every live record Windows wrote reads the same after the append.
    for r in &was {
        assert!(
            now.contains(r),
            "Windows' live record {:#x} reads differently after the append: was {r:#?}, now {:#?}",
            r.lsn,
            now.iter().filter(|n| n.lsn == r.lsn).collect::<Vec<_>>()
        );
    }
    let newest = was.last().expect("the capture has a live record").lsn;
    let added: Vec<u64> = now
        .iter()
        .filter(|r| !was.contains(r))
        .map(|r| r.lsn)
        .collect();
    assert_eq!(
        added,
        [j.update, j.forget],
        "the live log gains the two records, after Windows' newest {newest:#x}"
    );
    assert!(j.update > newest);
    // The append adds no decoding problem.
    let problems: Vec<_> = new
        .problems
        .iter()
        .filter(|p| !old.problems.contains(p))
        .collect();
    assert!(
        problems.is_empty(),
        "the append adds decoding problems: {problems:#?}"
    );

    let u = only(&new.records, j.update, "UpdateResidentValue");
    assert_eq!(u.transaction_id, j.transaction, "update transaction");
    assert_eq!(u.previous_lsn, 0, "the update starts its transaction");
    assert_eq!(u.undo_next_lsn, 0, "undo-next is the previous LSN");
    assert!(!u.spans_pages(), "the update lies on one page");
    let Body::Update(body) = &u.body else {
        panic!("the update decodes as {:#?}", u.body);
    };
    assert_eq!(body.redo, Operation::UpdateResidentValue);
    assert_eq!(body.undo, Operation::UpdateResidentValue);
    assert_eq!(body.redo_data, want.redo, "redo bytes");
    assert_eq!(body.undo_data, want.undo, "undo bytes");
    assert_eq!(usize::from(body.redo_length), want.redo.len());
    assert_eq!(usize::from(body.undo_length), want.undo.len());
    assert_eq!(body.record_offset, want.record_offset);
    assert_eq!(body.attribute_offset, want.attribute_offset);
    assert_eq!(body.cluster_block_offset, want.cluster_block_offset);
    assert_eq!(
        u32::from(body.target_block_size) * 512,
        want.record_size,
        "target block size"
    );
    assert_eq!(body.target_vcn, want.target_vcn as i64);
    assert_eq!(
        body.lcns,
        want.lcns.iter().map(|&l| l as i64).collect::<Vec<_>>()
    );

    let f = only(&new.records, j.forget, "ForgetTransaction");
    assert_eq!(f.transaction_id, j.transaction, "forget transaction");
    assert_eq!(f.previous_lsn, j.update, "the forget follows the update");
    assert_eq!(f.undo_next_lsn, 0, "a forget has nothing to undo next");
    assert_eq!(f.client, u.client, "one client wrote both");
    assert!(!f.spans_pages(), "the forget lies on one page");
    let Body::Update(body) = &f.body else {
        panic!("the forget decodes as {:#?}", f.body);
    };
    assert_eq!(body.redo, Operation::ForgetTransaction);
    assert_eq!(body.undo, Operation::CompensationLogRecord);
}

/// The record at `lsn` as the independent decoder reads it, which must be
/// a whole `UpdateResidentValue` carrying `want`'s bytes.
fn reads_as_update(log: &[u8], before: &[u8], lsn: u64, want: &ResidentUpdate) -> bool {
    let old = ntfslog::parse(before);
    let new = ntfslog::parse(log);
    let problems: Vec<_> = new
        .problems
        .iter()
        .filter(|p| !old.problems.contains(p))
        .collect();
    assert!(
        problems.is_empty(),
        "the append adds decoding problems: {problems:#?}"
    );
    let u = only(&new.records, lsn, "UpdateResidentValue");
    let Body::Update(body) = &u.body else {
        panic!("the update decodes as {:#?}", u.body);
    };
    assert_eq!(body.redo, Operation::UpdateResidentValue);
    assert_eq!(body.redo_data, want.redo, "redo bytes");
    assert_eq!(body.undo_data, want.undo, "undo bytes");
    assert_eq!(body.record_offset, want.record_offset);
    assert_eq!(body.attribute_offset, want.attribute_offset);
    u.spans_pages()
}

#[test]
fn the_independent_decoder_reads_a_native_record_that_continues_on_later_pages() {
    let before = capture();
    let mut log = before.clone();
    let want = ResidentUpdate {
        redo: (0..3000).map(|i| i as u8).collect(),
        undo: (0..3000).map(|i| (i as u8).wrapping_mul(7)).collect(),
        ..update()
    };
    let j = append_resident_update(&mut log, &want).unwrap_or_else(|e| panic!("append: {e}"));
    assert!(
        reads_as_update(&log, &before, j.update, &want),
        "the decoder reads the 6000-byte update as spanning pages"
    );
    let new = ntfslog::parse(&log);
    let f = only(&new.records, j.forget, "ForgetTransaction");
    assert_eq!(f.previous_lsn, j.update, "the forget follows the update");
}

#[test]
fn the_independent_decoder_reads_native_appends_across_a_page_boundary() {
    let before = capture();
    let mut log = before.clone();
    for n in 0..200u8 {
        let want = ResidentUpdate {
            redo: vec![n; 8],
            undo: vec![!n; 8],
            ..update()
        };
        let j =
            append_resident_update(&mut log, &want).unwrap_or_else(|e| panic!("append {n}: {e}"));
        let spans = reads_as_update(&log, &before, j.update, &want);
        let new = ntfslog::parse(&log);
        let f = only(&new.records, j.forget, "ForgetTransaction");
        if spans || f.spans_pages() {
            return;
        }
    }
    panic!("no append ran across a page boundary");
}

#[test]
fn the_independent_decoder_reads_a_native_rollback_as_update_compensation_forget() {
    let before = capture();
    let mut log = before.clone();
    let want = update();
    let j =
        append_abandoned_resident_update(&mut log, &want).unwrap_or_else(|e| panic!("append: {e}"));
    assert!(!reads_as_update(&log, &before, j.update, &want));
    let new = ntfslog::parse(&log);

    let c = only(&new.records, j.compensation, "CompensationLogRecord");
    assert_eq!(c.transaction_id, j.transaction);
    assert_eq!(
        (c.previous_lsn, c.undo_next_lsn),
        (j.update, 0),
        "the compensation follows the update and leaves nothing to undo"
    );
    let Body::Update(body) = &c.body else {
        panic!("the compensation decodes as {:#?}", c.body);
    };
    assert_eq!(body.redo, Operation::UpdateResidentValue);
    assert_eq!(body.undo, Operation::CompensationLogRecord);
    assert_eq!(body.redo_data, want.undo, "it writes the old bytes back");
    assert!(body.undo_data.is_empty(), "it carries no undo bytes");
    assert_eq!(body.record_offset, want.record_offset);
    assert_eq!(body.attribute_offset, want.attribute_offset);

    let f = only(&new.records, j.forget, "ForgetTransaction");
    assert_eq!(
        f.previous_lsn, j.compensation,
        "the forget follows the compensation"
    );
}

/// The records Windows' NTFS client still needs, as the independent decoder
/// reads them: from the oldest LSN the newest restart area names for the
/// client, sorted by LSN. `offset` is where a record was read, and the last
/// page's tail copy gives way to the page itself, so it is left out.
fn needed(log: &[u8], oldest: u64) -> Vec<LogRecord> {
    let mut v: Vec<_> = ntfslog::parse(log)
        .records
        .into_iter()
        .filter(|r| r.lsn >= oldest)
        .map(|r| LogRecord { offset: 0, ..r })
        .collect();
    v.sort_by_key(|r| r.lsn);
    v.dedup();
    v
}

/// The first record in `was` that `log` no longer holds as it was.
fn lost(was: &[LogRecord], log: &[u8], oldest: u64) -> Option<u64> {
    let now = needed(log, oldest);
    was.iter().find(|r| !now.contains(r)).map(|r| r.lsn)
}

fn oldest_lsn(log: &[u8]) -> u64 {
    ntfslog::parse(log)
        .restart()
        .and_then(|r| r.area.clients.iter().find(|c| c.name == "NTFS"))
        .expect("fixture blocker: no NTFS client in the capture's restart area")
        .oldest_lsn
}

fn sized(bytes: usize) -> ResidentUpdate {
    ResidentUpdate {
        redo: vec![0x11; bytes],
        undo: vec![0x22; bytes],
        ..update()
    }
}

#[test]
fn a_full_log_refuses_the_append_and_keeps_every_record_windows_needs() {
    let mut log = windows_log(WRAPPED, WRAPPED_SHA256);
    let oldest = oldest_lsn(&log);
    let was = needed(&log, oldest);
    assert_eq!(was.first().map(|r| r.lsn), Some(oldest));
    let mut last = 0;
    // Large changes while they fit, then smaller ones into what is left.
    for bytes in [30_000, 3_000, 8] {
        let refusal = loop {
            let before = log.clone();
            match append_resident_update(&mut log, &sized(bytes)) {
                Ok(j) => last = j.forget,
                Err(e) => {
                    assert!(log == before, "a refused append changed the log");
                    break e;
                }
            }
            if let Some(lsn) = lost(&was, &log, oldest) {
                panic!(
                    "the append ending at LSN {last:#x} was accepted and overwrote Windows' \
                     record {lsn:#x}, which the NTFS client needs from LSN {oldest:#x} on"
                );
            }
        };
        assert!(
            refusal.to_string().contains("the log is full"),
            "refused for another reason than room: {refusal}"
        );
    }
    // The room was used, not refused early: the last record accepted ends
    // within two log pages of the page the oldest needed record is on.
    let new = ntfslog::parse(&log);
    let at = |lsn| only(&new.records, lsn, "record").offset;
    let (end, start) = (at(last), at(oldest));
    assert!(
        end < start && start - end < 3 * 0x1000,
        "the last append is at {end:#x}, the oldest needed record at {start:#x}"
    );
}

#[test]
fn an_accepted_append_had_room_to_be_rolled_back() {
    let mut log = windows_log(WRAPPED, WRAPPED_SHA256);
    let oldest = oldest_lsn(&log);
    let was = needed(&log, oldest);
    let mut accepted = 0;
    for bytes in [30_000, 3_000, 8] {
        loop {
            let mut rolled_back = log.clone();
            if append_resident_update(&mut log, &sized(bytes)).is_err() {
                break;
            }
            accepted += 1;
            append_abandoned_resident_update(&mut rolled_back, &sized(bytes)).unwrap_or_else(|e| {
                panic!("append {accepted} was accepted, and its rollback has no room: {e}")
            });
            if let Some(lsn) = lost(&was, &rolled_back, oldest) {
                panic!(
                    "the rollback of append {accepted} overwrote Windows' record {lsn:#x}, \
                     which the NTFS client needs from LSN {oldest:#x} on"
                );
            }
        }
    }
    assert!(accepted > 0, "no append was accepted");
}

#[test]
fn the_independent_decoder_reads_a_native_record_that_wraps_the_log_end() {
    let before = windows_log(AT_END, AT_END_SHA256);
    let oldest = oldest_lsn(&before);
    let was = needed(&before, oldest);
    let mut log = before.clone();
    let want = sized(2000);
    let j = append_resident_update(&mut log, &want).unwrap_or_else(|e| panic!("append: {e}"));
    assert!(
        j.forget > j.update && (j.forget >> 19) == (j.update >> 19) + 1,
        "the append crossed the log's end: update {:#x}, forget {:#x}",
        j.update,
        j.forget
    );
    assert!(
        reads_as_update(&log, &before, j.update, &want),
        "the decoder reads the update that wraps onto the first record page"
    );
    let new = ntfslog::parse(&log);
    let f = only(&new.records, j.forget, "ForgetTransaction");
    assert_eq!(
        f.previous_lsn, j.update,
        "the forget follows the wrapped update"
    );
    assert_eq!(
        lost(&was, &log, oldest),
        None,
        "the wrapped append overwrote a record the NTFS client needs"
    );
}
