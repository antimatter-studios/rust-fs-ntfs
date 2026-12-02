//! `$MFTMirr` agrees with the records it mirrors after a replay that a power cut
//! stopped and a second run finished.
//!
//! A replay writes a changed MFT record, then copies it to `$MFTMirr`, then
//! empties the log. Cut after the record and before the copy, the second run
//! finds the record already carrying the log's LSN, redoes nothing, and used to
//! copy nothing: it listed mirror copies only for the records it changed itself.
//! The log was then emptied over a mirror that disagreed with record 0..3.
//!
//! Every Windows-interrupted capture is replayed on an in-memory image that
//! stops taking writes after the Nth, for every N; the run is then repeated
//! with nothing cut, and each mirrored record the log names must equal its
//! mirror, as it does after a replay that was not interrupted.

mod common;

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck;
use fs_ntfs::mft_io;
use std::process::{Command, Stdio};

#[derive(Clone)]
struct CutMem {
    bytes: Vec<u8>,
    writes: usize,
    stop_after: Option<usize>,
}

impl BlockIo for CutMem {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let o = offset as usize;
        buf.copy_from_slice(
            self.bytes
                .get(o..o + buf.len())
                .ok_or("read past the end")?,
        );
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        if self.stop_after.is_some_and(|n| self.writes >= n) {
            return Err("the power was cut".into());
        }
        self.writes += 1;
        let o = offset as usize;
        self.bytes
            .get_mut(o..o + buf.len())
            .ok_or("write past the end")?
            .copy_from_slice(buf);
        Ok(())
    }
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
}

fn image(name: &str) -> Vec<u8> {
    let out = Command::new("gzip")
        .args(["-dc", &format!("test-disks/{name}.img.gz")])
        .stdout(Stdio::piped())
        .output()
        .expect("run gzip");
    assert!(out.status.success(), "decompress {name}");
    out.stdout
}

/// The mirrored records the log names that differ from their mirror copy.
fn mirror_differs(io: &mut CutMem, records: &[u64]) -> Vec<u64> {
    let params = mft_io::read_boot_params_io(io).unwrap();
    let size = params.file_record_size as usize;
    let mirror_at = params.mft_mirror_offset().unwrap();
    let mut differing = Vec::new();
    for &n in records {
        let at = mft_io::mft_record_offset_io(io, &params, n).unwrap();
        let (mut primary, mut mirror) = (vec![0u8; size], vec![0u8; size]);
        io.read_exact_at(at, &mut primary).unwrap();
        io.read_exact_at(mirror_at + n * size as u64, &mut mirror)
            .unwrap();
        if primary != mirror {
            differing.push(n);
        }
    }
    differing
}

#[test]
fn a_replay_cut_after_a_mirrored_record_still_mirrors_it_when_run_again() {
    let judged = sweep(None);
    assert!(
        judged > 0,
        "no capture changes a mirrored record: nothing was judged"
    );
}

/// Record 3, `$Volume`, alone: the record whose mirror a stale dirty bit or
/// version would be restored from. `windows-interrupted-freed` changes it;
/// `windows-interrupted-fresh-log` and `-1` name it in a log that leaves its
/// primary as it is, which is the state a replay stopped after writing it
/// leaves for the next run.
#[test]
fn record_3_matches_its_mirror_after_a_replay_is_cut_and_run_again() {
    let judged = sweep(Some(3));
    assert!(judged >= 3, "only {judged} captures name record 3");
}

fn sweep(only: Option<u64>) -> usize {
    let mut judged = 0usize;
    let mut bad = Vec::new();
    for entry in std::fs::read_dir("test-disks").unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let Some(name) = file
            .strip_suffix(".img.gz")
            .filter(|n| n.starts_with("windows-interrupted-") && !n.ends_with(".recovered"))
        else {
            continue;
        };
        let base = CutMem {
            bytes: image(name),
            writes: 0,
            stop_after: None,
        };

        // The mirrored records this log changes, and what an uninterrupted
        // replay does.
        let mut probe = base.clone();
        let params = mft_io::read_boot_params_io(&mut probe).unwrap();
        let (log_at, log_len) = fs_ntfs::read::nonresident_contiguous_disk_range(
            &mut probe,
            2,
            fs_ntfs::attr_io::AttrType::Data,
            None,
        )
        .unwrap();
        let log = probe.bytes[log_at as usize..(log_at + log_len) as usize].to_vec();
        let Ok(plan) = fs_ntfs::logfile_replay::plan(&log, &params, &mut |at, buf| {
            buf.copy_from_slice(&probe.bytes[at as usize..at as usize + buf.len()]);
            Ok(())
        }) else {
            continue;
        };
        let bound = mft_io::mirror_records_bound(&params);
        let mirrored: Vec<u64> = plan
            .mft_records
            .iter()
            .map(|&(n, _)| n)
            .chain(plan.mirror_records.iter().copied())
            .filter(|&n| n < bound && only.is_none_or(|o| o == n))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if mirrored.is_empty() {
            continue;
        }
        let mut whole = base.clone();
        if fsck::fsck_io(&mut whole, None).is_err() {
            continue;
        }
        judged += 1;
        let total = whole.writes;
        assert!(
            mirror_differs(&mut whole, &mirrored).is_empty(),
            "{name}: an uninterrupted replay leaves a mirror that differs"
        );

        for stop in 0..total {
            let mut cut = base.clone();
            cut.stop_after = Some(stop);
            let _ = fsck::fsck_io(&mut cut, None);
            cut.stop_after = None;
            if fsck::fsck_io(&mut cut, None).is_err() {
                continue;
            }
            let differing = mirror_differs(&mut cut, &mirrored);
            if !differing.is_empty() {
                bad.push(format!(
                    "{name}: cut after write {stop} of {total}: records {differing:?} differ from $MFTMirr"
                ));
            }
        }
    }
    eprintln!("captures whose log names a mirrored record: {judged}");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    judged
}
