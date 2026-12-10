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

use crate::common::ScratchVolume;
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck;
use fs_ntfs::mft_io;
use std::process::{Command, Stdio};

struct CutMem {
    /// The volume on disk; `common::ScratchVolume` copies and reads it a
    /// region at a time, so a 127 MiB capture is never in memory.
    disk: ScratchVolume,
    writes: usize,
    stop_after: Option<usize>,
    /// Bytes whose reads fail, and whether their writes fail too.
    broken: Option<(std::ops::Range<u64>, bool)>,
}

impl Clone for CutMem {
    fn clone(&self) -> Self {
        CutMem {
            disk: ScratchVolume::copy_of("replay-mirror-cut", self.disk.path()),
            writes: self.writes,
            stop_after: self.stop_after,
            broken: self.broken.clone(),
        }
    }
}

impl CutMem {
    fn broken_at(&self, offset: u64, len: usize, writing: bool) -> bool {
        self.broken.as_ref().is_some_and(|(range, writes)| {
            (!writing || *writes) && offset < range.end && range.start < offset + len as u64
        })
    }
}

impl BlockIo for CutMem {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        if self.broken_at(offset, buf.len(), false) {
            return Err("a bad sector".into());
        }
        self.disk
            .read_into(offset, buf)
            .map_err(|error| error.to_string())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        if self.stop_after.is_some_and(|n| self.writes >= n) {
            return Err("the power was cut".into());
        }
        if self.broken_at(offset, buf.len(), true) {
            return Err("a bad sector".into());
        }
        self.writes += 1;
        self.disk
            .write_from(offset, buf)
            .map_err(|error| error.to_string())
    }
    fn size(&self) -> u64 {
        self.disk.len()
    }
}

fn image(name: &str) -> ScratchVolume {
    let mut child = Command::new("gzip")
        .args(["-dc", &format!("test-disks/{name}.img.gz")])
        .stdout(Stdio::piped())
        .spawn()
        .expect("run gzip");
    let stdout = child.stdout.take().expect("gzip stdout");
    let disk = ScratchVolume::from_reader(name, stdout);
    assert!(
        child.wait().expect("gzip status").success(),
        "decompress {name}"
    );
    disk
}

/// The primary copy of record `n` and its copy in `$MFTMirr`, as stored.
fn copies(io: &mut CutMem, n: u64) -> (Vec<u8>, Vec<u8>) {
    let params = mft_io::read_boot_params_io(io).expect("boot parameters");
    let size = params.file_record_size as usize;
    let mirror_at = params.mft_mirror_offset().expect("mirror offset");
    let at = mft_io::mft_record_offset_io(io, &params, n).expect("record offset");
    let (mut primary, mut mirror) = (vec![0u8; size], vec![0u8; size]);
    io.read_exact_at(at, &mut primary).expect("read the record");
    io.read_exact_at(mirror_at + n * size as u64, &mut mirror)
        .expect("read the mirror copy");
    (primary, mirror)
}

#[test]
fn a_replay_cut_after_a_mirrored_record_still_mirrors_it_when_run_again() {
    let judged = sweep(None);
    assert!(
        judged > 0,
        "no capture has a replay that changes a mirror copy: nothing was judged"
    );
}

/// Record 3, `$Volume`, alone: the record whose mirror a stale dirty bit or
/// version would be restored from. `windows-interrupted-freed` is the capture whose
/// replay changes it.
#[test]
fn record_3_matches_its_mirror_after_a_replay_is_cut_and_run_again() {
    let judged = sweep(Some(3));
    assert!(
        judged > 0,
        "no capture has a replay that changes record 3's mirror copy: nothing was judged"
    );
}

/// For each capture whose uninterrupted replay changes the mirror copy of a record
/// (the oracle is that run, not the plan's own lists), the replay is cut after
/// every write and run again: every such record and its mirror must then be what
/// the uninterrupted run leaves. Returns how many captures were judged.
fn sweep(only: Option<u64>) -> usize {
    let mut judged = 0usize;
    let mut bad = Vec::new();
    for entry in std::fs::read_dir("test-disks").expect("test-disks") {
        let file = entry
            .expect("directory entry")
            .file_name()
            .into_string()
            .expect("utf-8 name");
        let Some(name) = file
            .strip_suffix(".img.gz")
            .filter(|n| n.starts_with("windows-interrupted-") && !n.ends_with(".recovered"))
        else {
            continue;
        };
        let base = CutMem {
            disk: image(name),
            writes: 0,
            stop_after: None,
            broken: None,
        };
        let mut whole = base.clone();
        if fsck::fsck_io(&mut whole, None).is_err() {
            continue;
        }
        let bound = mft_io::mirror_records_bound(
            &mft_io::read_boot_params_io(&mut whole).expect("boot parameters"),
        );
        let mut before = base.clone();
        let changed: Vec<u64> = (0..bound)
            .filter(|&n| only.is_none_or(|o| o == n))
            .filter(|&n| copies(&mut before, n).1 != copies(&mut whole, n).1)
            .collect();
        if changed.is_empty() {
            continue;
        }
        judged += 1;
        let total = whole.writes;
        for &n in &changed {
            let (primary, mirror) = copies(&mut whole, n);
            assert_eq!(
                primary, mirror,
                "{name}: an uninterrupted replay leaves record {n} and its mirror different"
            );
        }
        for stop in 0..total {
            let mut cut = base.clone();
            cut.stop_after = Some(stop);
            let _ = fsck::fsck_io(&mut cut, None);
            cut.stop_after = None;
            if let Err(e) = fsck::fsck_io(&mut cut, None) {
                bad.push(format!(
                    "{name}: cut after write {stop} of {total}: the second run refused: {e}"
                ));
                continue;
            }
            for &n in &changed {
                if copies(&mut cut, n) != copies(&mut whole, n) {
                    bad.push(format!(
                        "{name}: cut after write {stop} of {total}: record {n} or its mirror is not what an uninterrupted replay leaves"
                    ));
                }
            }
        }
    }
    eprintln!("captures judged: {judged}");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    judged
}

/// A mirror copy the replay cannot read counts as stale and is written. One it
/// can neither read nor write is left as it is, and the replay still finishes,
/// as every replay did before it made these copies: only a record this replay
/// changes needs its mirror copy written, as it always has.
#[test]
fn a_replay_finishes_when_the_mirror_cannot_be_read_or_written() {
    let (mut unreadable, mut unusable) = (0usize, 0usize);
    for name in captures() {
        let base = CutMem {
            disk: image(&name),
            writes: 0,
            stop_after: None,
            broken: None,
        };
        let mut whole = base.clone();
        if fsck::replay_logfile_io(&mut whole).is_err() {
            continue;
        }
        let params = mft_io::read_boot_params_io(&mut whole).expect("boot parameters");
        let bound = mft_io::mirror_records_bound(&params);
        let mirror_at = params.mft_mirror_offset().expect("mirror offset");
        let mirror = mirror_at..mirror_at + bound * params.file_record_size;
        let mut before = base.clone();
        let mirror_changes =
            (0..bound).any(|n| copies(&mut before, n).1 != copies(&mut whole, n).1);

        let mut cut = base.clone();
        cut.broken = Some((mirror.clone(), false));
        if let Err(e) = fsck::replay_logfile_io(&mut cut) {
            panic!("{name}: a replay whose mirror cannot be read refused: {e}");
        }
        cut.broken = None;
        for n in 0..bound {
            assert!(
                copies(&mut cut, n) == copies(&mut whole, n),
                "{name}: with the mirror unreadable, record {n} or its mirror is not what a \
                 replay that could read it leaves"
            );
        }
        unreadable += 1;

        if !mirror_changes {
            let mut cut = base.clone();
            cut.broken = Some((mirror, true));
            if let Err(e) = fsck::replay_logfile_io(&mut cut) {
                panic!("{name}: a replay whose mirror cannot be read or written refused: {e}");
            }
            unusable += 1;
        }
    }
    eprintln!("unreadable mirror: {unreadable} captures; unreadable and unwritable: {unusable}");
    assert!(unreadable > 0 && unusable > 0, "nothing was judged");
}

/// Every Windows-interrupted capture, by name.
fn captures() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("test-disks")
        .expect("test-disks")
        .filter_map(|entry| {
            let file = entry.ok()?.file_name().into_string().ok()?;
            let name = file.strip_suffix(".img.gz")?;
            (name.starts_with("windows-interrupted-") && !name.ends_with(".recovered"))
                .then(|| name.to_string())
        })
        .collect();
    names.sort();
    names
}
