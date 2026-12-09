//! A volume whose `$LogFile` replay was cut, and that `fsck` or a mount which
//! replays the log then opens: the replay is planned first, and Windows'
//! hibernation is looked for on the volume as it is and as the replay leaves
//! it, before anything is written (#137).
//!
//! A root folder block the cut lost used to stop both: `hiberfil.sys` could
//! not be looked up, though the log held the block.
//!
//! Some images are Windows' own capture with one thing added that no capture
//! holds: `hiberfil.sys`, in a root folder block or in a log record added at
//! the log's end. Nothing here was run on Windows.

use crate::common;
use crate::common::ScratchVolume;
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck;
use std::collections::BTreeSet;
use std::process::{Command, Stdio};

const BLOCK: usize = 4096;

/// A disk in memory that lists its writes.
#[derive(Clone)]
struct Disk {
    /// The volume on disk; a clone copies it, as cloning the block map did.
    image: ScratchVolume,
    /// The blocks either written or non-zero in the capture, so a comparison
    /// walks what either side holds.
    written: BTreeSet<u64>,
    size: u64,
    writes: Vec<(u64, Vec<u8>)>,
    /// How many writes had been made at each sync.
    syncs: Vec<usize>,
    /// The power goes half way through a write that starts here.
    cut_at: Option<u64>,
    /// How many reads were of one byte.
    byte_reads: usize,
}

impl Disk {
    fn unpack(name: &str) -> Self {
        let mut gzip = Command::new("gzip")
            .args(["-dc", &format!("test-disks/{name}.img.gz")])
            .stdout(Stdio::piped())
            .spawn()
            .expect("run gzip");
        let image = ScratchVolume::from_reader(
            "replay-hibernation-order",
            gzip.stdout.take().expect("gzip's output"),
        );
        assert!(gzip.wait().expect("gzip").success(), "decompress {name}");
        let size = image.len();
        let written = (0..size)
            .step_by(BLOCK)
            .filter(|&at| {
                let len = (size - at).min(BLOCK as u64) as usize;
                image.read(at, len).iter().any(|&b| b != 0)
            })
            .collect();
        Self {
            image,
            written,
            size,
            writes: Vec::new(),
            syncs: Vec::new(),
            cut_at: None,
            byte_reads: 0,
        }
    }
    /// Records every block `buf` touches at `offset`.
    fn track(&mut self, offset: u64, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        let block = BLOCK as u64;
        let mut at = offset - offset % block;
        let end = offset + buf.len() as u64;
        while at < end {
            self.written.insert(at);
            at += block;
        }
    }
    fn put(&mut self, offset: u64, buf: &[u8]) {
        self.image.write(offset, buf);
        self.track(offset, buf);
    }
    /// The block at `at`, zeros past the volume's end.
    fn block(&self, at: u64) -> Vec<u8> {
        let mut out = vec![0; BLOCK];
        if at < self.size {
            let len = (self.size - at).min(BLOCK as u64) as usize;
            out[..len].copy_from_slice(&self.image.read(at, len));
        }
        out
    }
}

impl BlockIo for Disk {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.byte_reads += usize::from(buf.len() == 1);
        let within = (offset + buf.len() as u64).min(self.size);
        let len = within.saturating_sub(offset) as usize;
        if len > 0 {
            buf[..len].copy_from_slice(&self.image.read(offset, len));
        }
        buf[len..].fill(0);
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        if self.cut_at == Some(offset) {
            let half = &buf[..buf.len() / 2];
            self.put(offset, half);
            return Err("the power went".into());
        }
        self.put(offset, buf);
        self.writes.push((offset, buf.to_vec()));
        Ok(())
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn sync(&mut self) -> Result<(), String> {
        self.syncs.push(self.writes.len());
        Ok(())
    }
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn u16_at(b: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

/// Every state a power cut can leave: each write landed or not, in any order
/// within what one flush covers, and everything before that flush landed.
/// Not every subset: each prefix, each write alone, and all but each one.
fn cuts(disk: &Disk) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut from = 0;
    for &to in disk.syncs.iter().chain([&disk.writes.len()]) {
        let base: Vec<usize> = (0..from).collect();
        let group: Vec<usize> = (from..to).collect();
        for &one in &group {
            let keep = |f: &dyn Fn(usize) -> bool| -> Vec<usize> {
                base.iter()
                    .copied()
                    .chain(group.iter().copied().filter(|&i| f(i)))
                    .collect()
            };
            out.push(keep(&|i| i <= one));
            out.push(keep(&|i| i == one));
            out.push(keep(&|i| i != one));
            out.push(keep(&|i| i >= one));
        }
        from = to;
    }
    out.sort();
    out.dedup();
    out
}

/// Where the log starts and ends, from a finished replay's writes.
fn log_range(whole: &Disk) -> (u64, u64) {
    let (at, page) = whole
        .writes
        .iter()
        .find(|(_, b)| b.starts_with(b"RSTR"))
        .expect("the replay wrote a restart page");
    let area = u16::from_le_bytes([page[0x18], page[0x19]]) as usize;
    let log = at - at % (2 * BLOCK as u64);
    (log, log + u64_at(page, area + 0x18))
}

/// A block without its update sequence numbers: a retry that writes a record
/// again counts one more. The bytes they stand in for are still compared.
fn without_sequence_numbers(block: &[u8]) -> Vec<u8> {
    let mut out = block.to_vec();
    for at in (0..BLOCK).step_by(512) {
        let magic = &block[at..at + 4];
        if magic != b"FILE" && magic != b"INDX" {
            continue;
        }
        let array = u16::from_le_bytes([block[at + 4], block[at + 5]]) as usize;
        let sectors = u16::from_le_bytes([block[at + 6], block[at + 7]]) as usize - 1;
        out[at + array..at + array + 2].fill(0);
        for end in (1..=sectors).map(|n| at + n * 512) {
            if end <= BLOCK {
                out[end - 2..end].fill(0);
            }
        }
    }
    out
}

/// The blocks that differ outside the log.
fn differ_outside(a: &Disk, b: &Disk, log: (u64, u64)) -> Vec<u64> {
    let mut all: Vec<u64> = a.written.iter().chain(&b.written).copied().collect();
    all.sort_unstable();
    all.dedup();
    all.retain(|at| {
        !(log.0..log.1).contains(at)
            && without_sequence_numbers(&a.block(*at)) != without_sequence_numbers(&b.block(*at))
    });
    all
}

/// The root folder block the capture's replay makes, which holds `d030` to
/// `d063` and `System Volume Information`: `hiberfil.sys` sorts into it.
const LOST: u64 = 0x8c_0000;
/// The log, and the tail copy that holds its last record.
const LOG: u64 = 0x284_e000;
const LAST_PAGE: u64 = LOG + 0x1_3000;
/// Windows' record adding `d063` to that block.
const ADDS_D063: u64 = LOG + 0x7_a000;
const ADDS_D063_AT: usize = 0xb68;

impl Disk {
    fn read(&mut self, at: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.read_exact_at(at, &mut out).unwrap();
        out
    }
    /// A block or record of the disk with its update sequence undone.
    fn fixed(&mut self, at: u64, len: usize) -> Vec<u8> {
        let mut b = self.read(at, len);
        let array = u16_at(&b, 4);
        for n in 1..u16_at(&b, 6) {
            let bytes = [b[array + 2 * n], b[array + 2 * n + 1]];
            b[n * 512 - 2..n * 512].copy_from_slice(&bytes);
        }
        b
    }
    /// Writes it back, as [`Disk::put`] does, with its update sequence done.
    fn put_fixed(&mut self, at: u64, mut b: Vec<u8>) {
        let array = u16_at(&b, 4);
        for n in 1..u16_at(&b, 6) {
            let (number, bytes) = ([b[array], b[array + 1]], [b[n * 512 - 2], b[n * 512 - 1]]);
            b[array + 2 * n..array + 2 * n + 2].copy_from_slice(&bytes);
            b[n * 512 - 2..n * 512].copy_from_slice(&number);
        }
        self.put(at, &b);
    }
}

/// The capture, and what its whole replay wrote.
struct Capture {
    before: Disk,
    whole: Disk,
    log: (u64, u64),
}

impl Capture {
    fn new() -> Self {
        let before = Disk::unpack("windows-interrupted-1");
        let mut whole = before.clone();
        fsck::replay_logfile_io(&mut whole).expect("replay");
        let log = log_range(&whole);
        assert_eq!(log.0, LOG);
        Capture { before, whole, log }
    }
    /// The metadata the replay writes, all of it landed but for the root
    /// folder block, when `lost`. The log still holds its work.
    fn metadata_landed(&self, lost: bool) -> Disk {
        let mut disk = self.before.clone();
        for (at, bytes) in &self.whole.writes[..self.whole.syncs[0]] {
            if !(lost && *at == LOST) {
                disk.put(*at, bytes);
            }
        }
        disk
    }
}

/// A file of the capture, to be found as `hiberfil.sys`: its MFT reference
/// and where its data starts on disk.
struct Target {
    reference: u64,
    data: Option<u64>,
}

/// The file of that name, from the replayed volume's MFT records.
fn target(whole: &Disk, name: &str) -> Target {
    let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut disk = whole.clone();
    for (at, bytes) in whole.writes.iter().filter(|(_, b)| b.starts_with(b"FILE")) {
        if !bytes.windows(utf16.len()).any(|w| w == utf16) {
            continue;
        }
        let record = disk.fixed(*at, 1024);
        if u16_at(&record, 0x16) != 1 {
            continue; // a folder that holds the name, or a record not in use
        }
        let number = u32::from_le_bytes(record[0x2c..0x30].try_into().unwrap());
        let reference = u64::from(number) | (u16_at(&record, 0x10) as u64) << 48;
        let mut attr = u16_at(&record, 0x14);
        while record[attr] != 0x80 {
            attr += u16_at(&record, attr + 4);
        }
        let data = (record[attr + 8] != 0).then(|| {
            let run = attr + u16_at(&record, attr + 0x20);
            let (len, off) = (record[run] as usize & 15, record[run] as usize >> 4);
            let lcn = (0..off).fold(0u64, |v, i| {
                v | u64::from(record[run + 1 + len + i]) << (8 * i)
            });
            lcn * BLOCK as u64
        });
        return Target { reference, data };
    }
    panic!("no MFT record of the replay holds {name}");
}

/// An index entry naming `target` `hiberfil.sys`.
fn entry(target: &Target, like: &[u8]) -> Vec<u8> {
    let mut e = vec![0u8; 0x70];
    e[..0x10 + 0x42].copy_from_slice(&like[..0x10 + 0x42]);
    e[..8].copy_from_slice(&target.reference.to_le_bytes());
    e[8..10].copy_from_slice(&0x70u16.to_le_bytes());
    e[10..12].copy_from_slice(&0x5au16.to_le_bytes());
    e[0x10 + 0x40] = 12;
    for (i, unit) in "hiberfil.sys".encode_utf16().enumerate() {
        e[0x52 + 2 * i..0x54 + 2 * i].copy_from_slice(&unit.to_le_bytes());
    }
    e
}

/// The offset in the replayed root folder block of the entry after `d063`.
fn after_d063(block: &[u8]) -> usize {
    let d063: Vec<u8> = "d063".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut at = 0x18 + u16_at(block, 0x18);
    loop {
        let len = u16_at(block, at + 8);
        assert_eq!(block[at + 12] & 2, 0, "d063 is in the block");
        if block[at + 0x52..at + 0x52 + 8] == d063 && block[at + 0x50] == 4 {
            return at + len;
        }
        at += len;
    }
}

/// `hiberfil.sys` in the root folder block that is on `disk`, as a replay of
/// the log does not leave it: the block's LSN is older than the log's.
fn add_on_disk(disk: &mut Disk, target: &Target) {
    let mut block = disk.fixed(LOST, BLOCK);
    let at = after_d063(&block);
    let e = entry(target, &block[at - u16_at(&block, 0x18 + 0x18).max(0x60)..]);
    let used = 0x18 + u32::from_le_bytes(block[0x1c..0x20].try_into().unwrap()) as usize;
    block.copy_within(at..used, at + e.len());
    block[at..at + e.len()].copy_from_slice(&e);
    block[0x1c..0x20].copy_from_slice(&((used + e.len() - 0x18) as u32).to_le_bytes());
    block[8..16].fill(0);
    disk.put_fixed(LOST, block);
}

/// `hiberfil.sys` added by two records at the log's end: one like Windows'
/// for `d063`, and one that ends its transaction.
fn add_in_log(disk: &mut Disk, whole: &Disk, target: &Target) {
    let mut replayed = whole.clone();
    let block = replayed.fixed(LOST, BLOCK);
    let at = after_d063(&block);
    let like = disk.fixed(ADDS_D063, BLOCK)[ADDS_D063_AT..].to_vec();
    assert_eq!(u16_at(&like, 0x30), 0x0e, "AddIndexEntryAllocation");
    let mut page = disk.fixed(LAST_PAGE, BLOCK);
    let last = u64_at(&page, 0x20);
    let last_at = u16_at(&page, 0x18) - 0x58;
    assert_eq!(u64_at(&page, last_at), last, "the log's last record");
    let forget = page[last_at..last_at + 0x58].to_vec();
    let lsn_at = |at: usize| last + (at - last_at) as u64 / 8;

    let (add_at, forget_at) = (last_at + 0x58, last_at + 0x58 + 0x30 + 0x98);
    let mut add = like[..0x58].to_vec();
    add.extend(entry(target, &like[0x58..]));
    add[..8].copy_from_slice(&lsn_at(add_at).to_le_bytes());
    add[8..0x18].fill(0);
    add[0x18..0x1c].copy_from_slice(&0x98u32.to_le_bytes());
    add[0x24..0x28].copy_from_slice(&forget[0x24..0x28]);
    add[0x32..0x34].fill(0); // nothing to undo
    add[0x36..0x38].copy_from_slice(&0x70u16.to_le_bytes());
    add[0x38..0x3a].copy_from_slice(&0x98u16.to_le_bytes());
    add[0x42..0x44].copy_from_slice(&(at as u16).to_le_bytes());
    let mut end = forget;
    end[..8].copy_from_slice(&lsn_at(forget_at).to_le_bytes());
    end[8..16].copy_from_slice(&lsn_at(add_at).to_le_bytes());
    page[add_at..add_at + add.len()].copy_from_slice(&add);
    page[forget_at..forget_at + end.len()].copy_from_slice(&end);
    for field in [0x08, 0x20] {
        page[field..field + 8].copy_from_slice(&lsn_at(forget_at).to_le_bytes());
    }
    page[0x18..0x1a].copy_from_slice(&((forget_at + 0x58) as u16).to_le_bytes());
    disk.put_fixed(LAST_PAGE, page);
}

/// The two that replay a log they are asked to open.
type Open = fn(&mut Disk) -> Result<(), String>;
const OPENS: [(&str, Open); 2] = [
    ("fsck", |d| {
        fsck::fsck_io(d, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }),
    ("the mount that replays", |d| {
        fsck::prepare_rw_mount_replaying_io(d)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }),
];

/// Both refuse, saying `why`, and leave the volume byte for byte.
fn refused(case: &str, disk: &Disk, why: &[&str]) {
    for (how, open) in OPENS {
        let mut tried = disk.clone();
        let Err(e) = open(&mut tried) else {
            panic!("{case}: {how} wrote to the volume");
        };
        for part in why {
            assert!(e.contains(part), "{case}: {how}: {part:?} is not in: {e}");
        }
        assert!(tried.writes.is_empty(), "{case}: {how} refused and wrote");
        assert!(
            tried.image.same_as(&disk.image),
            "{case}: {how} changed a byte"
        );
    }
}

/// Both open it and leave the volume the whole replay left.
fn replayed(case: &str, capture: &Capture, disk: &Disk) {
    for (how, open) in OPENS {
        let mut tried = disk.clone();
        open(&mut tried).unwrap_or_else(|e| panic!("{case}: {how}: {e}"));
        let differ = differ_outside(&tried, &capture.whole, capture.log);
        assert!(differ.is_empty(), "{case}: {how}: blocks {differ:x?}");
    }
}

fn sees_hibernation(disk: &Disk) -> Option<bool> {
    fsck::hibernation_io(&mut disk.clone())
        .ok()
        .map(|w| w.is_some())
}

#[test]
fn a_cut_that_lost_a_root_folder_block_is_replayed() {
    let capture = Capture::new();
    let mut unreadable = 0;
    for kept in cuts(&capture.whole) {
        if kept.len() >= capture.whole.syncs[0] || kept.last() < Some(&6) {
            continue;
        }
        let mut cut = capture.before.clone();
        for &i in &kept {
            cut.put(capture.whole.writes[i].0, &capture.whole.writes[i].1);
        }
        let looked = fs_ntfs::read::resolve_path(&mut cut.clone(), "/hiberfil.sys");
        let kind = looked.expect_err("there is no hiberfil.sys").kind();
        if kind != fs_ntfs::error::Kind::NotFound {
            unreadable += 1;
            replayed(&format!("cut {unreadable}"), &capture, &cut);
        }
    }
    assert!(
        unreadable >= 6,
        "{unreadable} cuts leave the root folder unreadable"
    );
}

/// The headers that mean hibernated, as `hibernated_volume.rs` has them: the
/// file to find as `hiberfil.sys`, and what its data begins with.
const HIBERNATED: [(&str, &str, &[u8]); 3] = [
    ("hibr", "f0000064.bin", b"hibr"),
    ("HIBR", "f0000064.bin", b"HIBR"),
    ("too short", "f0000131.bin", b""),
];

fn with_header(disk: &mut Disk, target: &Target, header: &[u8]) {
    if !header.is_empty() {
        disk.put(target.data.expect("data in clusters"), header);
    }
}

/// Whether the volume reads as hibernated once its log is replayed, which the
/// header of zeros put there for the replay lets it be. `None` for a file too
/// short to hold one.
fn replayed_unhibernated(disk: &Disk, target: &Target, header: &[u8]) -> Option<bool> {
    if header.is_empty() {
        return None;
    }
    let mut disk = disk.clone();
    with_header(&mut disk, target, &[0; 4096]);
    fsck::replay_logfile_io(&mut disk).expect("the log can be replayed");
    with_header(&mut disk, target, header);
    sees_hibernation(&disk)
}

#[test]
fn hibernation_only_the_replay_shows_is_refused() {
    let capture = Capture::new();
    for (what, file, header) in HIBERNATED {
        let target = target(&capture.whole, file);
        for lost in [None, Some(true), Some(false)] {
            let mut disk = match lost {
                None => capture.before.clone(),
                Some(lost) => capture.metadata_landed(lost),
            };
            with_header(&mut disk, &target, header);
            add_in_log(&mut disk, &capture.whole, &target);
            assert_eq!(sees_hibernation(&disk), Some(false), "{what}: on disk");
            let after = replayed_unhibernated(&disk, &target, header);
            assert!(after.is_none_or(|seen| seen), "{what}: replayed");
            refused(&format!("{what}, {lost:?}"), &disk, &["hibernated on this"]);
        }
    }
}

#[test]
fn a_hiberfil_only_the_replay_shows_that_is_not_hibernated_is_replayed() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    for lost in [true, false] {
        let mut disk = capture.metadata_landed(lost);
        with_header(&mut disk, &target, &[0; 4096]);
        add_in_log(&mut disk, &capture.whole, &target);
        for (how, open) in OPENS {
            open(&mut disk.clone()).unwrap_or_else(|e| panic!("lost {lost}: {how}: {e}"));
        }
    }
}

#[test]
fn hibernation_only_the_disk_shows_is_refused() {
    let capture = Capture::new();
    for (what, file, header) in HIBERNATED {
        let target = target(&capture.whole, file);
        let mut disk = capture.metadata_landed(false);
        with_header(&mut disk, &target, header);
        add_on_disk(&mut disk, &target);
        assert_eq!(sees_hibernation(&disk), Some(true), "{what}: on disk");
        let after = replayed_unhibernated(&disk, &target, header);
        assert!(after.is_none_or(|seen| !seen), "{what}: replayed");
        refused(what, &disk, &["hibernated on this"]);
    }
}

/// The root folder cannot be searched and the log is clean. `$MFT`, read
/// whole, shows there is no `hiberfil.sys`; damaged, it does not.
#[test]
fn an_unreadable_root_folder_is_no_refusal_when_mft_shows_no_hiberfil() {
    let capture = Capture::new();
    let mut disk = capture.whole.clone();
    disk.put(LOST, &[0; BLOCK]);
    disk.writes.clear();
    assert_eq!(sees_hibernation(&disk), Some(false));
    for (how, open) in OPENS {
        open(&mut disk.clone()).unwrap_or_else(|e| panic!("{how}: {e}"));
    }
    // $MFT's bitmap is read once, not a byte for each record.
    let mut counted = disk.clone();
    counted.byte_reads = 0;
    fsck::hibernation_io(&mut counted).unwrap();
    assert_eq!(counted.byte_reads, 0);
    let mut damaged = disk.clone();
    damage_a_record(&capture, &mut damaged);
    refused(
        "a damaged record",
        &damaged,
        &["may be hibernated", "the root folder is damaged", "copy"],
    );
    // Torn, not marked: its update sequence does not fit.
    let mut torn = disk.clone();
    let at = record_at(&mut torn, 5) + 510;
    torn.put(at, &[0xEE, 0xEE]);
    refused("the root's own record torn", &torn, &["may be hibernated"]);
    // An attribute that runs on past its record, in a record that is in use.
    let target = target(&capture.whole, "f0000064.bin");
    let mut cut_short = disk.clone();
    let at = record_of(&capture, &mut cut_short, &target);
    let mut record = cut_short.fixed(at, 1024);
    let first = u16_at(&record, 0x14);
    record[first + 4..first + 8].copy_from_slice(&0x7000u32.to_le_bytes());
    cut_short.put_fixed(at, record);
    refused(
        "a record that does not parse",
        &cut_short,
        &["may be hibernated"],
    );
    // Named in $MFT: not absent, whatever its header.
    for header in [&b"hibr"[..], b"wake"] {
        let mut named = disk.clone();
        with_header(&mut named, &target, header);
        name_record(&capture, &mut named, &target);
        assert_ne!(sees_hibernation(&named), Some(false));
        refused("named in $MFT", &named, &["hibernated"]);
    }
}

/// What counts in `$MFT` as a `hiberfil.sys` in the root: a name in any record
/// in use, an extension record's too; not a free record's, nor a name in
/// another folder.
#[test]
fn only_a_name_in_use_in_the_root_keeps_mft_from_showing_there_is_none() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    let mut lost = capture.whole.clone();
    lost.put(LOST, &[0; BLOCK]);
    let mut named = capture.whole.clone();
    name_record(&capture, &mut named, &target);
    let from = record_of(&capture, &mut named, &target);
    let record = named.fixed(from, 1024);
    // A record slot $MFT has that neither its bitmap nor its flag has in use.
    let bitmap = fs_ntfs::mft_bitmap::locate_io(&mut lost).unwrap();
    let free = fs_ntfs::mft_bitmap::find_free_record_io(&mut lost, &bitmap, 24)
        .unwrap()
        .expect("a free record");
    let slot = record_at(&mut lost, free);
    assert_eq!(sees_hibernation(&lost), Some(false));
    for (case, in_use, base, folder, proven) in [
        ("an extension record", 1u16, target.reference, 5u64, false),
        ("a base record", 1, 0, 5, false),
        ("a free record", 0, 0, 5, true),
        ("another folder", 1, 0, 25, true),
        (
            "a folder numbered 5 in its low bytes only",
            1,
            0,
            5 | 1 << 40,
            true,
        ),
    ] {
        let mut disk = lost.clone();
        let mut record = record.clone();
        record[0x16..0x18].copy_from_slice(&in_use.to_le_bytes());
        record[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        record[0x2c..0x30].copy_from_slice(&(free as u32).to_le_bytes());
        let mut attr = u16_at(&record, 0x14);
        while record[attr] != 0x30 {
            attr += u16_at(&record, attr + 4);
        }
        let name = attr + u16_at(&record, attr + 0x14);
        record[name..name + 8].copy_from_slice(&(folder | 5 << 48).to_le_bytes());
        disk.put_fixed(slot, record);
        let seen = sees_hibernation(&disk);
        assert_eq!(seen == Some(false), proven, "{case}: {seen:?}");
    }
}

#[test]
fn an_unreadable_root_folder_with_a_log_that_cannot_be_replayed_is_refused() {
    let capture = Capture::new();
    let mut disk = capture.metadata_landed(true);
    disk.put(ADDS_D063 + 0x800, &[0xA5; 64]);
    disk.put(ADDS_D063 + 0x9fe, &[0xA5; 2]);
    refused("a torn log page", &disk, &["replayed in full"]);
    damage_a_record(&capture, &mut disk);
    refused(
        "a torn log page and a damaged record",
        &disk,
        &["may be hibernated", "replayed in full"],
    );
}

/// The log can be replayed, and what it leaves names a `hiberfil.sys` whose
/// header cannot be read.
#[test]
fn a_planned_replay_whose_hiberfil_cannot_be_read_is_refused() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    let mut disk = capture.metadata_landed(true);
    let at = record_of(&capture, &mut disk, &target);
    let mut record = disk.fixed(at, 1024);
    let data = data_attribute(&record);
    record[data + 12..data + 14].copy_from_slice(&0x4000u16.to_le_bytes());
    disk.put_fixed(at, record);
    add_in_log(&mut disk, &capture.whole, &target);
    refused(
        "encrypted hiberfil.sys in the log",
        &disk,
        &["may be hibernated", "its data is encrypted"],
    );
}

/// Where the replay wrote the file's MFT record.
fn record_of(capture: &Capture, disk: &mut Disk, target: &Target) -> u64 {
    let number = target.reference & 0xffff_ffff_ffff;
    let mut files = capture.whole.writes.iter();
    let found = files.find(|(at, b)| {
        b.starts_with(b"FILE") && u64_at(&disk.fixed(*at, 1024), 0x2c) & 0xffff_ffff == number
    });
    found.expect("the file's record").0
}

/// A mount that does not replay refuses a log that holds work, as it did.
#[test]
fn a_mount_that_does_not_replay_still_refuses() {
    let capture = Capture::new();
    for lost in [true, false] {
        let disk = capture.metadata_landed(lost);
        let mut tried = disk.clone();
        fsck::prepare_rw_mount_io(&mut tried).expect_err("a log holding work");
        assert!(tried.writes.is_empty() && tried.image.same_as(&disk.image));
    }
}

/// The command-line `fsck.ntfs -y`, over the same volumes in a file.
#[cfg(feature = "cli")]
#[test]
fn the_command_line_fsck_refuses_a_hibernated_volume_and_replays_a_cut_one() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    let mut on_disk = capture.metadata_landed(false);
    with_header(&mut on_disk, &target, b"hibr");
    add_on_disk(&mut on_disk, &target);
    let mut in_log = capture.metadata_landed(true);
    with_header(&mut in_log, &target, b"hibr");
    add_in_log(&mut in_log, &capture.whole, &target);
    for (case, disk, writes) in [
        ("hibernated on disk", on_disk, false),
        ("hibernated in the log", in_log, false),
        ("cut", capture.metadata_landed(true), true),
    ] {
        let (img, before) = to_file(&disk);
        let out = Command::new(env!("CARGO_BIN_EXE_rust-fs-ntfs"))
            .args(["fsck", "-y", &img])
            .output()
            .expect("run fsck");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        let after = common::image_digest(&img).unwrap();
        std::fs::remove_file(&img).unwrap();
        // Said before a replay, whatever comes of it: the case it cannot see.
        let notice = String::from_utf8_lossy(&out.stderr).contains("on another drive");
        assert!(notice, "{case}: the notice: {said}");
        if writes {
            assert!(
                after != before && out.status.code() == Some(1),
                "{case}: {said}"
            );
        } else {
            assert!(after == before, "{case}: fsck -y wrote: {said}");
            assert!(said.contains("hibernated on this"), "{case}: {said}");
            assert_eq!(out.status.code(), Some(4), "{case}: {said}");
        }
    }
}

/// The replayed volume, its log clean, with `hiberfil.sys` in the root.
fn with_hiberfil(capture: &Capture, header: &[u8]) -> Disk {
    let target = target(&capture.whole, "f0000064.bin");
    let mut disk = capture.whole.clone();
    with_header(&mut disk, &target, header);
    add_on_disk(&mut disk, &target);
    name_record(capture, &mut disk, &target);
    disk.writes.clear();
    disk
}

/// Make the file's own MFT record say it is `hiberfil.sys`, in the root.
fn name_record(capture: &Capture, disk: &mut Disk, target: &Target) {
    let at = record_of(capture, disk, target);
    let mut record = disk.fixed(at, 1024);
    let mut attr = u16_at(&record, 0x14);
    while record[attr] != 0x30 {
        attr += u16_at(&record, attr + 4);
    }
    let name = attr + u16_at(&record, attr + 0x14);
    record[name..name + 8].copy_from_slice(&(5u64 | 5 << 48).to_le_bytes());
    for (i, unit) in "HiberFil.sys".encode_utf16().enumerate() {
        record[name + 0x42 + 2 * i..name + 0x44 + 2 * i].copy_from_slice(&unit.to_le_bytes());
    }
    disk.put_fixed(at, record);
}

/// Damage `$BadClus`'s record, which the replay does not write, so that `$MFT` no longer proves what it does not hold.
fn damage_a_record(capture: &Capture, disk: &mut Disk) {
    let at = record_at(disk, 8);
    assert!(!capture.whole.writes.iter().any(|(w, _)| *w == at));
    disk.put(at, b"BAAD");
}

/// Where record `number` of `$MFT` is, for the records at its start.
fn record_at(disk: &mut Disk, number: u64) -> u64 {
    let boot = disk.read(0, 512);
    u64_at(&boot, 0x30) * BLOCK as u64 + number * 1024
}

/// The offset of an MFT record's unnamed `$DATA`.
fn data_attribute(record: &[u8]) -> usize {
    let mut attr = u16_at(record, 0x14);
    while record[attr] != 0x80 || record[attr + 9] != 0 {
        attr += u16_at(record, attr + 4);
    }
    attr
}

/// A look-up that fails must not read as "there is no hiberfil.sys".
#[test]
fn a_hiberfil_that_cannot_be_looked_up_is_not_an_absent_one() {
    let capture = Capture::new();
    let base = with_hiberfil(&capture, b"hibr");
    assert_eq!(sees_hibernation(&base), Some(true));
    let mut cases: Vec<(&str, Disk)> = Vec::new();

    let mut no_data = base.clone();
    let upcase = record_at(&mut no_data, 10);
    let mut record = no_data.fixed(upcase, 1024);
    let data = data_attribute(&record);
    let run = data + u16_at(&record, data + 0x20);
    let (len, off) = (record[run] as usize & 15, record[run] as usize >> 4);
    let lcn = (0..off).fold(0u64, |v, i| {
        v | u64::from(record[run + 1 + len + i]) << (8 * i)
    });
    record[data] = 0x70; // $VOLUME_INFORMATION: $UpCase has no $DATA
    no_data.put_fixed(upcase, record);
    cases.push(("$UpCase without $DATA", no_data));

    let mut zeroed = base.clone();
    zeroed.put(lcn * BLOCK as u64, &vec![0; 128 << 10]);
    cases.push(("$UpCase zeroed", zeroed));

    for flag in [
        "an entry before it marked the last",
        "the block's entries end before it",
    ] {
        let mut cut = base.clone();
        let mut block = cut.fixed(LOST, BLOCK);
        let hiberfil = after_d063(&block);
        if flag.starts_with("an entry") {
            let first = 0x18 + u16_at(&block, 0x18);
            block[first + 12] |= 2;
        } else {
            block[0x1c..0x20].copy_from_slice(&((hiberfil - 0x18) as u32).to_le_bytes());
        }
        cut.put_fixed(LOST, block);
        cases.push((flag, cut));
    }
    // Out of order: a search by comparison does not reach it.
    let mut order = base.clone();
    let mut block = order.fixed(LOST, BLOCK);
    let hiberfil = after_d063(&block);
    let first = 0x18 + u16_at(&block, 0x18);
    let e = block[hiberfil..hiberfil + 0x70].to_vec();
    block.copy_within(first..hiberfil, first + 0x70);
    block[first..first + 0x70].copy_from_slice(&e);
    order.put_fixed(LOST, block);
    cases.push(("out of order", order));

    for (case, disk) in &cases {
        assert_ne!(
            sees_hibernation(disk),
            Some(false),
            "{case}: not hibernated"
        );
        let mut dirty = disk.clone();
        fsck::set_dirty_io(&mut dirty).expect("set the dirty flag");
        dirty.writes.clear();
        let options = fsck::FsckOptions { clear_dirty: true };
        fsck::fsck_io_with(&mut dirty, options, None).expect_err(case);
        assert!(dirty.writes.is_empty(), "{case}: fsck refused and wrote");
    }
}

/// Only a header of zeros, or one that says Windows woke up, is a volume that
/// is not hibernated.
#[test]
fn only_zeros_and_wake_read_as_not_hibernated() {
    let capture = Capture::new();
    let mut after_zeros = vec![0u8; 4096];
    after_zeros[4095] = 1;
    for (what, header, hibernated) in [
        ("zeros", vec![0u8; 4096], false),
        ("wake", b"wake".to_vec(), false),
        ("WAKE", b"WAKE".to_vec(), false),
        ("hibr", b"hibr".to_vec(), true),
        ("HIBR", b"HIBR".to_vec(), true),
        ("HiBr", b"HiBr".to_vec(), true),
        ("RSTR", b"RSTR".to_vec(), true),
        ("rstr", b"rstr".to_vec(), true),
        ("unknown", b"zzzz".to_vec(), true),
        ("zeros, then not", after_zeros, true),
    ] {
        let disk = with_hiberfil(&capture, &header);
        assert_eq!(sees_hibernation(&disk), Some(hibernated), "{what}");
    }
}

#[test]
fn the_name_is_found_in_any_letter_case() {
    let capture = Capture::new();
    for name in ["HIBERFIL.SYS", "HiberFil.Sys"] {
        let mut disk = with_hiberfil(&capture, b"hibr");
        let mut block = disk.fixed(LOST, BLOCK);
        let at = after_d063(&block);
        for (i, unit) in name.encode_utf16().enumerate() {
            block[at + 0x52 + 2 * i..at + 0x54 + 2 * i].copy_from_slice(&unit.to_le_bytes());
        }
        disk.put_fixed(LOST, block);
        assert_eq!(sees_hibernation(&disk), Some(true), "{name}");
    }
}

/// A `hiberfil.sys` whose header is not plain bytes on disk reads as zeros or
/// not at all, and neither says it is not hibernated.
#[test]
fn a_sparse_compressed_or_encrypted_hiberfil_is_refused() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    for (what, flags, hole) in [
        ("sparse", 0x8000u16, true),
        ("compressed", 0x0001, false),
        ("encrypted", 0x4000, false),
        ("a hole without the flag", 0, true),
        ("flags alone", 0x8000, false),
    ] {
        let mut disk = with_hiberfil(&capture, &[0; 4096]);
        assert_eq!(sees_hibernation(&disk), Some(false));
        let at = record_of(&capture, &mut disk, &target);
        let mut record = disk.fixed(at, 1024);
        let data = data_attribute(&record);
        record[data + 12..data + 14].copy_from_slice(&flags.to_le_bytes());
        if hole {
            let run = data + u16_at(&record, data + 0x20);
            let len = record[run] as usize & 15;
            record[run] &= 15;
            record[run + 1 + len] = 0;
        }
        disk.put_fixed(at, record);
        assert_ne!(sees_hibernation(&disk), Some(false), "{what}");
    }
}

/// A disk's bytes in a file of its own, and the file's digest.
fn to_file(disk: &Disk) -> (String, [u8; 32]) {
    use std::io::{Seek, SeekFrom, Write};
    let img = common::temp_image_path("replay_hibernation_order");
    let mut file = std::fs::File::create(&img).unwrap();
    file.set_len(disk.size).unwrap();
    for &at in &disk.written {
        file.seek(SeekFrom::Start(at)).unwrap();
        file.write_all(&disk.block(at)).unwrap();
    }
    drop(file);
    let digest = common::image_digest(&img).unwrap();
    (img, digest)
}

#[cfg(feature = "plan-file")]
mod saved_plan {
    use super::*;
    use fs_ntfs::block_io::PathIo;
    use fs_ntfs::repair_journal::{
        apply_in_place, apply_in_place_observed, resume_in_place, ApplyObserver, ApplyProgress,
    };
    use fs_ntfs::repair_plan::{
        load_plan, plan_in_place_io, save_plan, PlanUnit, PlannedWrite, SavedPlan,
    };

    fn plan(disk: &Disk) -> SavedPlan {
        let mut disk = disk.clone();
        disk.writes.clear();
        let options = fsck::FsckOptions { clear_dirty: true };
        let plan = plan_in_place_io(&mut disk, options).expect("plan");
        assert!(disk.writes.is_empty() && !plan.units.is_empty());
        load_plan(&save_plan(&plan, &mut disk).expect("save")).expect("load")
    }

    fn journal() -> (String, PathIo) {
        let path = common::temp_image_path("replay_hibernation_journal");
        std::fs::write(&path, b"").unwrap();
        let io = PathIo::open_rw(std::path::Path::new(&path)).unwrap();
        (path, io)
    }

    fn hibernate(disk: &mut Disk, capture: &Capture) {
        let target = target(&capture.whole, "f0000064.bin");
        with_header(disk, &target, b"hibr");
        add_on_disk(disk, &target);
        disk.writes.clear();
    }

    /// Stops after its first unit.
    struct StopAfterOne(u32);
    impl ApplyObserver for StopAfterOne {
        fn progress(&mut self, done: ApplyProgress) {
            self.0 = done.units;
        }
        fn cancel_requested(&mut self) -> bool {
            self.0 >= 1
        }
    }

    #[test]
    fn a_plan_is_not_applied_once_windows_is_hibernated() {
        let capture = Capture::new();
        let plan = plan(&capture.whole);
        let mut disk = capture.whole.clone();
        hibernate(&mut disk, &capture);
        let (path, mut journal) = journal();
        let e = apply_in_place(&plan, [0; 32], &mut disk, &mut journal).expect_err("applied");
        assert!(e.to_string().contains("hibernated on this"), "{e}");
        assert!(disk.writes.is_empty(), "the apply wrote to the volume");
        std::fs::remove_file(path).unwrap();
    }

    /// A copy-repair's target is a new copy, which the plan's source was not
    /// hibernated on. `apply_plan_units` cannot tell one, but refuses a
    /// volume that reads as hibernated.
    #[test]
    fn a_copys_plan_is_not_applied_to_a_hibernated_volume() {
        let capture = Capture::new();
        let plan = plan(&capture.whole);
        let mut disk = capture.whole.clone();
        hibernate(&mut disk, &capture);
        let e = fs_ntfs::repair_plan::apply_plan_units(&plan, &mut disk).expect_err("applied");
        assert!(e.to_string().contains("hibernated on this"), "{e}");
        assert!(disk.writes.is_empty(), "the apply wrote to the volume");
    }

    #[test]
    fn a_plan_is_not_resumed_once_windows_is_hibernated() {
        let capture = Capture::new();
        let plan = plan(&capture.whole);
        let mut disk = capture.whole.clone();
        let (path, mut journal) = journal();
        apply_in_place_observed(
            &plan,
            [0; 32],
            &mut disk,
            &mut journal,
            &mut StopAfterOne(0),
        )
        .expect_err("stopped");
        hibernate(&mut disk, &capture);
        drop(journal);
        let mut journal = PathIo::open_rw(std::path::Path::new(&path)).unwrap();
        let e = resume_in_place(&plan, [0; 32], &mut disk, &mut journal).expect_err("resumed");
        assert!(e.to_string().contains("hibernated on this"), "{e}");
        assert!(disk.writes.is_empty(), "the resume wrote to the volume");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_plan_that_repairs_a_lost_root_folder_block_is_applied_and_resumed() {
        let capture = Capture::new();
        let cut = capture.metadata_landed(true);
        let plan = plan(&cut);
        for stop in [false, true] {
            let mut disk = cut.clone();
            let (path, mut journal) = journal();
            if stop {
                let mut stop = StopAfterOne(0);
                apply_in_place_observed(&plan, [0; 32], &mut disk, &mut journal, &mut stop)
                    .expect_err("stopped");
                drop(journal);
                journal = PathIo::open_rw(std::path::Path::new(&path)).unwrap();
                resume_in_place(&plan, [0; 32], &mut disk, &mut journal).expect("resume");
            } else {
                apply_in_place(&plan, [0; 32], &mut disk, &mut journal).expect("apply");
            }
            assert_eq!(sees_hibernation(&disk), Some(false));
            std::fs::remove_file(path).unwrap();
        }
    }

    /// Where `$MFT` does not prove it either, a plan is not applied.
    #[test]
    fn a_plan_is_not_applied_to_an_unreadable_root_folder() {
        let capture = Capture::new();
        let mut cut = capture.metadata_landed(true);
        let plan = plan(&cut);
        damage_a_record(&capture, &mut cut);
        cut.writes.clear();
        let (path, mut journal) = journal();
        let e = apply_in_place(&plan, [0; 32], &mut cut, &mut journal).expect_err("applied");
        assert!(e.to_string().contains("may be hibernated"), "{e}");
        assert!(cut.writes.is_empty(), "the apply wrote to the volume");
        std::fs::remove_file(path).unwrap();
    }

    /// The apply of `plan` to the capture, cut half way through the root
    /// folder block, with `$MFT` unable to prove anything.
    fn cut_in_the_block(capture: &Capture) -> (SavedPlan, Disk, String) {
        let mut disk = capture.before.clone();
        let plan = plan(&disk);
        disk.cut_at = Some(LOST);
        let (path, mut journal) = journal();
        let e = apply_in_place(&plan, [0; 32], &mut disk, &mut journal).expect_err("cut");
        assert!(e.to_string().contains("the power went"), "{e}");
        disk.cut_at = None;
        damage_a_record(capture, &mut disk);
        disk.writes.clear();
        (plan, disk, path)
    }

    /// Every write of the block's unit landed but the block itself, which is
    /// half there.
    fn tear_after_the_rest(plan: &SavedPlan, disk: &mut Disk) {
        let unit = plan
            .units
            .iter()
            .find(|unit| unit.writes.iter().any(|w| w.offset == LOST))
            .expect("the plan writes the block");
        for write in &unit.writes {
            if write.offset != LOST {
                disk.put(write.offset, &write.after);
            }
        }
        assert_eq!(sees_hibernation(disk), None, "the block is torn");
    }

    #[test]
    fn a_plan_cut_in_the_block_that_would_list_hiberfil_is_resumed() {
        let capture = Capture::new();
        let (plan, mut disk, path) = cut_in_the_block(&capture);
        tear_after_the_rest(&plan, &mut disk);
        let mut journal = PathIo::open_rw(std::path::Path::new(&path)).unwrap();
        resume_in_place(&plan, [0; 32], &mut disk, &mut journal).expect("resume");
        assert_eq!(sees_hibernation(&disk), Some(false));
        std::fs::remove_file(path).unwrap();
    }

    /// A plan of two units, the first of which leaves the root folder block
    /// that would list `hiberfil.sys` unreadable and the second whole again,
    /// applied up to between them, with `$MFT` unable to prove anything.
    fn cut_between_units(capture: &Capture, start: &Disk) -> (SavedPlan, Disk, String) {
        let mut disk = start.clone();
        let found = disk.read(LOST, BLOCK);
        let block = capture.whole.clone().read(LOST, BLOCK);
        let unit = |before: &[u8], after: &[u8]| PlanUnit {
            writes: vec![PlannedWrite {
                offset: LOST,
                before: before.to_vec(),
                after: after.to_vec(),
            }],
        };
        let mut plan = plan(&capture.whole);
        plan.units = vec![unit(&found, &[0xAA; BLOCK]), unit(&[0xAA; BLOCK], &block)];
        plan.clear_dirty_from = None;
        let (path, mut journal) = journal();
        apply_in_place_observed(
            &plan,
            [0; 32],
            &mut disk,
            &mut journal,
            &mut StopAfterOne(0),
        )
        .expect_err("stopped");
        damage_a_record(capture, &mut disk);
        disk.writes.clear();
        assert_eq!(sees_hibernation(&disk), None, "the block is unreadable");
        (plan, disk, path)
    }

    fn resume(plan: &SavedPlan, disk: &mut Disk, path: &str) -> Result<(), String> {
        let mut journal = PathIo::open_rw(std::path::Path::new(path)).unwrap();
        resume_in_place(plan, [0; 32], disk, &mut journal)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn a_plan_cut_between_units_is_resumed_when_it_made_the_block_unreadable() {
        let capture = Capture::new();
        let (plan, mut disk, path) = cut_between_units(&capture, &capture.whole);
        resume(&plan, &mut disk, &path).expect("resume");
        assert_eq!(sees_hibernation(&disk), Some(false));
        std::fs::remove_file(path).unwrap();
    }

    /// Refused as before: hibernated since; what the plan has left to write
    /// does not make it readable; or the block was unreadable before the plan
    /// wrote anything.
    #[test]
    fn a_plan_cut_between_units_is_not_resumed_otherwise() {
        let capture = Capture::new();
        let target = target(&capture.whole, "f0000064.bin");
        for what in [
            "hibernated",
            "its own header",
            "not made readable",
            "not its doing",
        ] {
            let mut start = capture.whole.clone();
            match what {
                "its own header" => {
                    // Listed by the block as the plan found it, and not
                    // hibernated then.
                    with_header(&mut start, &target, b"wake");
                    add_on_disk(&mut start, &target);
                }
                "not its doing" => start.put(LOST, &[0; BLOCK]),
                _ => {}
            }
            let (mut plan, mut disk, path) = cut_between_units(&capture, &start);
            match what {
                "hibernated" => {
                    with_header(&mut disk, &target, b"hibr");
                    let mut named = capture.whole.clone();
                    name_record(&capture, &mut named, &target);
                    let from = record_of(&capture, &mut named, &target);
                    let record = named.read(from, 1024);
                    let to = record_at(&mut disk, 20);
                    disk.put(to, &record);
                }
                "its own header" => with_header(&mut disk, &target, b"hibr"),
                "not made readable" => plan.units[1].writes[0].after = vec![0xAB; BLOCK],
                _ => {}
            }
            let e = resume(&plan, &mut disk, &path).expect_err(what);
            assert!(disk.writes.is_empty(), "{what}: {e}");
            assert!(e.contains("hibernated"), "{what}: {e}");
            std::fs::remove_file(path).unwrap();
        }
    }

    /// Not trusted: `$UpCase` aside, nothing on the way but what this plan was
    /// writing may be damaged, nor may the block hold anything else.
    #[test]
    fn a_plan_cut_in_that_block_is_not_resumed_over_other_damage() {
        let capture = Capture::new();
        for what in [
            "the allocation's blocks elsewhere",
            "the block changed",
            "hibernated",
        ] {
            let (plan, mut disk, path) = cut_in_the_block(&capture);
            tear_after_the_rest(&plan, &mut disk);
            match what {
                "the block changed" => disk.put(LOST + 100, &[0xEE; 8]),
                "hibernated" => {
                    // A record this plan does not write, so that only the look
                    // for hibernation can refuse.
                    let target = target(&capture.whole, "f0000064.bin");
                    with_header(&mut disk, &target, b"hibr");
                    let mut named = capture.whole.clone();
                    name_record(&capture, &mut named, &target);
                    let from = record_of(&capture, &mut named, &target);
                    let record = named.read(from, 1024);
                    let to = record_at(&mut disk, 20);
                    disk.put(to, &record);
                }
                _ => {
                    let at = record_at(&mut disk, 5);
                    disk.put(at, b"BAAD");
                }
            }
            let mut journal = PathIo::open_rw(std::path::Path::new(&path)).unwrap();
            let e = resume_in_place(&plan, [0; 32], &mut disk, &mut journal).expect_err(what);
            assert!(disk.writes.is_empty(), "{what}: {e}");
            if what == "hibernated" {
                assert!(e.to_string().contains("hibernated on this"), "{e}");
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

/// Every public call that writes to a whole volume by its path, with no mount
/// before it.
#[test]
fn every_path_based_write_refuses_a_hibernated_volume() {
    use std::ffi::CString;
    use std::path::Path;
    type Write = fn(&str) -> Result<(), String>;
    fn said<T, E: std::fmt::Display>(r: Result<T, E>) -> Result<(), String> {
        r.map(|_| ()).map_err(|e| e.to_string())
    }
    fn c(img: &str, call: impl Fn(*const std::ffi::c_char) -> i64) -> Result<(), String> {
        let path = CString::new(img).unwrap();
        if call(path.as_ptr()) >= 0 {
            return Ok(());
        }
        let e = unsafe { std::ffi::CStr::from_ptr(fs_ntfs::fs_ntfs_last_error()) };
        Err(e.to_string_lossy().into_owned())
    }
    let writes: [(&str, Write); 13] = [
        ("update_indx_block", |p| {
            let mut io = fs_ntfs::block_io::PathIo::open_ro(Path::new(p)).unwrap();
            let ia = fs_ntfs::idx_block::load_for_directory_io(&mut io, 5).unwrap();
            said(fs_ntfs::idx_block::update_indx_block(
                Path::new(p),
                &ia,
                0,
                |block| {
                    block[0xff0] ^= 1;
                    Ok(())
                },
            ))
        }),
        ("set_dirty", |p| said(fsck::set_dirty(p))),
        ("clear_dirty", |p| said(fsck::clear_dirty(p))),
        ("reset_logfile", |p| said(fsck::reset_logfile(p))),
        ("replay_logfile", |p| said(fsck::replay_logfile(p))),
        ("upgrade_volume_version", |p| {
            said(fsck::upgrade_volume_version(p))
        }),
        ("fs_ntfs_clear_dirty", |p| {
            c(p, |p| fs_ntfs::fs_ntfs_clear_dirty(p).into())
        }),
        ("fs_ntfs_reset_logfile", |p| {
            c(p, |p| fs_ntfs::fs_ntfs_reset_logfile(p))
        }),
        ("bitmap::allocate", |p| {
            let bm = fs_ntfs::bitmap::locate_bitmap(Path::new(p)).unwrap();
            let free = fs_ntfs::bitmap::find_free_run(Path::new(p), &bm, 1, 0);
            let lcn = free.unwrap().expect("a free cluster");
            said(fs_ntfs::bitmap::allocate(Path::new(p), &bm, lcn, 1))
        }),
        ("bitmap::free", |p| {
            let bm = fs_ntfs::bitmap::locate_bitmap(Path::new(p)).unwrap();
            said(fs_ntfs::bitmap::free(Path::new(p), &bm, 0x8c0, 1))
        }),
        ("mft_bitmap::allocate", |p| {
            let bm = fs_ntfs::mft_bitmap::locate(Path::new(p)).unwrap();
            let free = fs_ntfs::mft_bitmap::find_free_record(Path::new(p), &bm, 24);
            let n = free.unwrap().expect("a free record");
            said(fs_ntfs::mft_bitmap::allocate(Path::new(p), &bm, n))
        }),
        ("mft_bitmap::free", |p| {
            let bm = fs_ntfs::mft_bitmap::locate(Path::new(p)).unwrap();
            said(fs_ntfs::mft_bitmap::free(Path::new(p), &bm, 5))
        }),
        ("update_mft_record", |p| {
            said(fs_ntfs::mft_io::update_mft_record(Path::new(p), 5, |r| {
                r[0x200] ^= 1;
                Ok(())
            }))
        }),
    ];
    let capture = Capture::new();
    let mut clean = with_hiberfil(&capture, b"hibr");
    fsck::set_dirty_io(&mut clean).expect("set the dirty flag");
    let mut pending = capture.metadata_landed(false);
    let target = target(&capture.whole, "f0000064.bin");
    with_header(&mut pending, &target, b"hibr");
    add_on_disk(&mut pending, &target);
    let mut wrote = Vec::new();
    for (volume, disk) in [("clean log", clean), ("log with work", pending)] {
        for (how, write) in &writes {
            let (img, before) = to_file(&disk);
            let result = write(&img);
            let after = common::image_digest(&img).unwrap();
            std::fs::remove_file(&img).unwrap();
            let refused = result
                .as_ref()
                .is_err_and(|e| e.contains("hibernated on this"));
            if after != before || !refused {
                wrote.push(format!(
                    "{volume}: {how}: {result:?}, changed {}",
                    after != before
                ));
            }
        }
        for how in ["replay_logfile_io", "reset_logfile_io"] {
            let mut tried = disk.clone();
            tried.writes.clear();
            let result = if how.starts_with("replay") {
                said(fsck::replay_logfile_io(&mut tried))
            } else {
                said(fsck::reset_logfile_io(&mut tried, None))
            };
            if !tried.writes.is_empty() || result.is_ok() {
                wrote.push(format!("{volume}: {how}: {result:?}"));
            }
        }
    }
    assert!(wrote.is_empty(), "{}", wrote.join("\n"));
}

#[cfg(feature = "cli")]
#[test]
fn the_command_line_set_dirty_refuses_a_hibernated_volume() {
    let capture = Capture::new();
    let disk = with_hiberfil(&capture, b"hibr");
    for tool in ["fs.ntfs", "rust-ntfs"] {
        let (img, before) = to_file(&disk);
        let out = if tool == "fs.ntfs" {
            Command::new(env!("CARGO_BIN_EXE_rust-fs-ntfs"))
                .args(["fs", &img, "set", "dirty", "true"])
                .output()
        } else {
            #[cfg(feature = "harness")]
            {
                Command::new(env!("CARGO_BIN_EXE_rust-ntfs"))
                    .args(["set-dirty", &img])
                    .output()
            }
            #[cfg(not(feature = "harness"))]
            continue;
        };
        let out = out.expect("run");
        let after = common::image_digest(&img).unwrap();
        std::fs::remove_file(&img).unwrap();
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(after == before, "{tool} wrote: {said}");
        assert!(said.contains("hibernated on this"), "{tool}: {said}");
        // As `fs.ntfs` answers for every edit a volume's state refuses before
        // it is made: 3 is for a key that is never written.
        assert_eq!(out.status.code(), Some(1), "{tool}");
    }
}

/// The notice is only for a repair that may write: none for a check, nor for
/// `-y` with nothing to replay, and the report on stdout is the same.
#[cfg(feature = "cli")]
#[test]
fn the_notice_is_given_only_before_a_replay() {
    let capture = Capture::new();
    for (case, disk, args) in [
        ("a check", capture.before.clone(), vec![]),
        ("nothing to replay", capture.whole.clone(), vec!["-y"]),
    ] {
        let (img, before) = to_file(&disk);
        let out = Command::new(env!("CARGO_BIN_EXE_rust-fs-ntfs"))
            .arg("fsck")
            .args(args)
            .arg(&img)
            .output()
            .expect("run fsck");
        let after = common::image_digest(&img).unwrap();
        std::fs::remove_file(&img).unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("on another drive"), "{case}: {err}");
        assert!(after == before, "{case}: wrote");
    }
}

/// A block of the root folder's index that is not on the way to
/// `hiberfil.sys` is damaged: that proves nothing about it.
#[test]
fn a_damaged_block_not_on_the_way_is_no_refusal() {
    let capture = Capture::new();
    let mut disk = capture.whole.clone();
    let mut unused = 0;
    for (at, bytes) in &capture.whole.writes {
        // d009 to d028: a child of the root that sorts before hiberfil.sys.
        if bytes.starts_with(b"INDX") && *at == 0x85_8000 {
            disk.put(*at, &[0; BLOCK]);
            unused += 1;
        }
    }
    assert_eq!(unused, 1, "the block is there");
    assert_eq!(sees_hibernation(&disk), Some(false));
    let mut hibernated = with_hiberfil(&capture, b"hibr");
    hibernated.put(0x85_8000, &[0; BLOCK]);
    assert_eq!(sees_hibernation(&hibernated), Some(true));
}

/// The folder cannot be searched, and the log does not name `hiberfil.sys`,
/// but the file's own MFT record does.
#[test]
fn hibernation_only_the_files_own_record_shows_is_refused() {
    let capture = Capture::new();
    let target = target(&capture.whole, "f0000064.bin");
    for (header, hibernated) in [(b"hibr", true), (b"wake", false)] {
        let mut disk = capture.metadata_landed(true);
        with_header(&mut disk, &target, header);
        name_record(&capture, &mut disk, &target);
        if hibernated {
            refused("its own record", &disk, &["hibernated on this"]);
        } else {
            for (how, open) in OPENS {
                open(&mut disk.clone()).unwrap_or_else(|e| panic!("{how}: {e}"));
            }
        }
    }
}

/// A 64 KiB-cluster volume Windows formatted, its root folder grown to
/// several blocks by ntfs-3g: blocks smaller than a cluster are numbered in
/// 512-byte units.
#[cfg(target_os = "linux")]
#[test]
fn a_large_cluster_root_of_several_blocks_is_searched() {
    let img = common::temp_image_path("replay_hibernation_64k");
    std::fs::copy("test-disks/ntfs-format-64k.img", &img).expect("the Windows 64 KiB fixture");
    let source = common::temp_image_path("replay_hibernation_64k_source");
    let put = |name: &str, contents: &[u8]| {
        std::fs::write(&source, contents).unwrap();
        let out = Command::new("ntfscp")
            .env(
                "PATH",
                format!("/usr/sbin:/sbin:{}", std::env::var("PATH").unwrap()),
            )
            .args(["-q", &img, &source, name])
            .output()
            .expect("ntfscp: install ntfs-3g");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    for n in 0..48 {
        put(&format!("a-rather-long-file-name-{n:05}.txt"), b"x");
    }
    for n in 0..12 {
        put(&format!("z-rather-long-file-name-{n:05}.txt"), b"x");
    }
    let mut io = fs_ntfs::fsck::PathIo::open(std::path::Path::new(&img)).unwrap();
    let blocks = fs_ntfs::idx_block::load_for_directory_io(&mut io, 5).unwrap();
    assert!(blocks.allocated_block_vcns().len() > 2);
    assert_eq!(fsck::hibernation_io(&mut io), Ok(None));
    for n in 0..48 {
        let path = format!("/a-rather-long-file-name-{n:05}.txt");
        fs_ntfs::read::resolve_path(&mut io, &path).expect(&path);
    }
    let mut hibr = vec![0u8; 8192];
    hibr[..4].copy_from_slice(b"hibr");
    put("hiberfil.sys", &hibr);
    let why = fsck::hibernation_io(&mut io).expect("look up hiberfil.sys");
    assert!(why.is_some(), "hiberfil.sys was not found");
    // Growing or changing such a folder is not proven, and stays refused.
    let e = fs_ntfs::write::create_file_io(&mut io, "/", "a-rather-long-file-name-99999.txt");
    assert!(e.is_err(), "wrote to a large-cluster root");
    std::fs::remove_file(&img).unwrap();
    std::fs::remove_file(&source).unwrap();
}
