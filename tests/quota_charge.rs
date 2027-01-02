//! On a volume that tracks quotas, a file that goes takes its charge off
//! its owner (#674, part of #510).
//!
//! The volume is `windows-interrupted-quota.recovered`, which Windows wrote
//! with quota tracking on (`fsutil quota track`). A file's
//! `$STANDARD_INFORMATION` names the owner it is charged to (`owner_id`, at
//! 0x30) and what it is charged (`quota_charged`, at 0x38), and
//! `$Extend\$Quota:$Q` holds each owner's usage, keyed by owner id.
//! Measured on that volume, every one of its 709 files with an owner is
//! charged its MFT record plus the allocated size of its non-resident
//! `$DATA`: these files have no named data streams, and their resident
//! attributes and directory index blocks add nothing beyond the record.
//! Each owner's usage is the sum of what its files are charged.
//!
//! Unlinking a file's last name, removing a directory and renaming over a
//! file each free a charged record, and have to take its charge off the
//! owner's usage, as Windows does, or the owner stays charged for a file
//! that is gone. The volume is read back by a raw reader written for this
//! test, not by this crate. The Windows matrix scenario
//! `win-format-win-quota-mac-delete-win-chkdsk` has chkdsk and Windows' own
//! recount of its quota usage grade the same deletes on a volume Windows
//! made.
//!
//! Rewriting, truncating or extending a charged file changes its
//! allocation, and has to move its charge and its owner's usage by the
//! difference, as Windows does (#675). The Windows matrix scenario
//! `win-format-win-quota-mac-write-win-chkdsk` grades the same kinds of
//! write on a volume Windows made.
//!
//! A file or directory created in a charged directory is charged its record
//! to that directory's owner, and the owner's usage grows by the charge
//! (#848, part of #676). The Windows matrix scenario
//! `win-format-win-quota-mac-create-win-chkdsk` grades the same creates on a
//! volume Windows made.
//!
//! Writing or deleting a named stream changes a file's allocation as much as
//! writing its unnamed one, and has to move its charge the same way (#851,
//! part of #677). The Windows matrix scenario
//! `win-format-win-quota-mac-streams-win-chkdsk` has Windows charge named
//! streams of its own first, and its recount grades the same writes.
//! Windows also charges each named stream one file-record-sized amount,
//! even for a resident or empty stream. Measurements with 1024- and
//! 4096-byte Windows file records are in `docs/quota-charge-findings.md`.
//!
//! A write whose recharge cannot succeed -- the owner has no `$Q` entry,
//! or is charged less than the file -- is refused before any of its data
//! lands, so it cannot report an error with the file already changed
//! (#1081, part of #847).

use crate::common;

use fs_ntfs::attr_io::AttrType;
use fs_ntfs::block_io::PathIo;
use std::collections::BTreeMap;
use std::path::Path;

/// Written by Windows with quota tracking on.
const TRACKED: &str = "windows-interrupted-quota.recovered";
/// Written by Windows with quota tracking on, its `$Quota` index outgrown
/// its root and moved into an extension record.
const SPILLED: &str = "windows-interrupted-quota-spilled.recovered";

const STANDARD_INFORMATION: u32 = 0x10;
const ATTRIBUTE_LIST: u32 = 0x20;
const FILE_NAME: u32 = 0x30;
const DATA: u32 = 0x80;
const INDEX_ROOT: u32 = 0x90;

/// `$Q`'s quota control entry, which no file is charged to.
const CONTROL_ID: u32 = 1;
/// `$Extend`'s record, the parent of `$Quota`.
const EXTEND_RECORD: u64 = 11;

fn unpack(name: &str, tag: &str) -> String {
    let path = common::temp_image_path(format!("quota_charge_{tag}"));
    common::unpack_gzip_sparse(format!("test-disks/{name}.img.gz"), &path)
        .unwrap_or_else(|error| panic!("decompress test-disks/{name}.img.gz: {error}"));
    path
}

fn le(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for i in (0..n).rev() {
        v = (v << 8) | u64::from(b[at + i]);
    }
    v
}

/// Fixups undone, or `None` for a record that is not a FILE record or is
/// torn.
fn fixed(raw: &[u8]) -> Option<Vec<u8>> {
    if &raw[..4] != b"FILE" {
        return None;
    }
    let mut b = raw.to_vec();
    let (uo, uc) = (le(&b, 4, 2) as usize, le(&b, 6, 2) as usize);
    for i in 1..uc {
        let end = i * 512 - 2;
        if b[end..end + 2] != b[uo..uo + 2] {
            return None;
        }
        b[end] = b[uo + 2 * i];
        b[end + 1] = b[uo + 2 * i + 1];
    }
    Some(b)
}

struct Attr {
    at: usize,
    ty: u32,
    non_resident: bool,
    name: String,
}

/// The attributes of a record, fixups undone.
fn attrs(rec: &[u8]) -> Vec<Attr> {
    let mut at = le(rec, 0x14, 2) as usize;
    let mut out = Vec::new();
    while at + 8 <= rec.len() {
        let ty = le(rec, at, 4) as u32;
        let len = le(rec, at + 4, 4) as usize;
        if ty == 0xFFFF_FFFF || len == 0 || at + len > rec.len() {
            break;
        }
        let (name_len, name_at) = (rec[at + 9] as usize, at + le(rec, at + 10, 2) as usize);
        let units: Vec<u16> = (0..name_len)
            .map(|i| le(rec, name_at + 2 * i, 2) as u16)
            .collect();
        out.push(Attr {
            at,
            ty,
            non_resident: rec[at + 8] != 0,
            name: String::from_utf16_lossy(&units),
        });
        at += len;
    }
    out
}

/// A resident attribute's value.
fn value<'r>(rec: &'r [u8], a: &Attr) -> &'r [u8] {
    let start = a.at + le(rec, a.at + 0x14, 2) as usize;
    &rec[start..start + le(rec, a.at + 0x10, 4) as usize]
}

/// A raw reading of an NTFS image, written for this test from the boot
/// sector, `$MFT`'s runs and update-sequence fixups, and nothing in this
/// crate.
struct Vol {
    bytes: common::ImageSnapshot,
    cluster: u64,
    record: u64,
    mft_runs: Vec<(u64, u64)>,
}

impl Vol {
    fn read(path: &str) -> Vol {
        let bytes = common::snapshot_image(path).unwrap();
        let boot = bytes.read(0..512);
        let cluster = le(&boot, 0x0B, 2) * le(&boot, 0x0D, 1);
        let c = boot[0x40] as i8;
        let record = if c > 0 { c as u64 * cluster } else { 1 << -c };
        let at = (le(&boot, 0x30, 8) * cluster) as usize;
        let rec0 = fixed(&bytes.read(at..at + record as usize)).expect("$MFT's own record");
        let data = attrs(&rec0)
            .into_iter()
            .find(|a| a.ty == DATA && a.non_resident)
            .expect("$MFT's $DATA");
        let mut run = data.at + le(&rec0, data.at + 0x20, 2) as usize;
        let mut lcn = 0i64;
        let mut mft_runs = Vec::new();
        while rec0[run] != 0 {
            let (ln, on) = ((rec0[run] & 15) as usize, (rec0[run] >> 4) as usize);
            let len = le(&rec0, run + 1, ln);
            let raw = le(&rec0, run + 1 + ln, on);
            let shift = 64 - 8 * on as u32;
            lcn += ((raw << shift) as i64) >> shift;
            mft_runs.push((lcn as u64, len));
            run += 1 + ln + on;
        }
        Vol {
            bytes,
            cluster,
            record,
            mft_runs,
        }
    }

    fn records(&self) -> u64 {
        self.mft_runs.iter().map(|r| r.1).sum::<u64>() * self.cluster / self.record
    }

    /// Where record `n` starts in the image.
    fn offset(&self, n: u64) -> usize {
        let mut off = n * self.record;
        for &(lcn, len) in &self.mft_runs {
            if off < len * self.cluster {
                return (lcn * self.cluster + off) as usize;
            }
            off -= len * self.cluster;
        }
        panic!("record {n} is past the end of $MFT")
    }

    /// Record `n`, fixups undone, when it is in use.
    fn record(&self, n: u64) -> Option<Vec<u8>> {
        let mut off = n * self.record;
        for &(lcn, len) in &self.mft_runs {
            if off < len * self.cluster {
                let at = (lcn * self.cluster + off) as usize;
                let rec = fixed(&self.bytes.read(at..at + self.record as usize))?;
                return (le(&rec, 0x16, 2) & 1 != 0).then_some(rec);
            }
            off -= len * self.cluster;
        }
        None
    }

    /// Every in-use base record, by number.
    fn base_records(&self) -> impl Iterator<Item = (u64, Vec<u8>)> + '_ {
        (0..self.records()).filter_map(|n| {
            let rec = self.record(n)?;
            (le(&rec, 0x20, 6) == 0).then_some((n, rec))
        })
    }

    /// `$Extend\$Quota`'s record: the one named `$Quota` under `$Extend`.
    fn quota_record(&self) -> Vec<u8> {
        self.base_records()
            .map(|(_, rec)| rec)
            .find(|rec| {
                attrs(rec).iter().filter(|a| a.ty == FILE_NAME).any(|a| {
                    let v = value(rec, a);
                    let units: Vec<u16> = (0..v[0x40] as usize)
                        .map(|i| le(v, 0x42 + 2 * i, 2) as u16)
                        .collect();
                    le(v, 0, 6) == EXTEND_RECORD && String::from_utf16_lossy(&units) == "$Quota"
                })
            })
            .expect("$Extend\\$Quota")
    }
}

/// The owner a record is charged to and what it is charged, from its
/// `$STANDARD_INFORMATION`; `None` for the short form, which has no quota
/// fields.
fn charge_of(rec: &[u8]) -> Option<(u32, u64)> {
    let a = attrs(rec)
        .into_iter()
        .find(|a| a.ty == STANDARD_INFORMATION && !a.non_resident)?;
    let v = value(rec, &a);
    (v.len() >= 0x40).then(|| (le(v, 0x30, 4) as u32, le(v, 0x38, 8)))
}

/// [`charge_of`] for a record that has the quota fields.
fn charge(rec: &[u8]) -> (u32, u64) {
    charge_of(rec).expect("a $STANDARD_INFORMATION with quota fields")
}

/// The allocated size of the record's non-resident `$DATA` streams, each
/// read from its first extent.
fn data_allocated(rec: &[u8]) -> u64 {
    attrs(rec)
        .iter()
        .filter(|a| a.ty == DATA && a.non_resident && le(rec, a.at + 0x10, 8) == 0)
        .map(|a| le(rec, a.at + 0x28, 8))
        .sum()
}

/// What the files charged to each owner add up to.
fn charged(vol: &Vol) -> BTreeMap<u32, u64> {
    let mut out = BTreeMap::new();
    for (_, rec) in vol.base_records() {
        if let Some((owner, qc)) = charge_of(&rec).filter(|c| c.0 != 0) {
            *out.entry(owner).or_default() += qc;
        }
    }
    out
}

/// Each owner's usage in `$Q`, the control entry left out, and the
/// control entry's flags.
fn usage(vol: &Vol) -> (BTreeMap<u32, u64>, u32) {
    let rec = vol.quota_record();
    let a = attrs(&rec)
        .into_iter()
        .find(|a| a.ty == INDEX_ROOT && a.name == "$Q")
        .expect("$Quota's $Q");
    let v = value(&rec, &a);
    let h = 0x10;
    assert_eq!(
        v[h + 0x0C] & 1,
        0,
        "$Q has spilled into index blocks; this reader reads only its root"
    );
    let (mut at, end) = (h + le(v, h, 4) as usize, h + le(v, h + 4, 4) as usize);
    let mut out = BTreeMap::new();
    let mut control = None;
    while at < end && le(v, at + 12, 2) & 2 == 0 {
        let id = le(v, at + 16, 4) as u32;
        let data = at + le(v, at, 2) as usize;
        if id == CONTROL_ID {
            control = Some(le(v, data + 4, 4) as u32);
        } else {
            out.insert(id, le(v, data + 8, 8));
        }
        at += le(v, at + 8, 2) as usize;
    }
    (out, control.expect("$Q's control entry"))
}

fn record_of(img: &str, path: &str) -> u64 {
    let mut io = PathIo::open_ro(Path::new(img)).unwrap();
    fs_ntfs::read::resolve_path(&mut io, path).unwrap_or_else(|e| panic!("resolve {path}: {e}"))
}

/// `$Quota`'s `$Q` index lives in an extension record, with its entries in
/// INDX blocks. Unlinking a charged file still refunds its owner through
/// that index, and the volume's quota accounting checks clean afterwards.
#[test]
fn unlinking_a_charged_file_updates_q_when_its_root_is_in_an_extension_record() {
    let img = unpack(SPILLED, "spilled_unlink");
    let path = "/d000/f0000064.bin";
    let vol = Vol::read(&img);
    let rec = record_of(&img, path);
    let (owner, qc) = charge(&vol.record(rec).unwrap());
    assert!(owner != 0 && qc != 0, "{path} is not charged to an owner");
    let quota = vol.quota_record();
    let quota_attrs = attrs(&quota);
    assert!(
        quota_attrs.iter().any(|a| a.ty == ATTRIBUTE_LIST),
        "$Quota has no $ATTRIBUTE_LIST"
    );
    assert!(
        !quota_attrs
            .iter()
            .any(|a| a.ty == INDEX_ROOT && a.name == "$Q"),
        "$Quota holds $Q's root in its base record; this fixture does not prove spilled $Q"
    );

    fs_ntfs::write::unlink(Path::new(&img), path).unwrap_or_else(|e| panic!("unlink {path}: {e}"));

    let mut ro = PathIo::open_ro(Path::new(&img)).unwrap();
    assert!(
        fs_ntfs::read::resolve_path(&mut ro, path).is_err(),
        "{path} still resolves after unlink"
    );
    drop(ro);
    let mut io = PathIo::open_rw(Path::new(&img)).unwrap();
    let findings: Vec<_> = fs_ntfs::fsck::check_io(&mut io)
        .expect("check_io")
        .findings
        .into_iter()
        .filter(|f| {
            matches!(
                f,
                fs_ntfs::fsck::CheckFinding::QuotaUsageDrift { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaUnreadable { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaChargeDrift { .. }
            )
        })
        .collect();
    assert!(
        findings.is_empty(),
        "unlink {path} left quota accounting drifted: {findings:?}"
    );
}

/// The files of `name`'s manifest that Windows charged for non-resident
/// data, in the manifest's order.
fn charged_files(img: &str, name: &str) -> Vec<String> {
    let vol = Vol::read(img);
    std::fs::read_to_string(format!("test-disks/{name}.manifest"))
        .expect("read manifest")
        .lines()
        .map(|line| format!("/{}", line.split('\t').next().unwrap()))
        .filter(|path| {
            let rec = vol.record(record_of(img, path)).unwrap();
            charge(&rec).0 != 0 && data_allocated(&rec) > 0
        })
        .collect()
}

/// `path` is charged its record, another record for every named stream,
/// and its data allocation; every owner's usage is what its files are charged.
fn assert_in_step(img: &str, path: &str, what: &str) {
    let vol = Vol::read(img);
    let rec = vol.record(record_of(img, path)).unwrap();
    let (owner, qc) = charge(&rec);
    let named_streams = attrs(&rec)
        .iter()
        .filter(|attribute| attribute.ty == DATA && !attribute.name.is_empty())
        .filter(|attribute| !attribute.non_resident || le(&rec, attribute.at + 0x10, 8) == 0)
        .count() as u64;
    assert_ne!(owner, 0, "{what}: {path} lost its owner");
    assert_eq!(
        qc,
        (1 + named_streams) * vol.record + data_allocated(&rec),
        "{what}: {path} is charged {qc}, not its {}-byte record, {named_streams} named \
         stream record charges, and the {} bytes its data has allocated",
        vol.record,
        data_allocated(&rec)
    );
    assert_eq!(
        usage(&vol).0,
        charged(&vol),
        "{what}: an owner's usage in $Q is not what its files are charged"
    );
}

#[test]
fn windows_charges_each_owner_the_record_and_data_allocation_of_its_files() {
    let img = unpack(TRACKED, "measure");
    let vol = Vol::read(&img);
    let (used, flags) = usage(&vol);
    assert_eq!(
        flags & 0x10,
        0x10,
        "{TRACKED}'s quota control entry does not say tracking is on: {flags:#x}"
    );
    let mut owned = 0;
    for (n, rec) in vol.base_records() {
        let Some((_owner, qc)) = charge_of(&rec).filter(|c| c.0 != 0) else {
            continue;
        };
        assert!(
            !attrs(&rec).iter().any(|a| a.ty == ATTRIBUTE_LIST),
            "record {n} has an $ATTRIBUTE_LIST, a shape this volume was not measured with"
        );
        owned += 1;
        assert_eq!(
            qc,
            vol.record + data_allocated(&rec),
            "record {n}: Windows charged {qc}"
        );
    }
    assert!(
        owned >= 700,
        "only {owned} files have an owner: not the volume this was measured on"
    );
    assert_eq!(
        used,
        charged(&vol),
        "Windows' $Q does not hold what its files are charged"
    );
}

#[test]
fn unlinking_a_charged_file_refunds_its_owner() {
    let img = unpack(TRACKED, "unlink");
    let path = charged_files(&img, TRACKED).swap_remove(0);
    let vol = Vol::read(&img);
    let (owner, qc) = charge(&vol.record(record_of(&img, &path)).unwrap());
    let before = usage(&vol).0[&owner];

    fs_ntfs::write::unlink(Path::new(&img), &path).unwrap_or_else(|e| panic!("unlink {path}: {e}"));

    let vol = Vol::read(&img);
    assert_eq!(
        usage(&vol).0[&owner],
        before - qc,
        "unlinking {path} left owner {owner} charged for its {qc} bytes"
    );
    assert_eq!(
        usage(&vol).0,
        charged(&vol),
        "an owner's usage in $Q is not what its files are charged"
    );
}

#[test]
fn removing_a_charged_directory_refunds_its_owner() {
    // An empty directory Windows made, charged its record.
    let img = unpack(TRACKED, "rmdir");
    let path = "/junction-target";
    let vol = Vol::read(&img);
    let (owner, qc) = charge(&vol.record(record_of(&img, path)).unwrap());
    assert_ne!(owner, 0, "{path} is charged to no owner");
    let before = usage(&vol).0[&owner];

    fs_ntfs::write::rmdir(Path::new(&img), path).unwrap_or_else(|e| panic!("rmdir {path}: {e}"));

    let vol = Vol::read(&img);
    assert_eq!(
        usage(&vol).0[&owner],
        before - qc,
        "removing {path} left owner {owner} charged for its {qc} bytes"
    );
    assert_eq!(usage(&vol).0, charged(&vol));
}

#[test]
fn renaming_over_a_charged_file_refunds_the_owner_of_the_file_replaced() {
    // Two charged files in one directory whose names are the same length,
    // so the rename stays in place in a directory whose index has spilled.
    let img = unpack(TRACKED, "rename");
    let files = charged_files(&img, TRACKED);
    let (from, onto) = files
        .iter()
        .enumerate()
        .find_map(|(i, a)| {
            let (dir, name) = a.rsplit_once('/').unwrap();
            files[i + 1..].iter().find_map(|b| {
                let (d, n) = b.rsplit_once('/').unwrap();
                (d == dir && n.len() == name.len()).then(|| (a.clone(), n.to_string()))
            })
        })
        .expect("two charged files with names of one length in one directory");
    let target = format!("{}/{onto}", from.rsplit_once('/').unwrap().0);
    let vol = Vol::read(&img);
    let (owner, qc) = charge(&vol.record(record_of(&img, &target)).unwrap());
    let before = usage(&vol).0[&owner];

    let mut io = PathIo::open_rw(Path::new(&img)).unwrap();
    fs_ntfs::write::rename_replace_io(&mut io, &from, &onto, true)
        .unwrap_or_else(|e| panic!("rename {from} over {target}: {e}"));
    drop(io);

    let vol = Vol::read(&img);
    assert_eq!(
        usage(&vol).0[&owner],
        before - qc,
        "renaming {from} over {target} left owner {owner} charged for its {qc} bytes"
    );
    assert_eq!(usage(&vol).0, charged(&vol));
}

#[test]
fn unlinking_one_of_two_names_leaves_the_charge_where_it_is() {
    // The file stays, so its owner stays charged for it.
    let img = unpack(TRACKED, "link");
    let path = charged_files(&img, TRACKED).swap_remove(3);
    let (dir, name) = path.rsplit_once('/').unwrap();
    let alias = format!("{name}.lnk");
    fs_ntfs::write::link(Path::new(&img), &path, dir, &alias)
        .unwrap_or_else(|e| panic!("link {path} as {alias}: {e}"));
    let before = usage(&Vol::read(&img)).0;

    fs_ntfs::write::unlink(Path::new(&img), &format!("{dir}/{alias}"))
        .unwrap_or_else(|e| panic!("unlink {dir}/{alias}: {e}"));

    let vol = Vol::read(&img);
    assert_eq!(
        usage(&vol).0,
        before,
        "unlinking one of {path}'s two names changed what its owner is charged"
    );
    assert_eq!(usage(&vol).0, charged(&vol));
}

#[test]
fn rewriting_a_charged_file_charges_its_owner_what_its_allocation_gains_or_loses() {
    let img = unpack(TRACKED, "rewrite");
    let path = charged_files(&img, TRACKED).swap_remove(1);
    for size in [200_000usize, 5_000, 100] {
        fs_ntfs::write::write_file_contents(Path::new(&img), &path, &vec![0x5A; size])
            .unwrap_or_else(|e| panic!("write {size} bytes to {path}: {e}"));
        assert_in_step(&img, &path, &format!("rewritten to {size} bytes"));
    }
}

#[test]
fn truncating_and_extending_a_charged_file_moves_its_charge() {
    let img = unpack(TRACKED, "truncate");
    let path = charged_files(&img, TRACKED).swap_remove(2);

    fs_ntfs::write::truncate(Path::new(&img), &path, 1)
        .unwrap_or_else(|e| panic!("truncate {path}: {e}"));
    assert_in_step(&img, &path, "truncated to 1 byte");

    fs_ntfs::write::write_at(Path::new(&img), &path, 300_000, b"past the end")
        .unwrap_or_else(|e| panic!("write past the end of {path}: {e}"));
    assert_in_step(&img, &path, "extended past 300000 bytes");
}

#[test]
fn a_file_or_directory_created_in_a_charged_directory_is_charged_to_its_owner() {
    let img = unpack(TRACKED, "create");
    let parent = "/junction-target";
    let vol = Vol::read(&img);
    let (owner, _) = charge(&vol.record(record_of(&img, parent)).unwrap());
    assert_ne!(owner, 0, "{parent} is charged to no owner");
    let before = usage(&vol).0[&owner];

    fs_ntfs::write::create_file(Path::new(&img), parent, "created.txt")
        .unwrap_or_else(|e| panic!("create {parent}/created.txt: {e}"));
    fs_ntfs::write::mkdir(Path::new(&img), parent, "created-dir")
        .unwrap_or_else(|e| panic!("mkdir {parent}/created-dir: {e}"));

    let vol = Vol::read(&img);
    for name in ["created.txt", "created-dir"] {
        let path = format!("{parent}/{name}");
        let (got, qc) = charge(&vol.record(record_of(&img, &path)).unwrap());
        assert_eq!(
            got, owner,
            "{path} is charged to owner {got}, not {parent}'s {owner}"
        );
        assert_eq!(
            qc, vol.record,
            "{path} is charged {qc}, not its {}-byte record",
            vol.record
        );
    }
    assert_eq!(
        usage(&vol).0[&owner],
        before + 2 * vol.record,
        "owner {owner}'s usage did not grow by the two records created"
    );
    assert_eq!(usage(&vol).0, charged(&vol));
}

#[test]
fn a_nonresident_named_stream_is_charged_its_allocation_and_its_own_record() {
    let img = unpack(TRACKED, "named_record_charge");
    let path = charged_files(&img, TRACKED).swap_remove(0);
    let before = Vol::read(&img);
    let (owner, original_charge) = charge(&before.record(record_of(&img, &path)).unwrap());
    let original_usage = usage(&before).0[&owner];
    let stream_allocation = 70_000u64.div_ceil(before.cluster) * before.cluster;

    fs_ntfs::write::write_named_stream(Path::new(&img), &path, "s1", &vec![0x5A; 70_000])
        .unwrap_or_else(|error| panic!("write {path}:s1: {error}"));

    let after = Vol::read(&img);
    let expected_increase = stream_allocation + before.record;
    assert_eq!(
        charge(&after.record(record_of(&img, &path)).unwrap()),
        (owner, original_charge + expected_increase),
        "Windows charges a named stream its allocation plus a separate record charge"
    );
    assert_eq!(usage(&after).0[&owner], original_usage + expected_increase);
    assert_eq!(usage(&after).0, charged(&after));
}

#[test]
fn resident_and_empty_named_streams_each_have_a_record_charge() {
    let img = unpack(TRACKED, "resident_stream_charge");
    let parent = "/junction-target";
    let path = "/junction-target/resident-streams.txt";
    fs_ntfs::write::create_file(Path::new(&img), parent, "resident-streams.txt").unwrap();
    let before = Vol::read(&img);
    let (owner, original_charge) = charge(&before.record(record_of(&img, path)).unwrap());
    let original_usage = usage(&before).0[&owner];
    assert_eq!(original_charge, before.record);

    fs_ntfs::write::write_named_stream_resident(Path::new(&img), path, "s1", &[0x5A; 100]).unwrap();
    let after = Vol::read(&img);
    assert_eq!(
        charge(&after.record(record_of(&img, path)).unwrap()),
        (owner, 2 * before.record)
    );
    assert_eq!(usage(&after).0[&owner], original_usage + before.record);

    fs_ntfs::write::write_named_stream(Path::new(&img), path, "s2", &[]).unwrap();
    let after = Vol::read(&img);
    let record = after.record(record_of(&img, path)).unwrap();
    assert_eq!(data_allocated(&record), 0);
    assert_eq!(charge(&record), (owner, 3 * before.record));
    assert_eq!(usage(&after).0[&owner], original_usage + 2 * before.record);

    fs_ntfs::write::write_named_stream_resident(Path::new(&img), path, "s1", &[0xA5; 80]).unwrap();
    let after = Vol::read(&img);
    assert_eq!(
        charge(&after.record(record_of(&img, path)).unwrap()),
        (owner, 3 * before.record),
        "rewriting a resident stream must not charge for another stream"
    );
    assert_eq!(usage(&after).0[&owner], original_usage + 2 * before.record);

    fs_ntfs::write::delete_named_stream(Path::new(&img), path, "s1").unwrap();
    let after = Vol::read(&img);
    assert_eq!(
        charge(&after.record(record_of(&img, path)).unwrap()),
        (owner, 2 * before.record)
    );
    assert_eq!(usage(&after).0[&owner], original_usage + before.record);
    assert_eq!(usage(&after).0, charged(&after));

    fs_ntfs::write::delete_named_stream(Path::new(&img), path, "s2").unwrap();
    let after = Vol::read(&img);
    assert_eq!(
        charge(&after.record(record_of(&img, path)).unwrap()),
        (owner, original_charge)
    );
    assert_eq!(usage(&after).0[&owner], original_usage);
    assert_eq!(usage(&after).0, charged(&after));
}

#[test]
fn writing_and_deleting_a_named_stream_moves_its_files_charge() {
    let img = unpack(TRACKED, "streams");
    let path = charged_files(&img, TRACKED).swap_remove(0);
    for size in [200_000usize, 70_000, 100] {
        fs_ntfs::write::write_named_stream(Path::new(&img), &path, "s1", &vec![0x5A; size])
            .unwrap_or_else(|e| panic!("write {size} bytes to {path}:s1: {e}"));
        assert_in_step(
            &img,
            &path,
            &format!("its stream s1 written to {size} bytes"),
        );
    }

    fs_ntfs::write::write_named_stream(Path::new(&img), &path, "s2", &vec![0xA5; 90_000])
        .unwrap_or_else(|e| panic!("write {path}:s2: {e}"));
    assert_in_step(&img, &path, "a second stream s2 written");
    fs_ntfs::write::delete_named_stream(Path::new(&img), &path, "s2")
        .unwrap_or_else(|e| panic!("delete {path}:s2: {e}"));
    assert_in_step(&img, &path, "its stream s2 deleted");
}

/// Point record `n`'s `$STANDARD_INFORMATION` at `owner`, in the raw image.
fn charge_to(img: &str, n: u64, owner: u32) {
    let mut vol = Vol::read(img);
    let rec = vol.record(n).unwrap();
    let a = attrs(&rec)
        .into_iter()
        .find(|a| a.ty == STANDARD_INFORMATION && !a.non_resident)
        .expect("a resident $STANDARD_INFORMATION");
    let at = vol.offset(n) + a.at + le(&rec, a.at + 0x14, 2) as usize + 0x30;
    assert!(
        at % 512 < 510,
        "the owner id sits under an update-sequence fixup"
    );
    vol.bytes.write(at, &owner.to_le_bytes());
    vol.bytes.copy_to(img);
}

/// One write to a file, as the caller sees it.
type Attempt<'a> = dyn Fn() -> Result<u64, fs_ntfs::error::Error> + 'a;

fn data_of(img: &str, rec: u64) -> Vec<u8> {
    let mut io = PathIo::open_ro(Path::new(img)).unwrap();
    fs_ntfs::read::read_attribute_value(&mut io, rec, AttrType::Data, None).unwrap()
}

#[test]
fn a_write_whose_recharge_cannot_succeed_is_refused_before_its_data_lands() {
    let img = unpack(TRACKED, "unrechargeable");
    let path = charged_files(&img, TRACKED).swap_remove(1);
    let rec = record_of(&img, &path);
    // An owner with no `$Q` entry: the recharge has no usage to move.
    charge_to(&img, rec, 0xDEAD);
    let (data, charge_before, usage_before) = {
        let vol = Vol::read(&img);
        (
            data_of(&img, rec),
            charge(&vol.record(rec).unwrap()),
            usage(&vol).0,
        )
    };
    assert_eq!(charge_before.0, 0xDEAD);
    assert!(!usage_before.contains_key(&0xDEAD));

    let attempts: [(&str, Box<Attempt>); 3] = [
        (
            "a rewrite",
            Box::new(|| {
                fs_ntfs::write::write_file_contents(Path::new(&img), &path, &[0x5A; 200_000])
            }),
        ),
        (
            "a write past the end",
            Box::new(|| fs_ntfs::write::write_at(Path::new(&img), &path, 300_000, b"past the end")),
        ),
        (
            "a truncate",
            Box::new(|| fs_ntfs::write::truncate(Path::new(&img), &path, 1)),
        ),
    ];
    for (what, attempt) in attempts {
        let result = attempt();
        assert!(
            result.is_err(),
            "{what} of {path} was not refused: {result:?}"
        );
        let vol = Vol::read(&img);
        assert_eq!(
            data_of(&img, rec),
            data,
            "{what} was refused with {path}'s data changed"
        );
        assert_eq!(
            charge(&vol.record(rec).unwrap()),
            charge_before,
            "{what} was refused with {path}'s charge changed"
        );
        assert_eq!(
            usage(&vol).0,
            usage_before,
            "{what} was refused with $Q changed"
        );
    }
}

/// The allocated size of the non-resident `$DATA` streams of base record
/// `n`, each read from its first extent wherever it sits: in the base
/// record or in an extension record in use that names `n` as its base.
fn listed_data_allocated(vol: &Vol, n: u64) -> u64 {
    (0..vol.records())
        .filter_map(|m| vol.record(m).map(|rec| (m, rec)))
        .filter(|(m, rec)| *m == n || (le(rec, 0x20, 6) == n && le(rec, 0x16, 2) & 1 != 0))
        .map(|(_, rec)| data_allocated(&rec))
        .sum()
}

/// How many named `$DATA` streams base record `n` has, each counted once,
/// by its first extent or resident value, wherever it sits: Windows charges
/// each one a record of its own beside the file's (see
/// `resident_and_empty_named_streams_each_have_a_record_charge`).
fn listed_named_streams(vol: &Vol, n: u64) -> u64 {
    (0..vol.records())
        .filter_map(|m| vol.record(m).map(|rec| (m, rec)))
        .filter(|(m, rec)| *m == n || (le(rec, 0x20, 6) == n && le(rec, 0x16, 2) & 1 != 0))
        .map(|(_, rec)| {
            attrs(&rec)
                .iter()
                .filter(|a| a.ty == DATA && !a.name.is_empty())
                .filter(|a| !a.non_resident || le(&rec, a.at + 0x10, 8) == 0)
                .count() as u64
        })
        .sum()
}

/// Whether an extension record of base record `n` holds the first extent
/// of the non-resident stream named `name`.
fn first_extent_listed(vol: &Vol, n: u64, name: &str) -> bool {
    (0..vol.records())
        .filter_map(|m| vol.record(m))
        .filter(|rec| le(rec, 0x20, 6) == n && le(rec, 0x16, 2) & 1 != 0)
        .any(|rec| {
            attrs(&rec).iter().any(|a| {
                a.ty == DATA && a.non_resident && a.name == name && le(&rec, a.at + 0x10, 8) == 0
            })
        })
}

/// Set owner `want`'s usage in `$Extend\$Quota:$Q` to `usage` bytes.
fn set_owner_usage(img: &str, want: u32, usage: u64) {
    let mut io = PathIo::open_rw(Path::new(img)).expect("open_rw");
    let rec = fs_ntfs::write::resolve_path_to_record_number_io(&mut io, "/$Extend/$Quota")
        .expect("/$Extend/$Quota");
    let mut edited = false;
    fs_ntfs::mft_io::update_mft_record_io(&mut io, rec, |r| {
        let mut a = le(r, 0x14, 2) as usize;
        while le(r, a, 4) as u32 != 0xFFFF_FFFF {
            let name_len = r[a + 9] as usize;
            let name_at = a + le(r, a + 10, 2) as usize;
            let name: Vec<u16> = (0..name_len)
                .map(|i| le(r, name_at + 2 * i, 2) as u16)
                .collect();
            if le(r, a, 4) as u32 == INDEX_ROOT && String::from_utf16_lossy(&name) == "$Q" {
                let h = a + le(r, a + 0x14, 2) as usize + 0x10;
                let (mut at, end) = (h + le(r, h, 4) as usize, h + le(r, h + 4, 4) as usize);
                while at < end && le(r, at + 12, 2) & 2 == 0 {
                    if le(r, at + 16, 4) as u32 == want {
                        let used = at + le(r, at, 2) as usize + 8;
                        r[used..used + 8].copy_from_slice(&usage.to_le_bytes());
                        edited = true;
                        return Ok(());
                    }
                    at += le(r, at + 8, 2) as usize;
                }
            }
            a += le(r, a + 4, 4) as usize;
        }
        Ok(())
    })
    .expect("rewrite $Quota's record");
    assert!(edited, "owner {want} has a $Q entry");
}

#[test]
fn deleting_a_named_stream_with_an_undercharged_owner_changes_nothing() {
    let img = unpack(TRACKED, "undercharged_delete");
    let parent = "/junction-target";
    let path = "/junction-target/stream-delete.txt";
    fs_ntfs::write::create_file(Path::new(&img), parent, "stream-delete.txt").unwrap();
    fs_ntfs::write::write_named_stream_resident(Path::new(&img), path, "s1", &[0x5A; 100]).unwrap();
    let vol = Vol::read(&img);
    let rec = record_of(&img, path);
    let (owner, _) = charge(&vol.record(rec).unwrap());
    assert_ne!(owner, 0, "{path} is charged to no owner");
    set_owner_usage(&img, owner, 0);
    let before = common::snapshot_image(&img).unwrap();

    let err = fs_ntfs::write::delete_named_stream(Path::new(&img), path, "s1")
        .expect_err("an undercharged owner must refuse the delete");
    assert!(
        err.message().contains("less than"),
        "an undercharged owner is refused: {err}"
    );
    common::assert_image_unchanged(
        &img,
        &before,
        "refused named stream delete changed the volume",
    );
}

#[test]
fn a_listed_files_charge_follows_a_stream_in_its_extension_record() {
    let img = unpack(TRACKED, "listed");
    let path = charged_files(&img, TRACKED).swap_remove(0);
    let n = record_of(&img, &path);
    for i in 1..=6 {
        fs_ntfs::write::write_named_stream(Path::new(&img), &path, &format!("r{i}"), &[i; 600])
            .unwrap_or_else(|e| panic!("write {path}:r{i}: {e}"));
    }
    let vol = Vol::read(&img);
    let base = vol.record(n).unwrap();
    assert!(
        attrs(&base).iter().any(|a| a.ty == ATTRIBUTE_LIST),
        "{path} has no $ATTRIBUTE_LIST after six streams its record cannot hold"
    );

    // r1 sits in an extension record of its own, so growing it there, past
    // what a record holds, and shrinking it again moves a charge that only
    // the $ATTRIBUTE_LIST leads to.
    for size in [200_000usize, 70_000, 300_000, 100] {
        fs_ntfs::write::write_named_stream(Path::new(&img), &path, "r1", &vec![0x5A; size])
            .unwrap_or_else(|e| panic!("write {size} bytes to {path}:r1: {e}"));
        let vol = Vol::read(&img);
        if size > 1_000 {
            assert!(
                first_extent_listed(&vol, n, "r1"),
                "{path}:r1's first extent is not in an extension record"
            );
        }
        let (owner, qc) = charge(&vol.record(n).unwrap());
        assert_ne!(owner, 0, "{path} lost its owner");
        let records = 1 + listed_named_streams(&vol, n);
        assert_eq!(
            qc,
            records * vol.record + listed_data_allocated(&vol, n),
            "{path}:r1 written to {size} bytes: {path} is charged {qc}, not {records} \
             {}-byte records (its own and one per named stream) and the {} bytes its \
             streams have allocated through its $ATTRIBUTE_LIST",
            vol.record,
            listed_data_allocated(&vol, n)
        );
        assert_eq!(
            usage(&vol).0,
            charged(&vol),
            "{path}:r1 written to {size} bytes: an owner's usage in $Q is not what its \
             files are charged"
        );
    }
}

/// Moving a charged file to an owner new to a spilled `$Q` inserts the new
/// owner's `$O` entry and its `$Q` record where the spilled index keeps
/// them, moves the file's charge, and leaves the quota accounting clean.
#[test]
fn an_owner_change_updates_q_when_its_root_is_in_an_extension_record() {
    let img = unpack(SPILLED, "spilled_owner_change");
    let path = charged_files(&img, SPILLED).swap_remove(0);
    let vol = Vol::read(&img);
    let rec = record_of(&img, &path);
    let (old_owner, qc) = charge(&vol.record(rec).unwrap());
    assert!(
        old_owner != 0 && qc != 0,
        "{path} is not charged to an owner"
    );
    let quota = vol.quota_record();
    assert!(
        !attrs(&quota)
            .iter()
            .any(|a| a.ty == INDEX_ROOT && a.name == "$Q"),
        "$Quota holds $Q's root in its base record; this fixture does not prove spilled $Q"
    );
    // S-1-5-21-1586-3-3-4242, a SID this volume's $O does not hold.
    let new_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 99];

    let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
    let plan = fs_ntfs::descriptor_edit::plan_io(
        &mut io,
        &path,
        &[fs_ntfs::descriptor_edit::Edit::SetOwner(new_sid)],
    )
    .unwrap_or_else(|e| panic!("plan owner edit on {path}: {e:?}"));
    fs_ntfs::descriptor_edit::write_io(&mut io, &path, &plan)
        .unwrap_or_else(|e| panic!("write owner edit on {path}: {e:?}"));
    drop(io);

    let vol = Vol::read(&img);
    let (owner, qc_after) = charge(&vol.record(rec).unwrap());
    assert_ne!(
        owner, old_owner,
        "the file's recorded owner id did not follow its new owner SID"
    );
    assert_eq!(qc_after, qc, "the owner change changed the file's charge");

    let mut io = PathIo::open_rw(Path::new(&img)).unwrap();
    let findings: Vec<_> = fs_ntfs::fsck::check_io(&mut io)
        .expect("check_io")
        .findings
        .into_iter()
        .filter(|f| {
            matches!(
                f,
                fs_ntfs::fsck::CheckFinding::QuotaUsageDrift { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaUnreadable { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaChargeDrift { .. }
            )
        })
        .collect();
    assert!(
        findings.is_empty(),
        "owner change on {path} left quota accounting drifted: {findings:?}"
    );
}

/// How many of a view index's keys sit in interior nodes: one more for each
/// split that added a separator.
fn interior_keys(img: &str, index: &str) -> usize {
    let mut io = PathIo::open_ro(Path::new(img)).unwrap();
    let rec = fs_ntfs::read::resolve_path(&mut io, "/$Extend/$Quota").unwrap();
    fs_ntfs::view_index::keys_io(&mut io, rec, index)
        .unwrap()
        .into_iter()
        .filter(|(_, interior)| *interior)
        .count()
}

/// Changing the owner of a charged file on a Windows-made spilled `$Q`
/// volume fills its last leaf until that leaf has to split, writes the
/// split's separator back into the extension record that holds `$Q`'s
/// `$INDEX_ROOT`, and leaves the quota accounting clean.
#[test]
fn an_owner_change_splits_a_full_leaf_of_spilled_q_whose_root_is_in_an_extension_record() {
    let img = unpack(SPILLED, "spilled_q_leaf_split");
    let path = charged_files(&img, SPILLED).swap_remove(0);
    let vol = Vol::read(&img);
    let quota = vol.quota_record();
    assert!(
        !attrs(&quota)
            .iter()
            .any(|a| a.ty == INDEX_ROOT && a.name == "$Q"),
        "$Quota holds $Q's root in its base record; this fixture does not prove spilled $Q"
    );
    let before = interior_keys(&img, fs_ntfs::view_index::QUOTA_INDEX);
    let mut split = false;
    for i in 0..32u32 {
        // SIDs this volume's $O does not hold, one per owner change.
        let mut sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5];
        sid.extend_from_slice(&(0x5151_0000u32 + i).to_le_bytes());
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
        let plan = fs_ntfs::descriptor_edit::plan_io(
            &mut io,
            &path,
            &[fs_ntfs::descriptor_edit::Edit::SetOwner(sid)],
        )
        .unwrap_or_else(|e| panic!("plan owner edit {i} on {path}: {e:?}"));
        fs_ntfs::descriptor_edit::write_io(&mut io, &path, &plan)
            .unwrap_or_else(|e| panic!("write owner edit {i} on {path}: {e:?}"));
        drop(io);
        if interior_keys(&img, fs_ntfs::view_index::QUOTA_INDEX) > before {
            split = true;
            break;
        }
    }
    assert!(
        split,
        "$Q's last leaf never split; this test did not reach the split path"
    );

    let mut io = PathIo::open_rw(Path::new(&img)).unwrap();
    let findings: Vec<_> = fs_ntfs::fsck::check_io(&mut io)
        .expect("check_io")
        .findings
        .into_iter()
        .filter(|f| {
            matches!(
                f,
                fs_ntfs::fsck::CheckFinding::QuotaUsageDrift { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaUnreadable { .. }
                    | fs_ntfs::fsck::CheckFinding::QuotaChargeDrift { .. }
            )
        })
        .collect();
    assert!(
        findings.is_empty(),
        "split owner change on {path} left quota accounting drifted: {findings:?}"
    );
}
