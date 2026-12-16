//! `$MFT` grows on a volume whose free space is fragmented (#1585, STRUCT-01).
//!
//! Growth needs room for 64 records. It used to take that room only as one
//! contiguous free run, so a volume with plenty of free clusters, none of
//! them in a run that long, refused every new file once `$MFT` was full.
//! Windows grows `$MFT` in as many runs as the free space takes; so does
//! this crate now, appending each run to `$MFT`'s `$DATA` map.

use crate::common;

use crate::common::counted_saves;

use counted_saves::UnsyncedIo;
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::mft_bitmap::{self, MftBitmap};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{bitmap, fsck, mft_io, write};
use std::fs::File;
use std::path::Path;

const VOL_SIZE: u64 = 16 * 1024 * 1024;
const CLUSTER: u32 = 4096;
const FIRST_USER_RECORD: u64 = 24;

/// A fresh volume whose `$MFT` records from 24 up all hold files, and
/// whose free clusters are every second one: no two free clusters touch.
///
/// Returns the clusters the fixture took to fragment the free space, which
/// no file owns: a test gives them back before the volume is checked.
fn full_mft_on_fragmented_free_space(tag: &str) -> (UnsyncedIo, MftBitmap, Vec<u64>, String) {
    let img = common::temp_image_path(format!("mft_frag_{tag}"));
    static FORMATTED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    counted_saves::copy_image_seed(&FORMATTED, &img, |seed| {
        let f = File::create(seed).expect("create image");
        f.set_len(VOL_SIZE).expect("set_len");
        drop(f);
        let mut io = UnsyncedIo::open_scratch(Path::new(seed)).expect("open_rw");
        format_filesystem(&mut io, VOL_SIZE, CLUSTER, CLUSTER, Some("FRAG"), Some(7))
            .expect("format_filesystem");
    })
    .expect("copy formatted seed");
    let mut io = UnsyncedIo::open_scratch(Path::new(&img)).expect("open_rw");
    let bm = mft_bitmap::locate_io(&mut io).expect("locate $MFT:$Bitmap");
    // Real files, so every record in use is one the checker can read.
    let free: u64 = (FIRST_USER_RECORD..bm.record_limit())
        .filter(|&n| !mft_bitmap::is_allocated_io(&mut io, &bm, n).expect("read a bit"))
        .count() as u64;
    for i in 0..free {
        write::create_file_io(&mut io, "/", &format!("fill{i:03}")).expect("fill $MFT");
    }
    let full = mft_bitmap::locate_io(&mut io).expect("locate $MFT:$Bitmap");
    assert_eq!(full.records, bm.records, "filling $MFT grew it early");
    let volume = bitmap::locate_bitmap_io(&mut io).expect("locate $Bitmap");
    let mut filler = Vec::new();
    let mut lcn = 0;
    while lcn < volume.total_bits {
        if !bitmap::is_allocated_io(&mut io, &volume, lcn).expect("read a cluster bit") {
            bitmap::allocate_io(&mut io, &volume, lcn, 1).expect("take a cluster");
            filler.push(lcn);
            lcn += 1; // the next one stays free
        }
        lcn += 1;
    }
    assert!(
        bitmap::find_free_run_io(&mut io, &volume, 2, 0)
            .expect("search")
            .is_none(),
        "the fixture left two free clusters side by side"
    );
    (io, bm, filler, img)
}

fn mft_runs(io: &mut impl BlockIo) -> Vec<DataRun> {
    let (_, record) = mft_io::read_mft_record_io(io, 0).expect("read record 0");
    let data = attr_io::find_attribute(&record, AttrType::Data, None).expect("$MFT:$DATA");
    let start = data.attr_offset
        + data
            .non_resident_mapping_pairs_offset
            .expect("non-resident $MFT:$DATA") as usize;
    data_runs::decode_runs(&record[start..data.attr_offset + data.attr_length])
        .expect("decode $MFT's run list")
}

#[derive(Clone, Copy, Debug)]
enum PublishFault {
    PrimarySync,
    MirrorWrite,
}

struct FaultyPublish<'a> {
    inner: &'a mut UnsyncedIo,
    primary_at: u64,
    mirror_at: u64,
    fault: PublishFault,
    primary_written: bool,
    failed: bool,
}

impl BlockIo for FaultyPublish<'_> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.inner.read_exact_at(offset, buf)
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        if !self.failed
            && offset == self.mirror_at
            && matches!(self.fault, PublishFault::MirrorWrite)
        {
            assert!(self.primary_written, "mirror write preceded primary write");
            self.failed = true;
            return Err("injected MFT mirror write failure".into());
        }
        self.inner.write_all_at(offset, buf)?;
        self.primary_written |= offset == self.primary_at;
        Ok(())
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn sync(&mut self) -> Result<(), String> {
        if !self.failed && self.primary_written && matches!(self.fault, PublishFault::PrimarySync) {
            self.failed = true;
            return Err("injected MFT primary sync failure".into());
        }
        self.inner.sync()
    }
}

#[test]
fn failed_mft_publication_restores_the_run_list_before_releasing_clusters() {
    for (tag, fault) in [
        ("primary_sync", PublishFault::PrimarySync),
        ("mirror_write", PublishFault::MirrorWrite),
    ] {
        let (mut io, before, _, path) = full_mft_on_fragmented_free_space(tag);
        let runs = mft_runs(&mut io);
        let volume = bitmap::locate_bitmap_io(&mut io).expect("locate $Bitmap");
        let free = bitmap::count_free_io(&mut io, &volume).expect("count free clusters");
        let primary_at = before.params.mft_lcn * before.params.cluster_size;
        let mirror_at = before.params.mft_mirror_offset().expect("mirror offset");
        let mut faulty = FaultyPublish {
            inner: &mut io,
            primary_at,
            mirror_at,
            fault,
            primary_written: false,
            failed: false,
        };
        let error = write::create_file_io(&mut faulty, "/", "f").expect_err("publication failed");
        assert!(
            faulty.failed,
            "the {fault:?} injection did not run: {error:?}"
        );
        io.persist().expect("persist after the fault");
        drop(io);

        let mut reopened = PathIo::open_ro(Path::new(&path)).expect("reopen the image");
        let found = mft_runs(&mut reopened);
        for run in &found {
            let lcn = run.lcn.expect("$MFT is allocated");
            for cluster in lcn..lcn + run.length {
                assert!(
                    bitmap::is_allocated_io(&mut reopened, &volume, cluster).unwrap(),
                    "{fault:?}: $MFT names free cluster {cluster}"
                );
            }
        }
        assert_eq!(found, runs, "{fault:?}: rollback restores the old run list");
        assert_eq!(bitmap::count_free_io(&mut reopened, &volume).unwrap(), free);
        let mut primary = vec![0; before.params.file_record_size as usize];
        let mut mirror = primary.clone();
        reopened.read_exact_at(primary_at, &mut primary).unwrap();
        reopened.read_exact_at(mirror_at, &mut mirror).unwrap();
        assert_eq!(
            primary, mirror,
            "{fault:?}: the two copies agree after rollback"
        );
    }
}

#[test]
fn a_full_mft_grows_into_fragmented_free_space() {
    let (mut io, before, filler, _) = full_mft_on_fragmented_free_space("grow");
    let runs_before = mft_runs(&mut io);
    let volume = bitmap::locate_bitmap_io(&mut io).expect("locate $Bitmap");
    let free_before = bitmap::count_free_io(&mut io, &volume).expect("count free clusters");

    let rec = write::create_file_io(&mut io, "/", "f").expect("create /f on a fragmented volume");
    assert!(
        rec >= before.record_limit(),
        "/f was given record {rec}, below the {} $MFT held",
        before.record_limit()
    );
    write::write_file_contents_io(&mut io, "/f", b"grown").expect("write /f");

    let grown = mft_bitmap::locate_io(&mut io).expect("locate the grown bitmap");
    assert_eq!(
        grown.records,
        before.records + 64,
        "$MFT grew by 64 records"
    );
    let runs_after = mft_runs(&mut io);
    let added = &runs_after[runs_before.len()..];
    let cluster_count: u64 = added.iter().map(|r| r.length).sum();
    assert_eq!(
        cluster_count,
        64 * grown.params.file_record_size / grown.params.cluster_size,
        "the runs added to $MFT hold exactly 64 records: {added:?}"
    );
    assert!(
        added.len() > 1,
        "with no two free clusters adjacent, $MFT grew in one run: {added:?}"
    );
    let mut vcn = runs_before
        .iter()
        .map(|r| r.starting_vcn + r.length)
        .max()
        .unwrap();
    for run in added {
        assert_eq!(run.starting_vcn, vcn, "the added runs follow on: {added:?}");
        let lcn = run.lcn.expect("an added run is not sparse");
        for c in lcn..lcn + run.length {
            assert!(
                bitmap::is_allocated_io(&mut io, &volume, c).expect("read a cluster bit"),
                "cluster {c} of $MFT's growth is free in $Bitmap"
            );
        }
        vcn += run.length;
    }
    let free_after = bitmap::count_free_io(&mut io, &volume).expect("count free clusters");
    assert!(
        free_before - free_after >= cluster_count,
        "{cluster_count} clusters went to $MFT, but $Bitmap lost only {}",
        free_before - free_after
    );
    for lcn in filler {
        bitmap::free_io(&mut io, &volume, lcn, 1).expect("give a filler cluster back");
    }
    io.sync().expect("sync");
    let report = fsck::check_io(&mut io).expect("check the volume");
    assert!(
        report.findings.is_empty(),
        "the grown volume is unclean: {:?}",
        report.findings
    );
}

/// With fewer free clusters than 64 records need, scattered or not, growth
/// is refused as no space and changes neither `$Bitmap` nor record zero.
#[test]
fn growth_without_enough_free_clusters_is_refused_unchanged() {
    let (mut io, before, _, _) = full_mft_on_fragmented_free_space("exhausted");
    let volume = bitmap::locate_bitmap_io(&mut io).expect("locate $Bitmap");
    let need = 64 * before.params.file_record_size / before.params.cluster_size;
    // Leave need - 1 free clusters, each alone.
    let mut free = bitmap::count_free_io(&mut io, &volume).expect("count free clusters");
    let mut lcn = 0;
    while free >= need {
        if !bitmap::is_allocated_io(&mut io, &volume, lcn).expect("read a cluster bit") {
            bitmap::allocate_io(&mut io, &volume, lcn, 1).expect("take a cluster");
            free -= 1;
        }
        lcn += 1;
    }
    let (_, record0_before) = mft_io::read_mft_record_io(&mut io, 0).expect("read record 0");
    let free_before = bitmap::count_free_io(&mut io, &volume).expect("count free clusters");

    let err = write::create_file_io(&mut io, "/", "f").expect_err("no room for $MFT to grow");
    let message: String = err.into();
    assert!(
        message.contains("free clusters for $MFT growth"),
        "the refusal does not name $MFT growth: {message}"
    );
    let (_, record0_after) = mft_io::read_mft_record_io(&mut io, 0).expect("read record 0");
    assert_eq!(
        record0_before, record0_after,
        "a refused growth changed record zero"
    );
    assert_eq!(
        bitmap::count_free_io(&mut io, &volume).expect("count free clusters"),
        free_before,
        "a refused growth kept clusters"
    );
}
