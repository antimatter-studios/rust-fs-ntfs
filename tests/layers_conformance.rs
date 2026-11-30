//! rust-fs-core's salvage conformance set (`fs_core::layers::conformance::
//! salvage`) run against [`NtfsAdapter`], and the strict API it is judged
//! beside: [`NtfsVolume::open`] and the file layer reading every file (#1385).
//!
//! The images are volumes this crate's `mkfs` makes and its write path
//! fills, in a sparse file on disk: a healthy one holding a deleted file, as
//! Windows leaves one (the record kept, its in-use flag clear), and damaged
//! cases, each an [`Overlay`] of its damage over the healthy file, with the
//! evidence the set requires it to show:
//!
//! - a boot sector with its signature broken: a `Signature` finding;
//! - a file's record with a torn update sequence: a candidate whose
//!   integrity failed;
//! - a file's record on sectors that cannot be read: an `Unreadable`
//!   finding.
//!
//! The Windows-made volume is judged by `tests/layers_windows.rs`.

use crate::common;

use common::ScratchVolume;
use fs_core::layers::conformance::salvage::{
    run_sources, DamagedSource, Evidence, Overlay, SourceDriver,
};
use fs_core::layers::{DamageKind, Extent, FileAPI, NodeKind, OpenVolume};
use fs_core::BlockRead;
use fs_ntfs::file::NtfsFileAPI;
use fs_ntfs::layers::{LayerError, NtfsAdapter, NtfsVolume};
use fs_ntfs::mft_io::parse_boot_sector;
use fs_ntfs::volume::{NtfsVolumeAPI, Volume};
use std::sync::{Arc, OnceLock};

const SIZE: u64 = 16 * 1024 * 1024;

fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i as u8).wrapping_mul(37) ^ seed)
        .collect()
}

/// The healthy volume, and the record number of the live file `kept.bin`.
fn healthy() -> (Arc<ScratchVolume>, u64) {
    let mut disk = ScratchVolume::new("layers-conformance", SIZE);
    fs_ntfs::mkfs::format_filesystem(&mut disk, SIZE, 4096, 1024, Some("LAYERS"), Some(7)).unwrap();
    let disk = Arc::new(disk);
    let volume = Volume::open_writable(Arc::clone(&disk)).unwrap();
    volume.create_directory("/", "docs").unwrap();
    let kept = volume.create_file("/docs", "kept.bin").unwrap();
    volume
        .write_file_at("/docs/kept.bin", 0, &pattern(1, 20000))
        .unwrap();
    volume.create_file("/", "small.txt").unwrap();
    volume
        .write_file_at("/small.txt", 0, b"resident bytes")
        .unwrap();
    volume.create_file("/", "gone.bin").unwrap();
    volume
        .write_file_at("/gone.bin", 0, &pattern(2, 9000))
        .unwrap();
    volume.remove_file("/gone.bin").unwrap();
    NtfsVolumeAPI::flush(&volume).unwrap();
    drop(volume);
    (disk, kept)
}

fn record_offset(image: &dyn BlockRead, number: u64) -> u64 {
    let mut sector = [0; 512];
    image.read_at(0, &mut sector).unwrap();
    let boot = parse_boot_sector(&sector).unwrap();
    boot.mft_lcn * boot.cluster_size + number * boot.file_record_size
}

/// The record number of `kept.bin`, which `healthy` learns when it builds
/// the volume that `damaged` is handed.
#[derive(Default)]
struct NtfsDriver {
    kept: OnceLock<u64>,
}

impl SourceDriver for NtfsDriver {
    type Adapter = NtfsAdapter;
    type StrictError = String;

    fn salvage(&self, source: &dyn BlockRead) -> NtfsAdapter {
        NtfsAdapter::from_source(source)
    }

    fn strict(&self, source: Arc<dyn BlockRead>) -> Result<(), String> {
        let volume = NtfsVolume::open(source).map_err(|e| e.to_string())?;
        let mut pending = vec![volume.root().map_err(|e: LayerError| e.to_string())?];
        while let Some(directory) = pending.pop() {
            for entry in volume.read_dir(&directory).map_err(|e| e.to_string())? {
                if entry.kind == NodeKind::Directory {
                    pending.push(entry.node);
                } else {
                    let mut sink = Vec::new();
                    volume
                        .copy_to(&entry.node, &mut sink)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }

    fn healthy(&self) -> Arc<dyn BlockRead> {
        let (disk, kept) = healthy();
        let known = *self.kept.get_or_init(|| kept);
        assert_eq!(
            known, kept,
            "every healthy volume puts kept.bin in one record"
        );
        disk
    }

    fn damaged(&self, healthy: &Arc<dyn BlockRead>) -> Vec<DamagedSource> {
        let kept = *self.kept.get().expect("the healthy volume is built first");
        let at = record_offset(healthy.as_ref(), kept);
        let mut torn = [0; 1];
        healthy.read_at(at + 510, &mut torn).unwrap();
        let boot = Overlay::new(Arc::clone(healthy)).patch(3, *b"NOTNTFS ");
        let torn = Overlay::new(Arc::clone(healthy)).patch(at + 510, [torn[0] ^ 0xff]);
        vec![
            DamagedSource::new(
                "boot signature",
                Arc::new(boot),
                Evidence::Damage(DamageKind::Signature),
            ),
            DamagedSource::new("torn record", Arc::new(torn), Evidence::FailedCandidate),
            DamagedSource::new(
                "unreadable record",
                Arc::clone(healthy),
                Evidence::Damage(DamageKind::Unreadable),
            )
            .unreadable(Extent::new(at, 1024)),
        ]
    }
}

#[test]
fn the_salvage_adapter_passes_the_core_conformance_set() {
    run_sources(&NtfsDriver::default()).assert_conforms();
}

#[test]
fn the_healthy_volume_passes_the_core_checks() {
    use fs_core::layers::conformance::{self, Expected, Limits};
    let (disk, _) = healthy();
    let volume = NtfsVolume::open(disk).unwrap();
    conformance::check_healthy(
        &volume,
        &[
            Expected::file("/docs/kept.bin", &pattern(1, 20000)),
            Expected::file("/small.txt", b"resident bytes"),
            Expected::directory("/docs"),
            Expected::absent("/gone.bin"),
        ],
        &Limits::default(),
    )
    .assert_passed();
    conformance::check_files_against_candidates(&volume, &Limits::default()).assert_passed();
}
