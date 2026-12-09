//! Exporting a rescue archive to a new image (#993, part of #724).
//!
//! The sources are made here, on disk, so the expected image is known
//! before anything is archived: an export is graded against the SHA-256
//! of the source's own bytes, computed with the `sha2` crate, never
//! against this crate's reading of its archive.

use crate::common;
use common::ScratchVolume;

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::rescue::{
    export_manifest_path, export_temp_path, export_to_path, export_with, scan,
    set_before_export_rename, ExportOptions, ReadFailure, RescueSource, ScanOptions,
};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

const SECTOR: u64 = 512;
const SIZE: u64 = 3 * 1024 * 1024 + 7 * SECTOR;
/// The NTFS volumes' size: small, but past `mkfs`'s minimum.
const NTFS_SIZE: u64 = 8 * 1024 * 1024;

/// A source of `SIZE` patterned bytes, kept in a sparse file on disk;
/// reads touching a `bad` sector fail.
struct Source {
    volume: ScratchVolume,
    bad: Vec<u64>,
}

impl Source {
    fn new(bad: Option<u64>) -> Self {
        Self::with_bad(bad.into_iter().collect())
    }

    fn with_bad(bad: Vec<u64>) -> Self {
        let volume = ScratchVolume::new("rescue_export_pattern", SIZE);
        let chunk = common::IMAGE_CHUNK_SIZE as u64;
        let mut at = 0;
        while at < SIZE {
            let end = (at + chunk).min(SIZE);
            let bytes: Vec<u8> = (at..end)
                .map(|i| (i.wrapping_mul(31) ^ (i >> 9)) as u8)
                .collect();
            volume.write(at, &bytes);
            at = end;
        }
        Source { volume, bad }
    }

    /// A clean NTFS volume of `NTFS_SIZE` bytes from `mkfs`, its `bad`
    /// sectors unreadable.
    fn ntfs(tag: &str, bad: Vec<u64>) -> Self {
        let mut volume = ScratchVolume::new(&format!("rescue_export_ntfs_{tag}"), NTFS_SIZE);
        format_filesystem(
            &mut volume,
            NTFS_SIZE,
            4096,
            1024,
            Some("RESCUE"),
            Some(1001),
        )
        .expect("format the volume");
        BlockIo::sync(&mut volume).expect("sync the volume");
        assert!(
            !fsck::is_dirty(volume.path()).expect("read the source's dirty flag"),
            "mkfs left the source volume dirty"
        );
        Source { volume, bad }
    }

    /// The SHA-256 of the source's bytes, read a chunk at a time.
    fn digest(&self) -> [u8; 32] {
        common::image_digest(self.volume.path()).expect("digest the source")
    }

    /// The sector holding `$Volume`'s MFT record (record 3), from the boot
    /// sector's `$MFT` cluster and the 1024-byte records `ntfs` formats.
    fn volume_record_sector(&self) -> u64 {
        let le = |at: usize, n: usize| {
            self.volume
                .read(at as u64, n)
                .iter()
                .rev()
                .fold(0u64, |v, &b| (v << 8) | u64::from(b))
        };
        let cluster = le(0x0B, 2) * le(0x0D, 1);
        (le(0x30, 8) * cluster + 3 * 1024) / SECTOR
    }
}

impl RescueSource for Source {
    fn size(&self) -> u64 {
        self.volume.len()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ReadFailure> {
        let end = offset + buf.len() as u64;
        for &bad in &self.bad {
            if offset < (bad + 1) * SECTOR && bad * SECTOR < end {
                return Err(ReadFailure::Unreadable(format!(
                    "injected bad sector {bad}"
                )));
            }
        }
        fs_core::BlockRead::read_at(&self.volume, offset, buf)
            .expect("image range is within the file");
        Ok(())
    }
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_of(path: &Path) -> String {
    hex(&common::image_digest(path).expect("digest the file"))
}

fn archive_of(source: &mut Source, name: &str) -> PathBuf {
    let archive = PathBuf::from(common::temp_image_path(name));
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&archive)
        .expect("create the archive");
    scan(source, &mut out, ScanOptions::default()).expect("scan the source");
    archive
}

#[test]
fn a_complete_archive_exports_to_an_image_equal_to_its_source() {
    let mut source = Source::new(None);
    let expected = hex(&source.digest());
    let archive = archive_of(&mut source, "rescue_export_complete");
    let archived = sha256_of(&archive);
    let image = PathBuf::from(common::temp_image_path("rescue_export_complete_image"));

    let report = export_to_path(&archive, &image).expect("a complete archive exports");

    assert_eq!(report.bytes, SIZE);
    assert_eq!(hex(&report.sha256), expected, "the reported SHA-256");
    assert_eq!(sha256_of(&image), expected, "the exported image's SHA-256");
    assert!(
        !export_temp_path(&image).exists(),
        "the temporary file is left behind"
    );
    assert_eq!(sha256_of(&archive), archived, "the archive changed");
}

#[test]
fn an_archive_with_an_unreadable_span_is_refused_and_nothing_is_created() {
    let bad = 4100;
    let mut source = Source::new(Some(bad));
    let archive = archive_of(&mut source, "rescue_export_incomplete");
    let archived = sha256_of(&archive);
    let image = PathBuf::from(common::temp_image_path("rescue_export_incomplete_image"));

    let err = export_to_path(&archive, &image).expect_err("an incomplete archive is refused");

    let span = format!("{}+{}", bad * SECTOR, SECTOR);
    assert!(
        err.contains(&span),
        "the refusal names the first missing span {span}: {err}"
    );
    assert!(
        !image.exists(),
        "an image was created for an incomplete archive"
    );
    assert!(
        !export_temp_path(&image).exists(),
        "a temporary file was created beside it"
    );
    assert_eq!(sha256_of(&archive), archived, "the archive changed");
}

#[test]
fn an_existing_destination_is_refused_and_left_unchanged() {
    let mut source = Source::new(None);
    let archive = archive_of(&mut source, "rescue_export_existing");
    let image = PathBuf::from(common::temp_image_path("rescue_export_existing_image"));
    fs::write(&image, b"already here").expect("write the destination");

    let err = export_to_path(&archive, &image).expect_err("an existing destination is refused");

    assert!(err.contains("exists"), "{err}");
    assert_eq!(
        fs::read(&image).expect("read the destination"),
        b"already here"
    );
    assert!(
        !export_temp_path(&image).exists(),
        "a temporary file was created beside it"
    );
}

#[test]
fn a_destination_created_after_the_last_check_is_never_replaced() {
    let mut source = Source::new(None);
    let archive = archive_of(&mut source, "rescue_export_raced");
    let image = PathBuf::from(common::temp_image_path("rescue_export_raced_image"));
    let _ = fs::remove_file(&image);
    let _ = fs::remove_file(export_temp_path(&image));
    // The file another writer creates there between the export's last
    // check and its move into place.
    let raced = image.clone();
    set_before_export_rename(Some(Box::new(move |destination: &Path| {
        assert_eq!(destination, raced, "the hook names the destination");
        fs::write(destination, b"created during the export").expect("create the destination");
    })));

    let result = export_to_path(&archive, &image);
    set_before_export_rename(None);

    let err = result.expect_err("a destination created before the move is refused");
    assert!(err.contains(&image.display().to_string()), "{err}");
    assert_eq!(
        fs::read(&image).expect("read the destination"),
        b"created during the export",
        "the file created at the destination was replaced"
    );
    assert!(
        !export_temp_path(&image).exists(),
        "the temporary file was left beside it"
    );
}

/// The `(offset, length)` spans an error manifest lists, one per line
/// that is not a `#` comment.
fn manifest_spans(path: &Path) -> Vec<(u64, u64)> {
    fs::read_to_string(path)
        .expect("read the manifest")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let mut fields = line.split_whitespace();
            let mut next = || {
                fields
                    .next()
                    .and_then(|f| f.parse::<u64>().ok())
                    .unwrap_or_else(|| panic!("a manifest line is not 'offset length': {line}"))
            };
            (next(), next())
        })
        .collect()
}

#[test]
fn an_incomplete_archive_exported_on_request_zeroes_its_missing_spans_and_lists_them() {
    let bad = vec![300, 4100, 5000];
    let mut source = Source::with_bad(bad.clone());
    let expected_bytes = source.volume.clone();
    for &sector in &bad {
        expected_bytes.write(sector * SECTOR, &vec![0; SECTOR as usize]);
    }
    let expected = hex(&common::image_digest(expected_bytes.path()).expect("digest the copy"));
    let spans: Vec<(u64, u64)> = bad.iter().map(|&s| (s * SECTOR, SECTOR)).collect();
    let archive = archive_of(&mut source, "rescue_export_on_request");
    let archived = sha256_of(&archive);
    let image = PathBuf::from(common::temp_image_path("rescue_export_on_request_image"));
    let manifest = export_manifest_path(&image);

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("an incomplete archive exports when asked to");

    assert!(!report.is_complete(), "the report calls the image complete");
    assert_eq!(report.missing, spans, "the reported missing spans");
    assert_eq!(report.bytes, SIZE);
    assert_eq!(hex(&report.sha256), expected, "the reported SHA-256");
    assert_eq!(
        sha256_of(&image),
        expected,
        "the image is not the source with exactly the injected sectors zeroed"
    );
    assert_eq!(manifest_spans(&manifest), spans, "the manifest's spans");
    assert!(
        !export_temp_path(&image).exists(),
        "the temporary file is left behind"
    );
    assert_eq!(sha256_of(&archive), archived, "the archive changed");
}

#[test]
fn a_complete_archive_exported_with_the_opt_in_reports_complete_and_writes_no_manifest() {
    let mut source = Source::new(None);
    let expected = hex(&source.digest());
    let archive = archive_of(&mut source, "rescue_export_opt_in_complete");
    let image = PathBuf::from(common::temp_image_path(
        "rescue_export_opt_in_complete_image",
    ));

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("a complete archive exports");

    assert!(
        report.is_complete(),
        "a complete export reports missing spans"
    );
    assert!(report.missing.is_empty());
    assert_eq!(sha256_of(&image), expected, "the exported image's SHA-256");
    assert!(
        !export_manifest_path(&image).exists(),
        "a complete export wrote an error manifest"
    );
}

#[test]
fn an_incomplete_ntfs_export_sets_the_volume_dirty_flag() {
    // A free sector well past the metadata `mkfs` lays down, and not the
    // last one, which holds the backup boot sector.
    let bad = NTFS_SIZE / SECTOR - 16;
    let mut source = Source::ntfs("incomplete", vec![bad]);
    let archive = archive_of(&mut source, "rescue_export_ntfs_incomplete");
    let image = PathBuf::from(common::temp_image_path(
        "rescue_export_ntfs_incomplete_image",
    ));

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("an incomplete archive exports when asked to");

    assert_eq!(report.missing, vec![(bad * SECTOR, SECTOR)]);
    assert!(
        fsck::is_dirty(&image).expect("read the image's dirty flag"),
        "an incomplete export left the volume clean for Windows to trust"
    );
    assert_eq!(
        sha256_of(&image),
        hex(&report.sha256),
        "the reported SHA-256 is not the image's, dirty flag included"
    );
}

#[test]
fn a_complete_ntfs_export_leaves_the_dirty_flag_as_the_source_had_it() {
    let mut source = Source::ntfs("complete", Vec::new());
    let expected = hex(&source.digest());
    let archive = archive_of(&mut source, "rescue_export_ntfs_complete");
    let image = PathBuf::from(common::temp_image_path("rescue_export_ntfs_complete_image"));

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("a complete archive exports");

    assert!(report.is_complete());
    assert_eq!(sha256_of(&image), expected, "the export changed the volume");
    assert!(!fsck::is_dirty(&image).expect("read the image's dirty flag"));
}

#[test]
fn an_incomplete_export_missing_the_volume_record_says_the_flag_is_unset() {
    let mut source = Source::ntfs("no_volume_record", Vec::new());
    let bad = source.volume_record_sector();
    source.bad = vec![bad];
    let expected = {
        let bytes = source.volume.clone();
        bytes.write(bad * SECTOR, &vec![0; SECTOR as usize]);
        hex(&common::image_digest(bytes.path()).expect("digest the copy"))
    };
    let archive = archive_of(&mut source, "rescue_export_ntfs_no_volume_record");
    let image = PathBuf::from(common::temp_image_path(
        "rescue_export_ntfs_no_volume_record_image",
    ));

    export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("an incomplete archive exports when asked to");

    assert_eq!(
        sha256_of(&image),
        expected,
        "the export fabricated bytes in the missing $Volume record"
    );
    let manifest = fs::read_to_string(export_manifest_path(&image)).expect("read the manifest");
    assert!(
        manifest
            .lines()
            .any(|l| l.starts_with('#') && l.contains("dirty flag is not set")),
        "the manifest does not say the dirty flag could not be set:\n{manifest}"
    );
}

/// The owner field of every error manifest line that is not a `#`
/// comment: what follows its `offset length`, empty for a span with none.
fn manifest_owners(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read the manifest")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            line.split_whitespace()
                .skip(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

#[test]
fn a_missing_span_inside_an_mft_record_names_that_record_and_one_outside_names_none() {
    // `volume_record_sector` places record 3 from the boot sector's own
    // fields; a free sector near the end is in no MFT record.
    let probe = Source::ntfs("owner_probe", Vec::new());
    let record = probe.volume_record_sector();
    let free = NTFS_SIZE / SECTOR - 16;
    let mut source = Source::ntfs("owner", vec![record, free]);
    let archive = archive_of(&mut source, "rescue_export_ntfs_owner");
    let image = PathBuf::from(common::temp_image_path("rescue_export_ntfs_owner_image"));

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("an incomplete archive exports when asked to");

    assert_eq!(
        report.missing,
        vec![(record * SECTOR, SECTOR), (free * SECTOR, SECTOR)]
    );
    assert_eq!(
        report.mft_records,
        vec![vec![3], Vec::new()],
        "the MFT records each missing span covers"
    );
    assert_eq!(
        manifest_owners(&export_manifest_path(&image)),
        vec!["records=3".to_string(), String::new()],
        "the manifest names record 3 for its span and no owner for the free one"
    );
}

#[test]
fn an_export_missing_the_mft_record_itself_names_no_owner() {
    // Record 0 maps the MFT; without it no span can be placed in a record,
    // so none is guessed, not even record 0's own.
    let probe = Source::ntfs("owner_mft_probe", Vec::new());
    let mft = probe.volume_record_sector() - 3 * 1024 / SECTOR;
    let mut source = Source::ntfs("owner_mft", vec![mft]);
    let archive = archive_of(&mut source, "rescue_export_ntfs_owner_mft");
    let image = PathBuf::from(common::temp_image_path(
        "rescue_export_ntfs_owner_mft_image",
    ));

    let report = export_with(
        &archive,
        &image,
        ExportOptions {
            allow_incomplete: true,
        },
    )
    .expect("an incomplete archive exports when asked to");

    assert_eq!(report.missing, vec![(mft * SECTOR, SECTOR)]);
    assert_eq!(report.mft_records, vec![Vec::<u64>::new()]);
    assert_eq!(
        manifest_owners(&export_manifest_path(&image)),
        vec![String::new()]
    );
}
