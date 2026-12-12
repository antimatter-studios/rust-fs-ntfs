//! No salvage, rescue or acquisition path opens its source writable (#1588).
//!
//! The source is an image file whose permissions the operating system marks
//! read-only, opened by each path the way a caller would hand it a device:
//!
//! * salvage, through a `fs_core::BlockRead` over a `File::open` handle, so
//!   a write could only come from the path reopening the file itself;
//! * `$LogFile` and change journal evidence, over the same handle;
//!   `tests/journal_evidence_readonly.rs` walks Windows' own logs and
//!   journals through a reader that cannot write;
//! * `fs.ntfs SOURCE rescue ARCHIVE`, and its `--resume`, through the binary,
//!   which opens the path itself.
//!
//! Each path must succeed over that source, and the source's SHA-256 and
//! read-only mode must be what they were before it ran.
//!
//! Every byte salvage rebuilds is also graded against what the test wrote,
//! so the walk is shown to have read the file and not stopped short. That is
//! self-consistency only; Windows grades salvaged bytes in
//! `tests/salvage_streams_windows.rs` and `tests/layers_windows.rs`.

use crate::common;

use fs_core::layers::{OpenVolume, PrimitiveAPI, WalkEnd};
use fs_ntfs::evidence::{logfile_state, read_logfile, usn_journal_state};
use fs_ntfs::layers::NtfsVolume;
use fs_ntfs::write;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const VOL: u64 = 16 << 20;

/// The image file, opened with `File::open` and read a span at a time. The
/// handle cannot write, and the file's mode refuses a writable reopen.
struct ReadOnlyFile {
    file: Mutex<File>,
    size: u64,
}

impl ReadOnlyFile {
    fn open(path: &Path) -> Self {
        let file = File::open(path).expect("open the source read-only");
        let size = file.metadata().unwrap().len();
        Self {
            file: Mutex::new(file),
            size,
        }
    }
}

impl fs_core::BlockRead for ReadOnlyFile {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        if offset
            .checked_add(output.len() as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(fs_core::Error::OutOfBounds {
                offset,
                len: output.len() as u64,
                size: self.size,
            });
        }
        let mut file = self.file.lock().unwrap();
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(output))
            .map_err(fs_core::Error::Io)
    }

    fn size_bytes(&self) -> u64 {
        self.size
    }
}

fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed ^ (i >> 8) as u8)
        .collect()
}

/// A source image the operating system marks read-only, removed (after its
/// mode is restored) when dropped.
struct Source {
    path: PathBuf,
    /// `(record, stream, bytes)` for each stream the test wrote.
    written: Vec<(u64, &'static str, Vec<u8>)>,
}

impl Source {
    fn new(tag: &str) -> Self {
        let path = PathBuf::from(common::temp_image_path(format!("read_only_sources_{tag}")));
        File::create(&path).unwrap().set_len(VOL).unwrap();
        let mut io = fs_ntfs::block_io::PathIo::open_rw(&path).unwrap();
        fs_ntfs::mkfs::format_filesystem(&mut io, VOL, 4096, 1024, Some("SOURCE"), Some(3))
            .unwrap();
        let mut written = Vec::new();
        write::mkdir_io(&mut io, "/", "docs").unwrap();
        let kept = write::create_file_io(&mut io, "/docs", "kept.bin").unwrap();
        let contents = pattern(1, 20000);
        write::write_file_contents_io(&mut io, "/docs/kept.bin", &contents).unwrap();
        written.push((kept, "", contents));
        let named = pattern(2, 9000);
        write::write_named_stream_io(&mut io, "/docs/kept.bin", "large", &named).unwrap();
        written.push((kept, "large", named));
        let small = write::create_file_io(&mut io, "/", "small").unwrap();
        write::write_file_contents_io(&mut io, "/small", b"resident").unwrap();
        written.push((small, "", b"resident".to_vec()));
        drop(io);

        let mut mode = std::fs::metadata(&path).unwrap().permissions();
        mode.set_readonly(true);
        std::fs::set_permissions(&path, mode).unwrap();
        Self { path, written }
    }

    fn str(&self) -> &str {
        self.path.to_str().unwrap()
    }

    /// The source's SHA-256 and whether it is still read-only.
    fn state(&self) -> (String, bool) {
        (
            common::sha256_file(&self.path).unwrap(),
            std::fs::metadata(&self.path)
                .unwrap()
                .permissions()
                .readonly(),
        )
    }

    /// Whether the operating system refuses this process a writable open of
    /// the source. Root, and some filesystems, ignore the mode; there the
    /// handle's own read-only mode and the hash still hold the line.
    fn refuses_writers(&self) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .is_err()
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.path) {
            let mut mode = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            mode.set_readonly(false);
            let _ = std::fs::set_permissions(&self.path, mode);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[test]
fn salvage_over_a_read_only_source_rebuilds_every_stream_and_leaves_it_unchanged() {
    let source = Source::new("salvage");
    let before = source.state();
    assert!(before.1, "the source is marked read-only");
    let _ = source.refuses_writers();

    {
        let volume = NtfsVolume::open_for_salvage(ReadOnlyFile::open(&source.path))
            .expect("open for salvage over a read-only source");
        let salvage = volume.salvage().unwrap();
        let found = salvage.all_candidates().unwrap();
        for (record, stream, bytes) in &source.written {
            let path = format!("record {record}");
            let candidate = found
                .iter()
                .find(|c| {
                    !c.detail.carved && c.detail.stream == *stream && c.detail.record == *record
                })
                .unwrap_or_else(|| panic!("no live candidate for {path}:{stream:?}"));
            let walk = salvage.walk_extents(candidate).unwrap();
            assert_eq!(walk.end, WalkEnd::Complete, "{path}:{stream:?}");
            let mut rebuilt = Vec::new();
            let report = salvage.materialize(&walk.plan(), &mut rebuilt).unwrap();
            assert!(report.ranges.iter().all(|range| range.readable));
            assert_eq!(&rebuilt, bytes, "{path}:{stream:?} rebuilt from its walk");
        }
        salvage
            .rebuild_tree(&found)
            .expect("rebuild the tree over a read-only source");
    }

    assert_eq!(source.state(), before, "salvage changed its source");
}

#[test]
fn journal_evidence_over_a_read_only_source_leaves_it_unchanged() {
    let source = Source::new("evidence");
    let before = source.state();

    {
        let device = ReadOnlyFile::open(&source.path);
        logfile_state(&device).expect("$LogFile state over a read-only source");
        // This crate's mkfs writes a version 1 log, which `walk_logfile`
        // refuses by design (#1159); its bytes still read whole.
        let log = read_logfile(&device).expect("read $LogFile over a read-only source");
        assert!(log.offset > 0 && !log.bytes.is_empty());
        // A fresh volume has no change journal; reading that answer must
        // still not need a writable source.
        let _ = usn_journal_state(&device);
    }

    assert_eq!(source.state(), before, "evidence changed its source");
}

#[test]
fn a_rescue_and_its_resume_over_a_read_only_source_leave_it_unchanged() {
    let source = Source::new("rescue");
    let before = source.state();
    let archive = common::temp_image_path("read_only_sources_rescue.ntrescue");
    let _ = std::fs::remove_file(&archive);

    let rescue = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_rust-fs-ntfs"))
            .args(["fs", source.str(), "rescue", &archive])
            .args(extra)
            .output()
            .expect("spawn fs.ntfs");
        let report: serde_json::Value =
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
        (
            out.status.code(),
            report,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let (code, report, stderr) = rescue(&[]);
    assert_eq!(code, Some(0), "{report} {stderr}");
    assert_eq!(report["complete"], true, "{report}");
    assert_eq!(report["readable_bytes"], VOL, "{report}");
    assert_eq!(source.state(), before, "the rescue changed its source");

    let (code, report, stderr) = rescue(&["--resume"]);
    assert_eq!(code, Some(0), "{report} {stderr}");
    assert_eq!(
        source.state(),
        before,
        "the resumed rescue changed its source"
    );

    let exported = common::temp_image_path("read_only_sources_rescue_export.img");
    let _ = std::fs::remove_file(&exported);
    fs_ntfs::rescue::export_to_path(Path::new(&archive), Path::new(&exported))
        .expect("export the archive");
    assert_eq!(
        common::sha256_file(&exported).unwrap(),
        before.0,
        "the archive holds the source byte for byte"
    );
    let _ = std::fs::remove_file(&exported);
    let _ = std::fs::remove_file(fs_ntfs::rescue::export_manifest_path(Path::new(&exported)));
    let _ = std::fs::remove_file(&archive);
}
