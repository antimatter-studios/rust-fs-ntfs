//! A test volume kept in a sparse file on disk, never in memory.
//!
//! A test that formats a volume, or loads one, used to hold it as a
//! `Vec<u8>`: 16 to 64 MiB per test, and libtest runs many tests at once.
//! [`ScratchVolume`] keeps the bytes in a sparse file under `test-disks/`
//! (allocated through `temp_image_path`, so a panicking test still removes
//! it) and serves the driver's [`BlockIo`] and fs-core's `BlockRead` /
//! `BlockDevice` with positioned reads and writes. Memory holds only what a
//! test is looking at: a record, a cluster, a region it asked for.
//!
//! Unit tests in `src/` compile this file through `crate::test_image`, and
//! the integration tests through `tests/common`, so there is one
//! implementation. Each parent supplies `BlockIo`, `temp_image_path` and the
//! streaming helpers of `image.rs`.

use super::{
    copy_sparse, first_image_difference, snapshot_image, temp_image_path, BlockIo, ImageDifference,
    ImageSnapshot, IMAGE_CHUNK_SIZE,
};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// The most a test may read from a volume in one call. A test inspects a
/// record, a cluster or a run of them; reading more is holding the image.
pub const MAX_VOLUME_READ: usize = 16 * IMAGE_CHUNK_SIZE;

#[derive(Debug)]
pub struct ScratchVolume {
    path: PathBuf,
    file: File,
    length: u64,
}

impl ScratchVolume {
    /// A volume of `length` zero bytes, sparse on disk until written.
    pub fn new(tag: &str, length: u64) -> Self {
        let path = PathBuf::from(temp_image_path(tag));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        #[cfg(windows)]
        super::mark_sparse(&file).expect("mark scratch volume sparse");
        file.set_len(length).expect("size scratch volume");
        Self { path, file, length }
    }

    /// A writable copy of the image at `source`, sparse on disk. The source
    /// is never written.
    pub fn copy_of(tag: &str, source: impl AsRef<Path>) -> Self {
        let path = PathBuf::from(temp_image_path(tag));
        copy_sparse(source.as_ref(), &path).unwrap_or_else(|error| {
            panic!(
                "copy {} to {}: {error}",
                source.as_ref().display(),
                path.display()
            )
        });
        Self::open_owned(path)
    }

    /// A volume holding everything `source` yields, written a chunk at a
    /// time with its zero blocks left as holes: how a test unpacks a
    /// compressed capture without holding it.
    pub fn from_reader(tag: &str, mut source: impl io::Read) -> Self {
        use std::io::{Seek, SeekFrom, Write};
        let path = PathBuf::from(temp_image_path(tag));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        #[cfg(windows)]
        super::mark_sparse(&file).expect("mark scratch volume sparse");
        let mut buffer = vec![0; IMAGE_CHUNK_SIZE];
        let mut length = 0u64;
        loop {
            let mut filled = 0;
            while filled < buffer.len() {
                match source.read(&mut buffer[filled..]) {
                    Ok(0) => break,
                    Ok(count) => filled += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("read the volume's source: {error}"),
                }
            }
            if filled == 0 {
                break;
            }
            for block in buffer[..filled].chunks(4096) {
                if block.iter().all(|&byte| byte == 0) {
                    file.seek(SeekFrom::Current(block.len() as i64))
                        .expect("skip a zero block");
                } else {
                    file.write_all(block).expect("write scratch volume");
                }
            }
            length += filled as u64;
        }
        file.set_len(length).expect("size scratch volume");
        Self { path, file, length }
    }

    /// A writable copy of a snapshot, for a test that restores a volume to
    /// an earlier state.
    pub fn from_snapshot(snapshot: &ImageSnapshot) -> Self {
        Self::copy_of("scratch-volume", snapshot.path())
    }

    fn open_owned(path: PathBuf) -> Self {
        let metadata = path.metadata().expect("scratch volume metadata");
        let mut permissions = metadata.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(permissions.mode() | 0o600);
        }
        // Windows has only the read-only attribute; clearing it is exactly
        // what is wanted. The lint is about Unix, handled above.
        #[cfg(not(unix))]
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).expect("make scratch volume writable");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
        Self {
            length: metadata.len(),
            path,
            file,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path as a `&str`, for the driver's path-based APIs.
    pub fn path_str(&self) -> &str {
        self.path.to_str().expect("scratch volume path is UTF-8")
    }

    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// `length` bytes from `offset`.
    pub fn read(&self, offset: u64, length: usize) -> Vec<u8> {
        assert!(
            length <= MAX_VOLUME_READ,
            "a test reads a region of a volume, not {length} bytes of it"
        );
        let mut bytes = vec![0; length];
        self.read_into(offset, &mut bytes)
            .unwrap_or_else(|error| panic!("read {length} bytes at {offset}: {error}"));
        bytes
    }

    /// Writes `bytes` at `offset`, for a test planting damage. The volume
    /// keeps its length.
    pub fn write(&self, offset: u64, bytes: &[u8]) {
        self.write_from(offset, bytes)
            .unwrap_or_else(|error| panic!("write {} bytes at {offset}: {error}", bytes.len()));
    }

    /// Replaces the byte at `offset` with what `change` makes of it.
    pub fn update(&self, offset: u64, change: impl FnOnce(u8) -> u8) {
        let byte = change(self.read(offset, 1)[0]);
        self.write(offset, &[byte]);
    }

    /// A copy of the volume as it is now, on disk.
    pub fn snapshot(&self) -> ImageSnapshot {
        snapshot_image(&self.path).expect("snapshot scratch volume")
    }

    /// The first place this volume differs from the image at `other`.
    pub fn first_difference(&self, other: impl AsRef<Path>) -> Option<ImageDifference> {
        first_image_difference(&self.path, other).expect("compare volumes")
    }

    /// Whether the volume holds the same bytes as `snapshot`, compared a
    /// chunk at a time.
    pub fn matches(&self, snapshot: &ImageSnapshot) -> bool {
        self.same_as_path(snapshot.path())
    }

    /// Whether two volumes hold the same bytes, compared a chunk at a time.
    pub fn same_as(&self, other: &ScratchVolume) -> bool {
        self.same_as_path(other.path())
    }

    fn same_as_path(&self, other: &Path) -> bool {
        match self.first_difference(other) {
            None => true,
            Some(difference) => {
                eprintln!("volumes differ: {difference}");
                false
            }
        }
    }

    /// Panics, naming the first differing byte, unless the volume still
    /// holds what `snapshot` holds.
    #[track_caller]
    pub fn assert_unchanged(&self, snapshot: &ImageSnapshot, context: &str) {
        if let Some(difference) = self.first_difference(snapshot.path()) {
            panic!("{context}: {difference}");
        }
    }

    /// Offsets of every `unit`-byte unit whose bytes differ from `other`,
    /// compared a chunk at a time.
    pub fn differing_units(&self, other: impl AsRef<Path>, unit: u64) -> Vec<u64> {
        assert!(unit > 0 && (IMAGE_CHUNK_SIZE as u64).is_multiple_of(unit));
        let other = File::open(other.as_ref()).expect("open comparison image");
        let other_length = other.metadata().expect("comparison image metadata").len();
        assert_eq!(self.length, other_length, "volumes differ in length");
        let mut mine = vec![0; IMAGE_CHUNK_SIZE];
        let mut theirs = vec![0; IMAGE_CHUNK_SIZE];
        let mut units = Vec::new();
        let mut offset = 0;
        while offset < self.length {
            let count = (self.length - offset).min(IMAGE_CHUNK_SIZE as u64) as usize;
            read_at(&self.file, offset, &mut mine[..count]).expect("read volume");
            read_at(&other, offset, &mut theirs[..count]).expect("read comparison image");
            for (index, (left, right)) in mine[..count]
                .chunks(unit as usize)
                .zip(theirs[..count].chunks(unit as usize))
                .enumerate()
            {
                if left != right {
                    units.push(offset + index as u64 * unit);
                }
            }
            offset += count as u64;
        }
        units
    }

    /// `output.len()` bytes from `offset`, refusing a range past the end.
    /// A device callback serves a read with this: it has no length cap, so a
    /// caller's own large request is one call, and the error is the
    /// callback's to report rather than a panic.
    pub fn read_into(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        if offset
            .checked_add(output.len() as u64)
            .is_none_or(|end| end > self.length)
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read of {} bytes at {offset} runs past the end of a {}-byte volume",
                    output.len(),
                    self.length
                ),
            ));
        }
        read_at(&self.file, offset, output)
    }

    /// Writes `input` at `offset`, refusing a range past the end. The device
    /// callbacks' counterpart of [`Self::read_into`].
    pub fn write_from(&self, offset: u64, input: &[u8]) -> io::Result<()> {
        if offset
            .checked_add(input.len() as u64)
            .is_none_or(|end| end > self.length)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write of {} bytes at {offset} runs past the end of a {}-byte volume",
                    input.len(),
                    self.length
                ),
            ));
        }
        write_at(&self.file, offset, input)
    }
}

#[cfg(unix)]
fn read_at(file: &File, offset: u64, output: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(output, offset)
}

#[cfg(unix)]
fn write_at(file: &File, offset: u64, input: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(input, offset)
}

#[cfg(windows)]
fn read_at(file: &File, mut offset: u64, mut output: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !output.is_empty() {
        match file.seek_read(output, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                output = &mut output[count..];
                offset += count as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_at(file: &File, mut offset: u64, mut input: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !input.is_empty() {
        match file.seek_write(input, offset) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                input = &input[count..];
                offset += count as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A second volume holding the same bytes, copied on disk. Changes to
/// either leave the other alone, as cloning a `Vec` did.
impl Clone for ScratchVolume {
    fn clone(&self) -> Self {
        Self::copy_of("scratch-volume", &self.path)
    }
}

impl Drop for ScratchVolume {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl BlockIo for ScratchVolume {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.read_into(offset, buf)
            .map_err(|error| error.to_string())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.write_from(offset, buf)
            .map_err(|error| error.to_string())
    }

    fn size(&self) -> u64 {
        self.length
    }
}

impl fs_core::BlockRead for ScratchVolume {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::Result<()> {
        if offset
            .checked_add(output.len() as u64)
            .is_none_or(|end| end > self.length)
        {
            return Err(fs_core::Error::OutOfBounds {
                offset,
                len: output.len() as u64,
                size: self.length,
            });
        }
        read_at(&self.file, offset, output).map_err(fs_core::Error::Io)
    }

    fn size_bytes(&self) -> u64 {
        self.length
    }
}

impl fs_core::BlockDevice for ScratchVolume {
    fn write_at(&self, offset: u64, input: &[u8]) -> fs_core::Result<()> {
        if offset
            .checked_add(input.len() as u64)
            .is_none_or(|end| end > self.length)
        {
            return Err(fs_core::Error::OutOfBounds {
                offset,
                len: input.len() as u64,
                size: self.length,
            });
        }
        write_at(&self.file, offset, input).map_err(fs_core::Error::Io)
    }

    fn flush(&self) -> fs_core::Result<()> {
        self.file.sync_data().map_err(fs_core::Error::Io)
    }

    fn is_writable(&self) -> bool {
        true
    }
}
