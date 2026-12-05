//! File-backed I/O for readback tests whose scratch images have no durability requirement.

#![allow(dead_code)]

use fs_ntfs::block_io::{BlockIo, PathIo};
use std::io;
use std::path::Path;

pub struct UnsyncedIo {
    inner: PathIo,
    pending_writes: u64,
}

impl UnsyncedIo {
    pub fn open_scratch(path: &Path) -> Result<Self, String> {
        Ok(Self {
            inner: PathIo::open_rw(path)?,
            pending_writes: 0,
        })
    }

    #[track_caller]
    pub fn assert_saved(&self) {
        assert_eq!(self.pending_writes, 0, "writes without a save request");
    }

    /// Persist the scratch image before handing it to an independent reader.
    pub fn persist(&mut self) -> Result<(), String> {
        self.assert_saved();
        self.inner.sync()
    }
}

impl BlockIo for UnsyncedIo {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.inner.read_exact_at(offset, buf)
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.inner.write_all_at(offset, buf)?;
        self.pending_writes += 1;
        Ok(())
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn sync(&mut self) -> Result<(), String> {
        self.pending_writes = 0;
        Ok(())
    }
}

impl Drop for UnsyncedIo {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.assert_saved();
        }
    }
}

/// Make an independent working copy of a process-wide, immutable seed.
pub fn copy_image_seed(
    seed: &std::sync::OnceLock<String>,
    destination: &str,
    build: impl FnOnce(&str),
) -> io::Result<()> {
    let source = seed.get_or_init(|| {
        let path = crate::common::shared_temp_image_path("image-seed");
        build(&path);
        path
    });
    crate::common::copy_sparse(source, destination)
}
