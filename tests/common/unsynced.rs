//! A file whose syncs are counted and not carried out, for tests that write
//! thousands of times and are not about durability.

use fs_ntfs::block_io::{BlockIo, PathIo};
use std::path::Path;

/// The driver syncs after each change, as it must, and on a busy disk those
/// syncs are nearly all of a long test's time. A test that only reads the volume
/// back, through the same host file, sees the same bytes either way. So the
/// requests are counted here and answered with nothing, and
/// [`UnsyncedIo::finish`] checks that the driver asked and syncs once.
///
/// Not for a test about sync counts, order, crashes or recovery.
pub struct UnsyncedIo {
    inner: PathIo,
    requested: u64,
}

impl UnsyncedIo {
    pub fn open_rw(path: &Path) -> Result<Self, String> {
        Ok(Self {
            inner: PathIo::open_rw(path)?,
            requested: 0,
        })
    }

    /// How many syncs the driver has asked for.
    pub fn requested(&self) -> u64 {
        self.requested
    }

    /// Asserts that the driver asked for at least `at_least` syncs, then does the
    /// one real sync.
    #[track_caller]
    pub fn finish(mut self, at_least: u64) {
        self.sync_now(at_least);
    }

    /// As [`UnsyncedIo::finish`], for a device that is used again.
    #[track_caller]
    pub fn sync_now(&mut self, at_least: u64) {
        assert!(
            self.requested >= at_least,
            "the driver asked for {} syncs, not at least {at_least}",
            self.requested
        );
        self.inner.sync().expect("the one real sync");
    }
}

impl BlockIo for UnsyncedIo {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.inner.read_exact_at(offset, buf)
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.inner.write_all_at(offset, buf)
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn sync(&mut self) -> Result<(), String> {
        self.requested += 1;
        Ok(())
    }
}
