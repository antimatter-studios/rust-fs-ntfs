//! Block-device I/O abstraction shared by the read and write paths.
//!
//! Path-based callers (the existing `image: &Path` APIs) construct a
//! [`PathIo`] which opens the file RW on construction and translates
//! offset-based reads/writes to `seek + read_exact / write_all`.
//!
//! Callback-based callers (FSKit / the SDK consumer that wires up an
//! `FSBlockDeviceResource`) construct a [`CallbackBlockIo`] over the
//! `read` / `write` function pointers in [`crate::FsNtfsBlockdevCfg`].
//!
//! The trait deliberately models *positioned* I/O (`read_at` /
//! `write_at`) rather than `Read + Seek`, because both kinds of
//! consumer naturally support positioned access and it keeps the write
//! sites simple (no shared mutable cursor state to thread through).
//!
//! `read_exact_at`, `write_all_at`, `size`, and `sync` are exactly what
//! `crate::fsck::FsckIo` exposed — that trait predated this one. They have
//! since been unified: `FsckIo` is now a zero-method supertrait of
//! [`BlockIo`] with a blanket `impl<T: BlockIo> FsckIo for T`, so a single
//! `impl BlockIo for MyType` serves both the mutator stack and the fsck
//! entry points. External code that implemented `FsckIo` directly must
//! switch to implementing `BlockIo` (the semver-breaking change behind the
//! 0.2.0 version bump).

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::raw::c_int;
use std::path::Path;

/// Positioned block-device-style I/O.
///
/// Implementors serve `read_exact_at` / `write_all_at` reads and writes
/// against whatever storage backs them (a file, an FSKit
/// `FSBlockDeviceResource`, an in-memory buffer for tests). `size` is
/// the total byte length of the device and is used by the
/// [`IoReadSeek`] adapter to back `Seek::End` semantics for upstream
/// `ntfs::Ntfs::new`.
pub trait BlockIo {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String>;
    fn size(&self) -> u64;
    /// Flush pending writes to stable storage. Path-backed impls call
    /// `fsync`, and fs-core devices their `flush`. The read/write callback
    /// pair has no flush callback, so this is a no-op there, and
    /// [`BlockIo::can_sync`] says so.
    fn sync(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// Whether [`BlockIo::sync`] reaches stable storage. A `$LogFile`
    /// replay, and a dirty-flag repair, depend on their writes landing in
    /// order, and refuse a backend that cannot promise it (#518).
    fn can_sync(&self) -> bool {
        true
    }
}

/// Forward `BlockIo` through `&mut T` so functions can take either
/// `&mut PathIo` or `&mut dyn BlockIo` interchangeably.
impl<T: BlockIo + ?Sized> BlockIo for &mut T {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        (**self).read_exact_at(offset, buf)
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        (**self).write_all_at(offset, buf)
    }
    fn size(&self) -> u64 {
        (**self).size()
    }
    fn sync(&mut self) -> Result<(), String> {
        (**self).sync()
    }
    fn can_sync(&self) -> bool {
        (**self).can_sync()
    }
}

/// A read-only view of a caller-owned image, such as a memory mapping.
/// Construction borrows the bytes; reads copy only the range requested.
/// The slice starts at volume offset zero, even when it is a subslice.
/// As with fs-core's slice readers, a read outside the slice returns
/// [`fs_core::Error::ShortRead`] with `got: 0` and leaves the buffer
/// unchanged. Writes are always refused, including empty writes.
///
/// ```
/// use fs_core::BlockRead;
/// use fs_ntfs::block_io::SliceDevice;
///
/// let bytes = [10, 20, 30];
/// let device = SliceDevice::new(&bytes[1..]);
/// let mut output = [0; 2];
/// device.read_at(0, &mut output).unwrap();
/// assert_eq!(output, [20, 30]);
/// ```
#[derive(Clone, Copy)]
pub struct SliceDevice<'a> {
    bytes: &'a [u8],
}

impl<'a> SliceDevice<'a> {
    /// Borrow the volume bytes without allocating or taking ownership.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl fs_core::BlockRead for SliceDevice<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        let source = usize::try_from(offset)
            .ok()
            .and_then(|start| self.bytes.get(start..))
            .and_then(|tail| tail.get(..buf.len()))
            .ok_or(fs_core::Error::ShortRead {
                offset,
                want: buf.len(),
                got: 0,
            })?;
        buf.copy_from_slice(source);
        Ok(())
    }

    fn size_bytes(&self) -> u64 {
        self.bytes.len() as u64
    }
}

impl BlockIo for SliceDevice<'_> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        fs_core::BlockRead::read_at(self, offset, buf).map_err(|error| error.to_string())
    }

    fn write_all_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<(), String> {
        Err(fs_core::Error::ReadOnly.to_string())
    }

    fn size(&self) -> u64 {
        fs_core::BlockRead::size_bytes(self)
    }

    fn can_sync(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod slice_tests {
    use super::SliceDevice;

    #[test]
    fn constructor_and_copy_keep_the_original_borrow() {
        let bytes = [1, 2, 3];
        let slice = &bytes[1..];
        let device = SliceDevice::new(slice);
        let copied = device;
        assert!(std::ptr::eq(device.bytes, slice));
        assert!(std::ptr::eq(copied.bytes, slice));
    }
}

// ---------------------------------------------------------------------------
// Path-backed impl
// ---------------------------------------------------------------------------

/// `BlockIo` backed by a real filesystem path. Holds a single RW
/// `File` open for the duration so the existing path-based mutator
/// API doesn't pay the open-then-close cost on every record write the
/// way the previous (per-call) implementations did.
pub struct PathIo {
    file: File,
    size: u64,
    /// [`PathIo::open_exclusive`] locked `file`, so dropping unlocks it.
    locked: bool,
}

impl PathIo {
    pub fn open_rw(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open rw '{}': {e}", path.display()))?;
        let size = file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", path.display()))?
            .len();
        Ok(Self {
            file,
            size,
            locked: false,
        })
    }

    /// Read-write handle for an in-place repair, holding an exclusive,
    /// non-blocking lock on the device for as long as it lives (#920).
    ///
    /// The lock is [`File::try_lock`] (`flock(LOCK_EX | LOCK_NB)` on Unix),
    /// which belongs to this open file description and is released when this
    /// value drops. A device another holder has locked is refused at once with
    /// an error saying it is held by another process, before anything is
    /// written. On Linux a block device is also opened with `O_EXCL`, which
    /// the kernel refuses with `EBUSY` for a device that is mounted or
    /// otherwise held.
    ///
    /// Only the in-place repair path of the standalone fsck CLI opens a
    /// device this way, and its journal the same way (#936). Every other caller, the FSKit extension included,
    /// keeps the cooperative in-process lock and opens through
    /// [`PathIo::open_rw`], [`PathIo::open_ro`] or a callback transport.
    pub fn open_exclusive(path: &Path) -> Result<Self, String> {
        let held = || {
            format!(
                "open exclusive '{}': it is held by another process",
                path.display()
            )
        };
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
            let is_block_device = std::fs::metadata(path)
                .map(|m| m.file_type().is_block_device())
                .unwrap_or(false);
            if is_block_device {
                options.custom_flags(libc::O_EXCL);
            }
        }
        let file = options.open(path).map_err(|e| {
            if cfg!(target_os = "linux") && e.raw_os_error() == Some(libc::EBUSY) {
                held()
            } else {
                format!("open rw '{}': {e}", path.display())
            }
        })?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(held()),
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("lock '{}': {e}", path.display()))
            }
        }
        // Owned from here on, so a failure below also unlocks.
        let mut io = Self {
            file,
            size: 0,
            locked: true,
        };
        io.size = io
            .file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", path.display()))?
            .len();
        Ok(io)
    }

    /// Path-backed read-only handle. Used by routines that conceptually
    /// only read but go through the same trait surface (e.g. resolve
    /// path → MFT record number).
    pub fn open_ro(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open ro '{}': {e}", path.display()))?;
        let size = file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", path.display()))?
            .len();
        Ok(Self {
            file,
            size,
            locked: false,
        })
    }
}

impl Drop for PathIo {
    /// Release an exclusive lock explicitly. Closing the file is not enough:
    /// the lock belongs to the open file description, which a child process
    /// spawned by another thread shares between `fork` and `exec` (#1348).
    fn drop(&mut self) {
        if self.locked {
            // Drop cannot report a failure, and the close that follows still
            // releases a lock no other descriptor shares.
            let _ = self.file.unlock();
        }
    }
}

impl BlockIo for PathIo {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek {offset}: {e}"))?;
        self.file
            .read_exact(buf)
            .map_err(|e| format!("read_exact @{offset} len {}: {e}", buf.len()))
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek {offset}: {e}"))?;
        self.file
            .write_all(buf)
            .map_err(|e| format!("write_all @{offset} len {}: {e}", buf.len()))
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<(), String> {
        self.file.sync_all().map_err(|e| format!("fsync: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Callback-backed impl
// ---------------------------------------------------------------------------

/// Read callback signature, mirroring `fs_ntfs_read_fn`.
pub type ReadCallback = unsafe extern "C" fn(*mut c_void, *mut c_void, u64, u64) -> c_int;
/// Write callback signature, mirroring `fs_ntfs_write_fn`.
pub type WriteCallback = unsafe extern "C" fn(*mut c_void, *const c_void, u64, u64) -> c_int;

/// `BlockIo` backed by a `(read_fn, write_fn, context, size)` tuple.
/// Used by FSKit / any consumer that mounted the volume via
/// `fs_ntfs_mount_with_callbacks`.
///
/// **Safety**: the `context` pointer must remain valid (and the
/// callbacks remain dispatchable) for as long as any operation that
/// holds a `CallbackBlockIo` is in flight. FSKit honors this — the
/// `FSBlockDeviceResource` outlives any FSKit op handler.
pub struct CallbackBlockIo {
    pub read_fn: ReadCallback,
    /// `None` when the handle was mounted read-only; any write attempt
    /// returns an error rather than dispatching to a stub callback.
    pub write_fn: Option<WriteCallback>,
    pub context: *mut c_void,
    pub size: u64,
}

unsafe impl Send for CallbackBlockIo {}

impl BlockIo for CallbackBlockIo {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let rc = unsafe {
            (self.read_fn)(
                self.context,
                buf.as_mut_ptr() as *mut c_void,
                offset,
                buf.len() as u64,
            )
        };
        if rc != 0 {
            return Err(format!(
                "read callback failed: rc={rc} @{offset} len={}",
                buf.len()
            ));
        }
        Ok(())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        let Some(write_fn) = self.write_fn else {
            return Err("write attempted on read-only callback I/O".to_string());
        };
        let rc = unsafe {
            (write_fn)(
                self.context,
                buf.as_ptr() as *const c_void,
                offset,
                buf.len() as u64,
            )
        };
        if rc != 0 {
            return Err(format!(
                "write callback failed: rc={rc} @{offset} len={}",
                buf.len()
            ));
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }

    /// `FsNtfsBlockdevCfg` has no flush callback, so nothing here orders
    /// a write before the next (#518).
    fn can_sync(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// Read+Seek adapter (for upstream ntfs::Ntfs)
// ---------------------------------------------------------------------------

/// Wrap a `BlockIo` so it can be passed to upstream `ntfs::Ntfs::new`
/// or any other API expecting `Read + Seek`. Maintains an internal
/// cursor that's updated on every `read` / `seek`.
pub struct IoReadSeek<'a, T: BlockIo + ?Sized> {
    pub io: &'a mut T,
    position: u64,
}

impl<'a, T: BlockIo + ?Sized> IoReadSeek<'a, T> {
    pub fn new(io: &'a mut T) -> Self {
        Self { io, position: 0 }
    }
}

impl<T: BlockIo + ?Sized> Read for IoReadSeek<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.io.size();
        if self.position >= size {
            return Ok(0);
        }
        let want = std::cmp::min(buf.len() as u64, size - self.position) as usize;
        if want == 0 {
            return Ok(0);
        }
        self.io
            .read_exact_at(self.position, &mut buf[..want])
            .map_err(std::io::Error::other)?;
        self.position += want as u64;
        Ok(want)
    }
}

impl<T: BlockIo + ?Sized> Seek for IoReadSeek<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(p) => p as i64,
            SeekFrom::End(p) => self.io.size() as i64 + p,
            SeekFrom::Current(p) => self.position as i64 + p,
        };
        if new_pos < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.position = new_pos as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};

    // -------------------------------------------------------------------------
    // Minimal in-memory BlockIo for IoReadSeek tests (no disk needed).
    // -------------------------------------------------------------------------

    struct MemDev {
        buf: Vec<u8>,
    }
    impl MemDev {
        fn with_bytes(bytes: impl Into<Vec<u8>>) -> Self {
            Self { buf: bytes.into() }
        }
    }
    impl BlockIo for MemDev {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            let off = offset as usize;
            if off + buf.len() > self.buf.len() {
                return Err(format!("read past end: off={off} len={}", buf.len()));
            }
            buf.copy_from_slice(&self.buf[off..off + buf.len()]);
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
            let off = offset as usize;
            if off + buf.len() > self.buf.len() {
                return Err(format!("write past end: off={off} len={}", buf.len()));
            }
            self.buf[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn size(&self) -> u64 {
            self.buf.len() as u64
        }
    }

    // -------------------------------------------------------------------------
    // IoReadSeek: Read trait.
    // -------------------------------------------------------------------------

    #[test]
    fn ioreadseek_read_all_bytes_from_start() {
        let mut dev = MemDev::with_bytes(b"hello world" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        let mut out = Vec::new();
        rs.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn ioreadseek_read_partial_buffer() {
        let mut dev = MemDev::with_bytes(b"abcdefgh" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        let mut buf = [0u8; 4];
        let n = rs.read(&mut buf).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf, b"abcd");
    }

    #[test]
    fn ioreadseek_read_at_end_returns_zero() {
        let mut dev = MemDev::with_bytes(b"xy" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        // Seek to end.
        rs.seek(SeekFrom::End(0)).unwrap();
        let mut buf = [0u8; 4];
        let n = rs.read(&mut buf).unwrap();
        assert_eq!(n, 0, "read at end returns 0 bytes");
    }

    #[test]
    fn ioreadseek_sequential_reads_advance_cursor() {
        let mut dev = MemDev::with_bytes(b"ABCDE" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        let mut buf = [0u8; 2];
        rs.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"AB");
        rs.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"CD");
    }

    // -------------------------------------------------------------------------
    // IoReadSeek: Seek trait.
    // -------------------------------------------------------------------------

    #[test]
    fn ioreadseek_seek_start_positions_cursor() {
        let mut dev = MemDev::with_bytes(b"0123456789" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        let pos = rs.seek(SeekFrom::Start(5)).unwrap();
        assert_eq!(pos, 5);
        let mut buf = [0u8; 3];
        rs.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"567");
    }

    #[test]
    fn ioreadseek_seek_end_minus_n_reads_tail() {
        let mut dev = MemDev::with_bytes(b"0123456789" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        rs.seek(SeekFrom::End(-3)).unwrap();
        let mut buf = [0u8; 3];
        rs.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"789");
    }

    #[test]
    fn ioreadseek_seek_current_advances_relative() {
        let mut dev = MemDev::with_bytes(b"ABCDE" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        rs.seek(SeekFrom::Start(1)).unwrap();
        rs.seek(SeekFrom::Current(2)).unwrap();
        let mut buf = [0u8; 2];
        rs.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"DE");
    }

    #[test]
    fn ioreadseek_seek_before_start_returns_error() {
        let mut dev = MemDev::with_bytes(b"ABC" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        rs.seek(SeekFrom::Start(1)).unwrap();
        let err = rs.seek(SeekFrom::Current(-5));
        assert!(err.is_err(), "seek before start must fail");
    }

    #[test]
    fn ioreadseek_seek_end_zero_is_at_size() {
        let mut dev = MemDev::with_bytes(b"HELLO" as &[u8]);
        let mut rs = IoReadSeek::new(&mut dev);
        let pos = rs.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(pos, 5);
    }

    // -------------------------------------------------------------------------
    // PathIo: file-backed read/write via temp files.
    // -------------------------------------------------------------------------

    fn temp_path(suffix: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(crate::test_scratch::temp_image_path(format!(
            "block_io_{suffix}"
        )))
    }

    #[test]
    fn path_io_open_rw_size_matches_file_length() {
        let path = temp_path("size");
        std::fs::write(&path, b"0123456789").unwrap();
        let io = PathIo::open_rw(&path).unwrap();
        assert_eq!(io.size(), 10);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn path_io_open_ro_size_matches_file_length() {
        let path = temp_path("ro_size");
        std::fs::write(&path, [0u8; 64]).unwrap();
        let io = PathIo::open_ro(&path).unwrap();
        assert_eq!(io.size(), 64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn path_io_write_then_read_roundtrip() {
        let path = temp_path("rw");
        std::fs::write(&path, [0u8; 512]).unwrap();
        let mut io = PathIo::open_rw(&path).unwrap();
        io.write_all_at(16, b"MAGIC").unwrap();
        let mut buf = [0u8; 5];
        io.read_exact_at(16, &mut buf).unwrap();
        assert_eq!(&buf, b"MAGIC");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn path_io_read_from_known_offset() {
        let path = temp_path("read_offset");
        let mut data = vec![0u8; 64];
        data[32..36].copy_from_slice(b"TEST");
        std::fs::write(&path, &data).unwrap();
        let mut io = PathIo::open_ro(&path).unwrap();
        let mut buf = [0u8; 4];
        io.read_exact_at(32, &mut buf).unwrap();
        assert_eq!(&buf, b"TEST");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn path_io_open_missing_file_returns_error() {
        let path = temp_path("nonexistent_xyz");
        assert!(PathIo::open_rw(&path).is_err());
        assert!(PathIo::open_ro(&path).is_err());
    }

    // -------------------------------------------------------------------------
    // BlockIo for &mut T blanket impl: passes through correctly.
    // -------------------------------------------------------------------------

    fn read_via_ref<T: BlockIo>(io: &mut T, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        io.read_exact_at(offset, &mut buf).unwrap();
        buf
    }

    #[test]
    fn blockio_ref_mut_blanket_impl_delegates_correctly() {
        let mut dev = MemDev::with_bytes(b"payload" as &[u8]);
        // Pass &mut dev — exercises BlockIo for &mut T.
        let out = read_via_ref(&mut dev, 0, 7);
        assert_eq!(out, b"payload");
    }

    #[test]
    fn blockio_ref_mut_size_delegates() {
        let mut dev = MemDev::with_bytes(b"abc" as &[u8]);
        let r: &mut dyn BlockIo = &mut dev;
        assert_eq!(r.size(), 3);
    }

    // --- PathIo::sync --------------------------------------------------------

    #[test]
    fn path_io_sync_succeeds_on_open_file() {
        let path = temp_path("sync_test");
        std::fs::write(&path, b"data").unwrap();
        let mut io = PathIo::open_rw(&path).unwrap();
        assert!(io.sync().is_ok());
        let _ = std::fs::remove_file(&path);
    }

    // --- CallbackBlockIo -----------------------------------------------------

    // A MemDev-backed read callback: context is *mut Vec<u8>.
    unsafe extern "C" fn mem_read(
        ctx: *mut c_void,
        buf: *mut c_void,
        offset: u64,
        len: u64,
    ) -> c_int {
        let storage = &*(ctx as *const Vec<u8>);
        let off = offset as usize;
        let n = len as usize;
        if off + n > storage.len() {
            return -1;
        }
        std::ptr::copy_nonoverlapping(storage.as_ptr().add(off), buf as *mut u8, n);
        0
    }

    unsafe extern "C" fn mem_write(
        ctx: *mut c_void,
        buf: *const c_void,
        offset: u64,
        len: u64,
    ) -> c_int {
        let storage = &mut *(ctx as *mut Vec<u8>);
        let off = offset as usize;
        let n = len as usize;
        if off + n > storage.len() {
            return -1;
        }
        std::ptr::copy_nonoverlapping(buf as *const u8, storage.as_mut_ptr().add(off), n);
        0
    }

    unsafe extern "C" fn always_fail_read(
        _ctx: *mut c_void,
        _buf: *mut c_void,
        _offset: u64,
        _len: u64,
    ) -> c_int {
        -1
    }

    unsafe extern "C" fn always_fail_write(
        _ctx: *mut c_void,
        _buf: *const c_void,
        _offset: u64,
        _len: u64,
    ) -> c_int {
        -1
    }

    #[test]
    fn callback_block_io_read_returns_data() {
        let mut storage = b"Hello, NTFS!".to_vec();
        let mut cb = CallbackBlockIo {
            read_fn: mem_read,
            write_fn: Some(mem_write),
            context: &mut storage as *mut Vec<u8> as *mut c_void,
            size: storage.len() as u64,
        };
        let mut buf = [0u8; 5];
        cb.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello");
    }

    #[test]
    fn callback_block_io_read_at_offset() {
        let mut storage = b"Hello, NTFS!".to_vec();
        let mut cb = CallbackBlockIo {
            read_fn: mem_read,
            write_fn: Some(mem_write),
            context: &mut storage as *mut Vec<u8> as *mut c_void,
            size: storage.len() as u64,
        };
        let mut buf = [0u8; 4];
        cb.read_exact_at(7, &mut buf).unwrap();
        assert_eq!(&buf, b"NTFS");
    }

    #[test]
    fn callback_block_io_write_then_read() {
        let mut storage = vec![0u8; 16];
        let mut cb = CallbackBlockIo {
            read_fn: mem_read,
            write_fn: Some(mem_write),
            context: &mut storage as *mut Vec<u8> as *mut c_void,
            size: storage.len() as u64,
        };
        cb.write_all_at(4, b"TEST").unwrap();
        let mut buf = [0u8; 4];
        cb.read_exact_at(4, &mut buf).unwrap();
        assert_eq!(&buf, b"TEST");
    }

    #[test]
    fn callback_block_io_write_on_readonly_fails() {
        let mut storage = vec![0u8; 16];
        let mut cb = CallbackBlockIo {
            read_fn: mem_read,
            write_fn: None, // read-only
            context: &mut storage as *mut Vec<u8> as *mut c_void,
            size: storage.len() as u64,
        };
        assert!(cb.write_all_at(0, b"x").is_err());
    }

    #[test]
    fn callback_block_io_read_failure_propagates() {
        let mut cb = CallbackBlockIo {
            read_fn: always_fail_read,
            write_fn: None,
            context: std::ptr::null_mut(),
            size: 64,
        };
        assert!(cb.read_exact_at(0, &mut [0u8; 4]).is_err());
    }

    #[test]
    fn callback_block_io_write_failure_propagates() {
        let mut cb = CallbackBlockIo {
            read_fn: always_fail_read,
            write_fn: Some(always_fail_write),
            context: std::ptr::null_mut(),
            size: 64,
        };
        let err = cb.write_all_at(0, b"data").unwrap_err();
        assert!(err.contains("write callback failed"), "{err}");
    }

    #[test]
    fn callback_block_io_size_returns_configured_size() {
        let cb = CallbackBlockIo {
            read_fn: always_fail_read,
            write_fn: None,
            context: std::ptr::null_mut(),
            size: 1234567,
        };
        assert_eq!(cb.size(), 1234567);
    }

    /// A child spawned by another thread holds a duplicate of every
    /// descriptor between `fork` and `exec`, including a locked one (#1348).
    /// `try_clone` duplicates the descriptor the same way, without a race.
    #[test]
    fn a_dropped_exclusive_open_releases_its_lock_despite_an_inherited_descriptor() {
        let path = crate::test_scratch::temp_image_path("exclusive_inherited");
        std::fs::write(&path, [0u8; 512]).unwrap();
        let refused = || match PathIo::open_exclusive(path.as_ref()) {
            Ok(_) => panic!("a contender opened a device its holder still holds"),
            Err(e) => assert!(e.contains("held by another process"), "{e}"),
        };

        let holder = PathIo::open_exclusive(path.as_ref()).unwrap();
        let inherited = holder.file.try_clone().unwrap();
        // The control: the lock excludes a contender while the holder lives,
        // and a refused contender does not release it.
        refused();
        refused();

        drop(holder);
        if let Err(e) = PathIo::open_exclusive(path.as_ref()) {
            panic!("the dropped holder's lock outlived it: {e}");
        }
        drop(inherited);
    }
}
