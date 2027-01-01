//! Narrow write operations for recovering dirty volumes.
//!
//! Everything in this module breaks the otherwise read-only invariant of
//! the crate. Use only on volumes that are **not** currently mounted.
//!
//! The two operations we support are the minimum needed to recover from a
//! crashed drive-handle close:
//!
//! 1. [`clear_dirty`] — clear the `VOLUME_IS_DIRTY` flag in
//!    `$Volume/$VOLUME_INFORMATION` (bit `0x0001` of the u16 `flags` field,
//!    per the Linux-NTFS documentation's `$VOLUME_INFORMATION` page).
//!    Without this, Windows
//!    and several NTFS drivers refuse to mount.
//! 2. [`reset_logfile`] — overwrite `$LogFile`'s `$DATA` with `0xFF` bytes.
//!    The all-`0xFF` pattern is taken to mean "no transactions pending,
//!    reinitialize on mount". Neither the Linux-NTFS documentation nor
//!    Microsoft's describes it, so nothing published supports it (see
//!    docs/provenance.md); #137 tracks replaying the log instead.
//!
//! Neither operation replays transactions; [`replay_logfile`] does. `fsck`
//! reads `$LogFile`'s restart area ([`crate::logfile`]) on every volume.
//! When the log is empty or records nothing to redo or undo, it keeps the
//! log. When the log holds work, it replays it ([`crate::logfile_replay`]):
//! every committed change is redone from the log, and the now-consistent
//! volume's log is emptied. A log that cannot be replayed in full -- unread,
//! torn, holding an operation replay does not perform, or a transaction
//! that would need undoing -- is refused before anything is written (#375,
//! #376, #137).
//!
//! The dirty flag is left set unless the caller asks for it to be cleared
//! ([`FsckOptions::clear_dirty`], #519). It asks for a check of the whole
//! volume, which Windows' chkdsk makes and this crate does not; clearing it
//! here would tell Windows a check it was asked to run had been done.
//! A read-write mount runs the same replay first only when asked
//! ([`prepare_rw_mount_replaying_io`]); otherwise it refuses a log holding
//! work ([`prepare_rw_mount_io`]): Windows leaves one after a Fast Startup
//! shutdown or a hibernation too, and then a replay corrupts the volume.
//! The explicit `reset_logfile` and `clear_dirty` operations require the
//! caller to know independently that metadata is consistent; using them on
//! a crashed volume can destroy recoverable changes.
//!
//! All writes are bounded, well-located, and immediately `fsync`'d. No
//! MFT-record USA fixup recompute is required here because:
//! * `clear_dirty` patches a byte that lives well inside the MFT record,
//!   not in the last 2 bytes of any 512-byte sector (the positions USA
//!   replaces). A 2-byte write inside a single sector is atomic on any
//!   modern storage.
//! * `reset_logfile` writes to non-resident data clusters entirely outside
//!   the MFT.
//!
//! # I/O abstraction
//!
//! The core recovery steps are implemented against an [`FsckIo`] trait so
//! callers with a non-file block device (FSKit extension, Go backend,
//! memory-mapped image) can drive the same logic via callbacks. See the
//! C ABI `fs_ntfs_fsck_with_callbacks` for the external entry point.

use crate::error::{Error, Kind};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::attr_io::AttrType;
use crate::block_io::BlockIo;
pub use crate::logfile::LogfileState;

/// `$Volume` / `$LogFile` MFT record numbers (fixed by the NTFS spec).
const VOLUME_RECORD_NUMBER: u64 = 3;
const LOGFILE_RECORD_NUMBER: u64 = 2;
/// The boot region's size, as a FLOOR for the range `fsck` must never
/// fill. `$Boot`'s $DATA is 8192 bytes on every ordinary volume --
/// measured as 8192 on both a volume this crate formatted and a
/// third-party one -- and the range here was one sector. A constant,
/// not a length read off the volume: record 7's real extent comes
/// through the shared protected list, and reading a declared length off
/// a possibly-damaged record to decide what `fsck` may not touch is the
/// failure direction rust-fs-ntfs#157 was returned for twice.
const BOOT_REGION_BYTES: u64 = 8192;

/// Offset of the 2-byte `flags` field within the `$VOLUME_INFORMATION` structure.
/// Layout (Linux-NTFS documentation, `$VOLUME_INFORMATION`): reserved(8) + major(1) + minor(1) + flags(2).
const VOLUME_FLAGS_OFFSET: u64 = 10;

/// `$VOLUME_INFORMATION.flags` bits we act on (Linux-NTFS documentation). Replaces the upstream
/// `NtfsVolumeFlags` enum so fsck doesn't depend on the `ntfs` crate.
const VOLUME_IS_DIRTY: u16 = 0x0001;
const VOLUME_UPGRADE_ON_MOUNT: u16 = 0x0004;
/// Named `VOLUME_MOUNTED_ON_NT4` in the published layouts: the volume was
/// written by something that does not keep its change journal. Windows
/// answers it on its next mount by giving the journal a new id, and clears
/// it (#479, measured by `test-disks/measure-usn-journal.ps1`).
const VOLUME_MOUNTED_ON_NT4: u16 = 0x0008;
/// `VOLUME_DELETE_USN_UNDERWAY`: Windows had begun deleting the change
/// journal, and completes the deletion on its next mount (measured, as above).
const VOLUME_DELETE_USN_UNDERWAY: u16 = 0x0010;

/// Where a volume keeps its change journal, when it has one.
const USN_JOURNAL_PATH: &str = "/$Extend/$UsnJrnl";

/// The byte `reset_logfile` fills `$LogFile` with, taking an all-`0xFF` log
/// to mean "no transactions pending". No published documentation states
/// that, and a log Windows dismounts cleanly keeps its restart and
/// checkpoint pages (see docs/provenance.md, #137).
const LOGFILE_EMPTY_FILL: u8 = 0xFF;

/// Chunk size used when overwriting `$LogFile` and when emitting progress
/// updates during that overwrite.
const LOGFILE_CHUNK: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// FsckIo trait + impls
// ---------------------------------------------------------------------------

/// Block-device-like I/O used by the fsck routines.
///
/// This is now a zero-method alias of [`crate::block_io::BlockIo`] — the two
/// traits had byte-identical surfaces (`read_exact_at` / `write_all_at` /
/// `size` / `sync`), so rather than maintain duplicate impls for every
/// backend (path, fs-core device, host callbacks) we make `FsckIo` a
/// supertrait of `BlockIo` with a blanket impl. Anything that implements
/// `BlockIo` is automatically an `FsckIo`, and the fsck routines keep their
/// `T: FsckIo` bounds unchanged.
pub trait FsckIo: BlockIo {}
impl<T: BlockIo + ?Sized> FsckIo for T {}

/// `FsckIo` (via `BlockIo`) backed by a real filesystem path. The file is
/// opened RW on construction; reads and writes are positioned via `Seek` +
/// `read_exact` / `write_all`.
pub struct PathIo {
    file: File,
    size: u64,
}

impl PathIo {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open rw '{}': {e}", path.display()))?;
        let size = file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", path.display()))?
            .len();
        Ok(Self { file, size })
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

/// Adapter that lets an `FsckIo` be used where `Read + Seek` is required by
/// the upstream `ntfs` crate. Now **test-only**: production fsck reads/writes
/// the `$Volume`/`$LogFile` offsets via the native read layer, so this exists
/// solely for the oracle cross-check tests that still parse via `ntfs::Ntfs`.
#[cfg(test)]
struct IoReader<'a, T: FsckIo> {
    io: &'a mut T,
    position: u64,
}

#[cfg(test)]
impl<'a, T: FsckIo> IoReader<'a, T> {
    fn new(io: &'a mut T) -> Self {
        Self { io, position: 0 }
    }
}

#[cfg(test)]
impl<T: FsckIo> Read for IoReader<'_, T> {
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

#[cfg(test)]
impl<T: FsckIo> Seek for IoReader<'_, T> {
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

// ---------------------------------------------------------------------------
// Public path-based API (unchanged surface)
// ---------------------------------------------------------------------------

/// Return `true` if the volume's `VOLUME_IS_DIRTY` flag (0x0001) is
/// set. Lightweight probe — parses the boot sector + `$Volume` but
/// doesn't mount the volume or load the upcase table.
pub fn is_dirty(path: impl AsRef<Path>) -> Result<bool, Error> {
    let mut io = PathIo::open(path.as_ref())?;
    is_dirty_io(&mut io)
}

/// Clear the `VOLUME_IS_DIRTY` flag on the given NTFS image.
///
/// Only call after independently establishing metadata consistency; this
/// direct operation does not inspect or replay `$LogFile`.
///
/// Returns `Ok(true)` if the flag was set and has been cleared,
/// `Ok(false)` if the volume was already clean, `Err` otherwise.
pub fn clear_dirty(path: impl AsRef<Path>) -> Result<bool, Error> {
    let p = path.as_ref();
    log::info!(target: "fs_ntfs::fsck", "clear_dirty path={}", p.display());
    let mut io = PathIo::open(p)?;
    refuse_hibernated_io(&mut io, "clearing the dirty flag")?;
    clear_dirty_io(&mut io)
}

/// Set the `VOLUME_IS_DIRTY` flag on the given NTFS image. Inverse of
/// [`clear_dirty`]; intended for test scenarios that need to exercise
/// dirty-volume code paths (e.g. ntfs.sys's mount-time checks,
/// chkdsk's "needs full scan" branch).
///
/// Returns `Ok(true)` if the flag was clear and has been set,
/// `Ok(false)` if the volume was already dirty, `Err` otherwise.
pub fn set_dirty(path: impl AsRef<Path>) -> Result<bool, Error> {
    let p = path.as_ref();
    log::info!(target: "fs_ntfs::fsck", "set_dirty path={}", p.display());
    let mut io = PathIo::open(p)?;
    refuse_hibernated_io(&mut io, "setting the dirty flag")?;
    set_dirty_io(&mut io)
}

/// Mimic `ntfs.sys`'s "upgrade on mount" behaviour on the given NTFS
/// image. If `$Volume`'s `$VOLUME_INFORMATION` reports `major=1`,
/// `minor=2` with the `UPGRADE_ON_MOUNT` flag (0x0004) set — the
/// state Microsoft `format.com` (and our `mkfs`) stamps on a fresh
/// format — rewrite the value to `major=3`, `minor=1` and clear the
/// `UPGRADE_ON_MOUNT` flag.
///
/// Returns `Ok(true)` if the upgrade was applied, `Ok(false)` if the
/// volume didn't match the fresh-format pattern (already upgraded,
/// different version on disk, or `UPGRADE_ON_MOUNT` clear).
///
/// Running this from our driver before the first mutation means a
/// volume formatted + edited on Mac/Linux looks "already upgraded"
/// to Windows, parallel to what `ntfs.sys` would have done on first
/// RW mount.
pub fn upgrade_volume_version(path: impl AsRef<Path>) -> Result<bool, Error> {
    let p = path.as_ref();
    log::info!(target: "fs_ntfs::fsck", "upgrade_volume_version path={}", p.display());
    let mut io = PathIo::open(p)?;
    refuse_hibernated_io(&mut io, "upgrading the volume version")?;
    upgrade_volume_version_io(&mut io)
}

/// Explicitly overwrite `$LogFile` with `0xFF` bytes. Only use after an
/// independent repair has made the volume consistent: this discards records
/// and does not replay them. Returns the number of bytes overwritten.
pub fn reset_logfile(path: impl AsRef<Path>) -> Result<u64, Error> {
    let mut io = PathIo::open(path.as_ref())?;
    reset_logfile_io(&mut io, None)
}

/// Replay `$LogFile` when it holds work ([`replay_logfile_io`]), and leave
/// the dirty flag as it is: [`fsck_with`] with the default options. A log
/// that is empty or records nothing to redo or undo is kept as it is. A log
/// that cannot be replayed in full is refused before anything is written,
/// whether or not the volume is marked dirty (#376, #137).
pub fn fsck(path: impl AsRef<Path>) -> Result<FsckReport, Error> {
    fsck_with(path, FsckOptions::default())
}

/// What [`fsck_with`] and [`fsck_io_with`] do beyond replaying the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsckOptions {
    /// Clear the dirty flag once the log holds nothing to redo or undo.
    ///
    /// Off by default (#519). The flag asks for a check of the whole volume:
    /// Windows runs chkdsk on a volume that carries it. This crate's check
    /// is not that check, so clearing the flag tells Windows that a check it
    /// was asked to run has been done when it has not, and whatever set the
    /// flag is never looked at. ntfs-3g's `ntfsfix` leaves it set too,
    /// unless asked with `-d`. Set this only when the volume is known to be
    /// consistent by some other means.
    pub clear_dirty: bool,
}

/// [`fsck`], with `options`.
pub fn fsck_with(path: impl AsRef<Path>, options: FsckOptions) -> Result<FsckReport, Error> {
    let p = path.as_ref();
    log::info!(target: "fs_ntfs::fsck", "fsck path={} {options:?}", p.display());
    let mut io = PathIo::open(p)?;
    let report = fsck_io_with(&mut io, options, None);
    if let Ok(r) = &report {
        log::info!(
            target: "fs_ntfs::fsck",
            "fsck done dirty_cleared={} dirty={} logfile={:?}",
            r.dirty_cleared, r.dirty, r.logfile,
        );
    }
    report
}

/// Summary of what [`fsck`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckReport {
    /// What `$LogFile` holds now: the clean log a replay leaves (#762),
    /// or the empty or clean log fsck found and kept (#376).
    pub logfile: LogfileState,
    /// Whether this fsck cleared the dirty flag, which it does only when
    /// asked ([`FsckOptions::clear_dirty`]).
    pub dirty_cleared: bool,
    /// Whether the dirty flag is set now: left for Windows' chkdsk (#519).
    pub dirty: bool,
}

// ---------------------------------------------------------------------------
// Generic (FsckIo-based) API
// ---------------------------------------------------------------------------

/// Progress callback type used by the long-running phases of [`fsck_io`]
/// / [`reset_logfile_io`]. Signature: `(phase, done, total)`:
/// * `phase` — short identifier string: `"check_logfile"`, `"replay_logfile"` and
///   `"clear_dirty"` from [`fsck_io`], `"reset_logfile"` from
///   [`reset_logfile_io`].
/// * `done` / `total` — bytes (or 0/1 for trivial single-write phases)
///   completed in the named phase.
///
/// Passed as `Option<&mut dyn FnMut(&str, u64, u64)>` to the IO fns.
///
/// `is_dirty` over an arbitrary `FsckIo`.
pub fn is_dirty_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    let (_, current) = locate_volume_flags_io(io)?;
    Ok(current & VOLUME_IS_DIRTY != 0)
}

/// `clear_dirty` over an arbitrary `FsckIo`. Makes no look for hibernation:
/// call [`refuse_hibernated_io`] first on a volume Windows may resume on.
pub fn clear_dirty_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    let (flag_disk_offset, current_flags) = locate_volume_flags_io(io)?;
    if current_flags & VOLUME_IS_DIRTY == 0 {
        return Ok(false);
    }
    let new_flags = current_flags & !VOLUME_IS_DIRTY;
    io.write_all_at(flag_disk_offset, &new_flags.to_le_bytes())
        .map_err(|e| format!("write volume flags: {e}"))?;
    io.sync().map_err(|e| format!("fsync: {e}"))?;
    // $Volume is record 3, which $MFTMirr mirrors (#145).
    crate::mft_io::sync_mftmirr_record_io(io, VOLUME_RECORD_NUMBER)?;
    Ok(true)
}

/// `set_dirty` over an arbitrary `FsckIo`. Makes no look for hibernation:
/// call [`refuse_hibernated_io`] first on a volume Windows may resume on.
pub fn set_dirty_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    let (flag_disk_offset, current_flags) = locate_volume_flags_io(io)?;
    if current_flags & VOLUME_IS_DIRTY != 0 {
        return Ok(false);
    }
    let new_flags = current_flags | VOLUME_IS_DIRTY;
    io.write_all_at(flag_disk_offset, &new_flags.to_le_bytes())
        .map_err(|e| format!("write volume flags: {e}"))?;
    io.sync().map_err(|e| format!("fsync: {e}"))?;
    crate::mft_io::sync_mftmirr_record_io(io, VOLUME_RECORD_NUMBER)?;
    Ok(true)
}

/// `upgrade_volume_version` over an arbitrary `FsckIo`.
///
/// Layout reminder (Linux-NTFS documentation): `$VOLUME_INFORMATION` value is
/// `reserved(8) + major(1) + minor(1) + flags(2)`. The major byte
/// therefore sits at `flag_disk_offset - 2`. We read and write all
/// four bytes (`major`, `minor`, `flags lo`, `flags hi`) in a single
/// `read_exact_at` / `write_all_at` so the version and flags are
/// guaranteed to come from the same on-disk snapshot.
///
/// **Atomicity caveat.** The single 4-byte write is atomic on any
/// modern storage *provided the 4 bytes sit within a single 512-byte
/// sector* — only then does the underlying device guarantee
/// torn-write freedom. NTFS attribute headers and resident-value
/// offsets are 8-byte aligned, so this holds for every conforming
/// `$VOLUME_INFORMATION` layout in practice, but the `debug_assert!`
/// below makes the requirement explicit rather than hoping a future
/// layout change doesn't silently break the guarantee.
///
/// Makes no look for hibernation: call [`refuse_hibernated_io`] first on a
/// volume Windows may resume on.
pub fn upgrade_volume_version_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    // Discard `locate`'s flag read; we'll re-fetch in a single 4-byte
    // read so version + flags share a snapshot (Greptile review on #36).
    let (flag_disk_offset, _stale_flags) = locate_volume_flags_io(io)?;
    let major_disk_offset = flag_disk_offset - 2;

    debug_assert!(
        major_disk_offset % 512 + 4 <= 512,
        "$VOLUME_INFORMATION major..flags ({major_disk_offset}+4) straddles a 512-byte sector boundary; \
         single-write atomicity guarantee no longer holds"
    );

    let mut vf = [0u8; 4];
    io.read_exact_at(major_disk_offset, &mut vf)
        .map_err(|e| format!("read volume version+flags: {e}"))?;
    let (major, minor) = (vf[0], vf[1]);
    let current_flags = u16::from_le_bytes([vf[2], vf[3]]);

    let needs_upgrade = major == 1 && minor == 2 && current_flags & VOLUME_UPGRADE_ON_MOUNT != 0;
    if !needs_upgrade {
        return Ok(false);
    }

    let new_flags = current_flags & !VOLUME_UPGRADE_ON_MOUNT;
    let mut new_bytes = [0u8; 4];
    new_bytes[0] = 3; // major
    new_bytes[1] = 1; // minor
    new_bytes[2..4].copy_from_slice(&new_flags.to_le_bytes());
    io.write_all_at(major_disk_offset, &new_bytes)
        .map_err(|e| format!("write volume version+flags: {e}"))?;
    io.sync().map_err(|e| format!("fsync: {e}"))?;
    crate::mft_io::sync_mftmirr_record_io(io, VOLUME_RECORD_NUMBER)?;
    Ok(true)
}

/// Retire the volume's change journal before this crate writes to it (#479).
///
/// A volume with an active change journal (`$Extend\$UsnJrnl`) promises
/// whoever reads it a record of every change after the last USN they saw:
/// Windows Search, backup, DFS-R and antivirus carry on from where they
/// stopped. This crate does not append to `$UsnJrnl:$J`, so its writes used
/// to leave the journal reporting the same id and the same next USN, and a
/// reader carrying on from its last USN missed them with no way to tell.
///
/// The journal's own contract is the way out: a reader that finds a new
/// `UsnJournalID` knows the records it holds no longer cover the volume and
/// scans it again. This sets `$VOLUME_INFORMATION`'s `0x0008` flag, the one
/// a writer that does not keep the journal leaves, and Windows answers it on
/// its next mount by giving the journal a new id, starting its records past
/// every one already in `$J`, and clearing the flag. The journal stays
/// active, at the size it was created with, and records what Windows does
/// from then on.
///
/// Nothing is written to a volume with no journal, or to one whose journal
/// Windows is already deleting (`0x0010`), which its next mount completes.
/// Running it again before Windows has mounted the volume keeps the same
/// flag and synchronizes the mirror, including after a failed mirror write.
///
/// `Ok(true)` when the flag was set now, `Ok(false)` when there was nothing
/// to do.
///
/// Makes no look for hibernation: call [`refuse_hibernated_io`] first on a
/// volume Windows may resume on.
pub fn retire_usn_journal_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    let (flag_disk_offset, current_flags) = locate_volume_flags_io(io)?;
    if current_flags & VOLUME_MOUNTED_ON_NT4 != 0 {
        // A previous attempt may have set the flag but failed to copy it
        // to the mirror. Do not allow a retry to bypass that failure.
        crate::mft_io::sync_mftmirr_record_io(io, VOLUME_RECORD_NUMBER)?;
        return Ok(false);
    }
    if current_flags & VOLUME_DELETE_USN_UNDERWAY != 0 {
        return Ok(false);
    }
    match crate::read::resolve_path(io, USN_JOURNAL_PATH) {
        Ok(_) => {}
        Err(e) if e.kind() == Kind::NotFound => return Ok(false),
        Err(e) => return Err(e.context("look up $Extend\\$UsnJrnl")),
    }
    let new_flags = current_flags | VOLUME_MOUNTED_ON_NT4;
    io.write_all_at(flag_disk_offset, &new_flags.to_le_bytes())
        .map_err(|e| format!("write volume flags: {e}"))?;
    io.sync().map_err(|e| format!("fsync: {e}"))?;
    crate::mft_io::sync_mftmirr_record_io(io, VOLUME_RECORD_NUMBER)?;
    Ok(true)
}

/// `reset_logfile` over an arbitrary `FsckIo`, with optional progress
/// emission. The callback is fired at least once (start, `done=0`) and
/// once at the end (`done=total`), plus one per `LOGFILE_CHUNK` of
/// overwrite in between.
#[allow(clippy::type_complexity)]
pub fn reset_logfile_io<'cb, T: FsckIo>(
    io: &mut T,
    mut progress: Option<&mut (dyn FnMut(&str, u64, u64) + 'cb)>,
) -> Result<u64, Error> {
    refuse_hibernated_io(io, "resetting $LogFile")?;
    let (logfile_disk_offset, logfile_size) = locate_logfile_data_io(io)?;

    if let Some(cb) = progress.as_deref_mut() {
        cb("reset_logfile", 0, logfile_size);
    }

    let buf = [LOGFILE_EMPTY_FILL; LOGFILE_CHUNK];
    let mut written: u64 = 0;
    while written < logfile_size {
        let n = std::cmp::min(logfile_size - written, LOGFILE_CHUNK as u64) as usize;
        io.write_all_at(logfile_disk_offset + written, &buf[..n])
            .map_err(|e| format!("write logfile: {e}"))?;
        written += n as u64;
        if let Some(cb) = progress.as_deref_mut() {
            // Emit progress after every chunk; for small $LogFiles this
            // is fine (a 2 MiB log → 32 callbacks at 64 KiB each).
            cb("reset_logfile", written, logfile_size);
        }
    }
    io.sync().map_err(|e| format!("fsync: {e}"))?;
    Ok(logfile_size)
}

/// `fsck` over an arbitrary `FsckIo`, with optional progress emission: the
/// dirty flag is left as it is ([`fsck_io_with`] with the default options).
#[allow(clippy::type_complexity)]
pub fn fsck_io<'cb, T: FsckIo>(
    io: &mut T,
    progress: Option<&mut (dyn FnMut(&str, u64, u64) + 'cb)>,
) -> Result<FsckReport, Error> {
    fsck_io_with(io, FsckOptions::default(), progress)
}

/// [`fsck_io`], with `options`.
#[allow(clippy::type_complexity)]
pub fn fsck_io_with<'cb, T: FsckIo>(
    io: &mut T,
    options: FsckOptions,
    mut progress: Option<&mut (dyn FnMut(&str, u64, u64) + 'cb)>,
) -> Result<FsckReport, Error> {
    // THE LOG DECIDES, WHATEVER THE DIRTY FLAG SAYS (#375, #376). The flag
    // and the log are separate facts: a volume hibernated or shut down with
    // Fast Startup can have a clear flag over a log that still records
    // work. So the log is read first, on every volume:
    //
    // * empty (all 0xFF): nothing to replay, and nothing to rewrite;
    // * clean (a restart area recording nothing to redo or undo): kept as
    //   it is, the log Windows expects to find;
    // * anything else is replayed in full (#137) -- or, when that cannot be
    //   done completely, refused before a byte is written.
    //
    // Then the dirty flag, if set and the caller asked (#519), is cleared.
    //
    // NOTHING AT ALL ON A VOLUME WINDOWS IS HIBERNATED ON. It resumes from
    // what it cached, and would not see the replay or the cleared flag.
    let seen = refuse_if_hibernated(io, "fsck")?;
    let mut emit = |phase: &str, done: u64, total: u64| {
        if let Some(cb) = progress.as_deref_mut() {
            cb(phase, done, total);
        }
    };
    emit("check_logfile", 0, 1);
    let (mut logfile, seen) = match (logfile_state_io(io), seen) {
        (Ok(state @ LogfileState::Pending(_)), seen) => (state, seen),
        (_, Seen::Unreadable(refusal)) => return Err(refusal),
        (state, seen) => (state?, seen),
    };
    emit("check_logfile", 1, 1);
    if let LogfileState::Pending(why) = &logfile {
        emit("replay_logfile", 0, 1);
        let refused = |e| {
            Error::io(format!(
                "{why}; {e}; fsck will not clear the dirty flag or rewrite the log over them"
            ))
        };
        let planned = plan_unhibernated(io, "fsck", seen, refused)?;
        write_replay_io(io, planned).map_err(refused)?;
        emit("replay_logfile", 1, 1);
        logfile = logfile_state_io(io)?;
    }

    let dirty_cleared = if options.clear_dirty {
        if is_dirty_io(io)? {
            if let Some(refused) = unordered(io, "clearing the dirty flag") {
                return Err(refused);
            }
        }
        emit("clear_dirty", 0, 1);
        let cleared = clear_dirty_io(io)?;
        emit("clear_dirty", 1, 1);
        cleared
    } else {
        false
    };

    Ok(FsckReport {
        logfile,
        dirty_cleared,
        dirty: is_dirty_io(io)?,
    })
}

/// Empty `$LogFile` once its replay has reached the volume, so that a stop
/// after any write leaves a log a rerun handles (#137). `log` is the log
/// as the replay read it, at `log_offset` on the volume.
///
/// Filling it with `0xFF` front to back, as [`reset_logfile_io`] does,
/// erased the restart pages first: a stop after that left records with no
/// restart area, which no replay could read, and the volume could no longer
/// be written. So the restart pages are marked clean first, the one
/// [`logfile_state_io`] reads first ahead of the other: from then on the
/// log reads as holding nothing to replay, whatever its records hold. Then
/// the records are erased.
///
/// What is left is the log Windows leaves on a clean dismount (#762): its
/// checkpoint page and that page's two tail copies, then the restart pages,
/// the second before the first, each in a write of its own, naming a
/// current LSN past every LSN the log held ([`crate::logfile::clean_log_past`]).
/// An all-`0xFF` log let Windows start its own LSNs at or below those the
/// replay left in MFT records and index blocks (#649), and redo trusts a
/// block's LSN. A log whose geometry that cannot be built over is emptied
/// to `0xFF`, as before.
fn empty_replayed_log_io<T: FsckIo>(
    io: &mut T,
    log: &[u8],
    log_offset: u64,
    last_lsn: u64,
    bytes_per_cluster: u64,
) -> Result<(), Error> {
    let past = last_lsn.max(crate::logfile::highest_lsn(log));
    let clean = crate::logfile::clean_log_past(
        &mut |off, len| {
            let start = usize::try_from(off).ok()?;
            log.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
        },
        past,
        bytes_per_cluster,
    );
    if let Err(e) = &clean {
        log::warn!(
            target: "fs_ntfs::fsck",
            "$LogFile is emptied to 0xFF: a clean log cannot be built over its geometry: {e}"
        );
    }
    let sync = |io: &mut T| {
        io.sync()
            .map_err(|e| Error::io(format!("replay $LogFile: sync: {e}")))
    };
    let (sps, marked) = crate::logfile::restart_pages_marked_clean(&mut |off, len| {
        let start = usize::try_from(off).ok()?;
        log.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
    })?;
    for (off, page) in &marked {
        io.write_all_at(log_offset + off, page)
            .map_err(|e| format!("replay $LogFile: mark the log clean: {e}"))?;
    }
    sync(io)?;
    let fill = [LOGFILE_EMPTY_FILL; LOGFILE_CHUNK];
    let mut at = 2 * sps;
    while at < log.len() {
        let n = (log.len() - at).min(LOGFILE_CHUNK);
        io.write_all_at(log_offset + at as u64, &fill[..n])
            .map_err(|e| format!("replay $LogFile: empty the log: {e}"))?;
        at += n;
    }
    sync(io)?;
    let Ok(clean) = clean else {
        for off in [sps, 0] {
            io.write_all_at(log_offset + off as u64, &fill[..sps])
                .map_err(|e| format!("replay $LogFile: empty the log: {e}"))?;
            sync(io)?;
        }
        return Ok(());
    };
    for (off, page) in &clean.records {
        io.write_all_at(log_offset + off, page)
            .map_err(|e| format!("replay $LogFile: write the checkpoint: {e}"))?;
    }
    sync(io)?;
    for (off, page) in &clean.restart {
        io.write_all_at(log_offset + off, page)
            .map_err(|e| format!("replay $LogFile: write the restart area: {e}"))?;
        sync(io)?;
    }
    log::info!(
        target: "fs_ntfs::fsck",
        "$LogFile left clean at current LSN {:#x}, past {past:#x}",
        clean.current_lsn
    );
    Ok(())
}

/// What [`replay_logfile_io`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    /// Log records read, from the oldest dirty page to the last record.
    pub records: u64,
    /// Redo operations applied (a record whose block already held it is
    /// not counted).
    pub applied: u64,
    /// Blocks written: MFT records, index blocks and bitmap clusters.
    pub blocks_written: u64,
    /// LSN of the checkpoint the analysis started from.
    pub checkpoint_lsn: u64,
    /// LSN of the last record replayed.
    pub last_lsn: u64,
}

/// Replay `$LogFile` on the volume at `path`. See [`replay_logfile_io`].
pub fn replay_logfile(path: impl AsRef<Path>) -> Result<ReplayReport, Error> {
    let mut io = PathIo::open(path.as_ref())?;
    replay_logfile_io(&mut io)
}

/// The volume as a planned replay would leave it, for reading only: each
/// read sees the planned writes over what is on disk.
struct Replayed<'a, T: ?Sized> {
    io: &'a mut T,
    writes: &'a std::collections::BTreeMap<u64, Vec<u8>>,
    /// The length of the longest write: how far before a read one may start.
    longest: u64,
}

impl<'a, T: ?Sized> Replayed<'a, T> {
    fn new(io: &'a mut T, writes: &'a std::collections::BTreeMap<u64, Vec<u8>>) -> Self {
        let longest = writes.values().map(Vec::len).max().unwrap_or(0) as u64;
        Self {
            io,
            writes,
            longest,
        }
    }
}

impl<T: BlockIo + ?Sized> BlockIo for Replayed<'_, T> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.io.read_exact_at(offset, buf)?;
        let end = offset + buf.len() as u64;
        let first = offset.saturating_sub(self.longest);
        for (&at, bytes) in self.writes.range(first..end) {
            let (from, to) = (at.max(offset), (at + bytes.len() as u64).min(end));
            if from < to {
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&bytes[(from - at) as usize..(to - at) as usize]);
            }
        }
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, _: &[u8]) -> Result<(), String> {
        Err(format!(
            "a planned replay is read, not written (byte {offset:#x})"
        ))
    }
    fn size(&self) -> u64 {
        self.io.size()
    }
    fn can_sync(&self) -> bool {
        self.io.can_sync()
    }
}

/// Keep the dirty flag set through a replay that rewrites `$Volume`.
///
/// The log can hold `$Volume`'s own record (the `freed` capture, #1231):
/// its redo puts back the flags Windows logged, which never carry a dirty
/// bit set outside the log. The flag is cleared only when the caller asks
/// (#519), and an in-place repair sets it first and keeps it set until it
/// is audited (#716), so no write may clear it on the way. When the volume
/// is dirty and the replayed flags are not, the planned bytes of the flags
/// get the bit back, in the same write; nothing else changes.
fn keep_dirty_through_replay<T: FsckIo>(
    io: &mut T,
    writes: &mut std::collections::BTreeMap<u64, Vec<u8>>,
) -> Result<(), Error> {
    if !is_dirty_io(io)? {
        return Ok(());
    }
    let (at, flags) = locate_volume_flags_io(&mut Replayed::new(&mut *io, &*writes))?;
    if flags & VOLUME_IS_DIRTY != 0 {
        return Ok(());
    }
    for (i, byte) in (flags | VOLUME_IS_DIRTY)
        .to_le_bytes()
        .into_iter()
        .enumerate()
    {
        let pos = at + i as u64;
        if let Some((&start, bytes)) = writes.range_mut(..=pos).next_back() {
            if let Some(b) = bytes.get_mut((pos - start) as usize) {
                *b = byte;
            }
        }
    }
    Ok(())
}

/// Why a replay or a dirty-flag repair is refused on `io`, when its writes
/// cannot be ordered (#518): the replayed metadata must be on the disk
/// before the log stops saying there is work to do, and a backend whose
/// sync does nothing could land the log's "clean" first. `None` when `io`
/// can sync.
fn unordered<T: BlockIo + ?Sized>(io: &T, doing: &str) -> Option<Error> {
    (!io.can_sync()).then(|| {
        Error::refused(format!(
            "{doing} refused: it needs its writes to reach the disk in order, and this \
             read/write callback pair has no flush callback to order them (#518). Use \
             an fs_core device made by fs_core_device_from_callbacks with a flush \
             callback, through fs_ntfs_fsck_with_fs_core_device or \
             fs_ntfs_mount_rw_with_fs_core_device_replaying_log"
        ))
    })
}

/// Every MFT record the log names has to be where this volume's `$MFT` has it, as
/// the replay leaves it (the log may grow `$MFT` and then fill the new records):
/// the records it changes, and those it names and finds already written, whose
/// `$MFTMirr` copy is then made from the volume's own copy. A log that is not this
/// volume's must not be replayed onto it. Checked before anything is written.
fn check_record_places<T: FsckIo>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    writes: &std::collections::BTreeMap<u64, Vec<u8>>,
    records: impl Iterator<Item = (u64, u64)>,
) -> Result<(), Error> {
    for (record, at) in records {
        let mut replayed = Replayed::new(&mut *io, writes);
        let here = crate::mft_io::mft_record_offset_io(&mut replayed, params, record)?;
        if here != at {
            return Err(Error::io(format!(
                "$LogFile puts MFT record {record} at byte {at:#x}, where this volume's $MFT \
                 has it at {here:#x}: the log is not this volume's, and nothing was written \
                 (rust-fs-ntfs#137)"
            )));
        }
    }
    Ok(())
}

/// Redo every change `$LogFile` holds that may not have reached the
/// volume, then empty the log, which the volume no longer needs (#137).
///
/// The whole replay is planned in memory first ([`crate::logfile_replay`]);
/// a log that cannot be replayed in full is refused with nothing written.
/// The metadata is written before the log is emptied, so a replay that
/// stops part-way leaves the log as it was, and running it again redoes
/// the same changes: every MFT record and index block carries the LSN of
/// the last change it holds, and is skipped once it holds it.
///
/// Refused with nothing written when Windows is hibernated on the volume
/// ([`hibernation_io`]), as it is or as the replay leaves it, or that cannot
/// be told.
pub fn replay_logfile_io<T: FsckIo>(io: &mut T) -> Result<ReplayReport, Error> {
    let seen = refuse_if_hibernated(io, "replaying $LogFile")?;
    let planned = plan_unhibernated(io, "replaying $LogFile", seen, |e| e)?;
    write_replay_io(io, planned)
}

/// [`replay_logfile_io`] without the look for hibernation, for a replay whose
/// writes are held in memory and never reach the volume.
pub(crate) fn replay_logfile_in_memory_io<T: FsckIo>(io: &mut T) -> Result<ReplayReport, Error> {
    let planned = plan_replay_io(io)?;
    write_replay_io(io, planned)
}

/// A replay of `$LogFile`, planned in full and not yet written.
struct PlannedReplay {
    plan: crate::logfile_replay::Plan,
    params: crate::mft_io::BootParams,
    /// The records the log names and finds already written, which only the
    /// mirror copy below uses.
    unchanged: Vec<(u64, u64)>,
    log: Vec<u8>,
    log_offset: u64,
    cluster_size: u64,
}

/// Plan the replay [`replay_logfile_io`] does, refused as it refuses. Writes
/// nothing.
fn plan_replay_io<T: FsckIo>(io: &mut T) -> Result<PlannedReplay, Error> {
    if let Some(refused) = unordered(io, "replaying $LogFile") {
        return Err(refused);
    }
    let (log_offset, log_size) = locate_logfile_data_io(io)?;
    let size = usize::try_from(log_size).map_err(|_| Error::io("$LogFile is too large"))?;
    let mut log = vec![0u8; size];
    io.read_exact_at(log_offset, &mut log)
        .map_err(|e| format!("read $LogFile: {e}"))?;
    let params = crate::mft_io::read_boot_params_io(io)?;
    let mut plan = crate::logfile_replay::plan(&log, &params, &mut |at, buf| {
        io.read_exact_at(at, buf)
            .map_err(|e| Error::io(format!("read byte {at:#x}: {e}")))
    })?;
    // A log that is not this volume's must not be replayed onto it: every
    // MFT record the log names has to be where this volume's $MFT has it,
    // as the replay leaves it -- the log may grow $MFT and then fill the new
    // records, and Windows' restart writes both.
    // The records the log names and finds already written matter only for the
    // mirror copy made below, so only those `$MFTMirr` holds are checked.
    let bound = crate::mft_io::mirror_records_bound(&params);
    let changed: std::collections::BTreeSet<u64> =
        plan.mft_records.iter().map(|&(record, _)| record).collect();
    let unchanged: Vec<(u64, u64)> = plan
        .mirror_records
        .iter()
        .copied()
        .filter(|&(record, _)| record < bound && !changed.contains(&record))
        .collect();
    check_record_places(
        io,
        &params,
        &plan.writes,
        plan.mft_records.iter().chain(&unchanged).copied(),
    )?;
    let log_end = log_offset + log_size;
    for (&at, bytes) in &plan.writes {
        if at < log_end && log_offset < at + bytes.len() as u64 {
            return Err(Error::io(format!(
                "$LogFile replay would write into the log itself at byte {at:#x}; nothing \
                 was written (rust-fs-ntfs#137)"
            )));
        }
    }
    keep_dirty_through_replay(io, &mut plan.writes)?;
    Ok(PlannedReplay {
        plan,
        cluster_size: params.cluster_size,
        unchanged,
        params,
        log,
        log_offset,
    })
}

/// Write a planned replay, then empty the log.
fn write_replay_io<T: FsckIo>(io: &mut T, planned: PlannedReplay) -> Result<ReplayReport, Error> {
    let PlannedReplay {
        plan,
        params,
        unchanged,
        log,
        log_offset,
        cluster_size,
    } = planned;
    for (&at, bytes) in &plan.writes {
        io.write_all_at(at, bytes)
            .map_err(|e| format!("replay $LogFile: write byte {at:#x}: {e}"))?;
    }
    for &(record, _) in &plan.mft_records {
        crate::mft_io::sync_mftmirr_record_io(io, record)?;
    }
    // A record the log names and an earlier, stopped replay already wrote is
    // copied to the mirror when its copy there differs, which it does when that
    // replay stopped before copying it. Before this copy existed such a replay
    // never touched the mirror and finished, so a mirror this one cannot find
    // or write does not stop it either: the record itself is right, the log can
    // still be emptied, and the check that follows a replay reports the mirror
    // that disagrees.
    for &(record, _) in &unchanged {
        if let Err(e) = crate::mft_io::sync_stale_mftmirr_record_with_io(io, &params, record) {
            log::warn!(
                target: "fs_ntfs::fsck",
                "$LogFile replay: $MFTMirr's copy of record {record} was not made: {e}"
            );
        }
    }
    io.sync()
        .map_err(|e| format!("replay $LogFile: sync: {e}"))?;
    empty_replayed_log_io(io, &log, log_offset, plan.last_lsn, cluster_size)?;
    log::info!(
        target: "fs_ntfs::fsck",
        "$LogFile replayed: {} records, {} redo operations, {} blocks written",
        plan.records,
        plan.applied,
        plan.writes.len()
    );
    Ok(ReplayReport {
        records: plan.records,
        applied: plan.applied,
        blocks_written: plan.writes.len() as u64,
        checkpoint_lsn: plan.checkpoint,
        last_lsn: plan.last_lsn,
    })
}

/// `hiberfil.sys`'s header: the first page, which says whether Windows is
/// hibernated on the volume.
const HIBERFIL_HEADER_BYTES: usize = 4096;

/// Why the volume must not be written, if Windows is hibernated on it
/// (#137); `None` if it is not.
///
/// Hibernation and Fast Startup save the running kernel, NTFS's cached
/// metadata included, in `hiberfil.sys` in the root, and the next boot
/// resumes from it. Windows does not see a change made in between: its
/// next write lands on metadata that no longer matches what it cached. The
/// log cannot tell this from a crash, so a replay is no answer either.
///
/// Not hibernated only when that is shown: the way to `hiberfil.sys` through the
/// root folder was read and there is none, or its header is all zeros, or begins `wake`, which
/// Windows writes once it has resumed. Any other header is (`hibr`, `HIBR`, a
/// resume in progress, one not known), as is a file too short to hold one. A
/// folder or a `hiberfil.sys` that cannot be read is an error, which a caller
/// about to write refuses.
pub fn hibernation_io<T: FsckIo + ?Sized>(io: &mut T) -> Result<Option<String>, Error> {
    let Some(record) = crate::read::find_in_root(io, "hiberfil.sys")
        .map_err(|e| e.context("look up hiberfil.sys"))?
    else {
        return Ok(None);
    };
    header_says_hibernated(io, record)
}

/// Whether the header of the file at `record`, a `hiberfil.sys`, says that
/// Windows is hibernated, and what it says.
fn header_says_hibernated<T: FsckIo + ?Sized>(
    io: &mut T,
    record: u64,
) -> Result<Option<String>, Error> {
    let header = crate::read::plain_start_of_data(io, record, HIBERFIL_HEADER_BYTES)
        .map_err(|e| e.context("read hiberfil.sys's header"))?;
    if header.len() < HIBERFIL_HEADER_BYTES {
        return Ok(Some(format!(
            "hiberfil.sys is {} bytes, too short to hold its {HIBERFIL_HEADER_BYTES}-byte header",
            header.len()
        )));
    }
    if header.iter().all(|&b| b == 0) || header[..4].eq_ignore_ascii_case(b"wake") {
        return Ok(None);
    }
    Ok(Some(format!(
        "hiberfil.sys's header begins {:?}",
        String::from_utf8_lossy(&header[..4])
    )))
}

/// What a look at a volume that is not refused outright showed.
#[must_use]
pub(crate) enum Seen {
    NotHibernated,
    /// `hiberfil.sys` could not be looked up or read: the refusal to give,
    /// unless more is known.
    Unreadable(Error),
}

/// Refuse to write to a volume Windows is hibernated on, before anything
/// is written: see [`hibernation_io`]. `doing` names what was refused.
pub(crate) fn refuse_if_hibernated<T: FsckIo + ?Sized>(
    io: &mut T,
    doing: &str,
) -> Result<Seen, Error> {
    match hibernation_io(io) {
        Ok(None) => Ok(Seen::NotHibernated),
        Ok(Some(why)) => Err(hibernated(doing, &why)),
        Err(e) => Ok(Seen::Unreadable(Error::refused(format!(
            "{doing} refused: hiberfil.sys could not be read ({e}), so Windows may be \
             hibernated on this volume. The volume can be read; to repair it, start Windows \
             and shut it down fully, or make a copy and repair the copy on a system that \
             does not resume from it"
        )))),
    }
}

fn hibernated(doing: &str, why: &str) -> Error {
    Error::refused(format!(
        "{doing} refused: Windows is hibernated on this NTFS volume ({why}). It resumes \
         from the state it saved there, NTFS's cached metadata included, and would not \
         see anything written now. Start Windows and shut it down fully, with Fast \
         Startup off, then try again"
    ))
}

/// Refuse `doing` only where the volume reads as hibernated, not where that
/// cannot be told: for a target that should be a new copy.
#[cfg(feature = "plan-file")]
pub(crate) fn refuse_known_hibernated_io<T: FsckIo + ?Sized>(
    io: &mut T,
    doing: &str,
) -> Result<(), Error> {
    match refuse_if_hibernated(io, doing)? {
        Seen::NotHibernated | Seen::Unreadable(_) => Ok(()),
    }
}

/// Refuse `doing` with nothing written when Windows is hibernated on the
/// volume ([`hibernation_io`]), or that cannot be told. For a caller about to
/// write with one of this crate's `_io` functions, which do not look.
pub fn refuse_hibernated_io<T: FsckIo + ?Sized>(io: &mut T, doing: &str) -> Result<(), Error> {
    match refuse_if_hibernated(io, doing)? {
        Seen::NotHibernated => Ok(()),
        Seen::Unreadable(refusal) => Err(refusal),
    }
}

/// [`refuse_hibernated_io`] for writes planned earlier, in the order they are
/// made: the volume is looked at as it is and as they leave it.
#[cfg(feature = "plan-file")]
pub(crate) fn refuse_hibernated_after_io<T: FsckIo + ?Sized>(
    io: &mut T,
    writes: &[(u64, &[u8])],
    doing: &str,
) -> Result<(), Error> {
    refuse_hibernated_io(io, doing)?;
    refuse_hibernated_io(&mut After::new(io, writes), doing)
}

/// For a resumed repair whose disk cannot be told ([`Seen::Unreadable`]): not
/// refused when what is unreadable is only what the repair itself wrote, so
/// that the volume reads with `undo` laid over it, and with `rest`, and
/// neither shows hibernation; nor does any MFT record of the file that can be
/// read.
///
/// Cut while writing a unit, `undo` is that unit's after-images and `rest` the
/// whole plan's. Cut between units, `undo` is the before-images of those
/// applied, the last first, which is the volume as the repair began, and
/// `rest` what is left to write.
#[cfg(feature = "plan-file")]
pub(crate) fn refuse_hibernated_resume_io<T: FsckIo + ?Sized>(
    io: &mut T,
    undo: &[(u64, &[u8])],
    rest: &[(u64, &[u8])],
    refusal: &Error,
    doing: &str,
) -> Result<(), Error> {
    refuse_known_record_io(io, refusal, doing)?;
    refuse_hibernated_io(&mut After::new(&mut *io, undo), doing)?;
    refuse_hibernated_io(&mut After::new(io, rest), doing)
}

/// Refuse when the file's own MFT record can be found, where the root folder
/// cannot be searched, unless its header shows it is not hibernated.
fn refuse_known_record_io<T: FsckIo + ?Sized>(
    io: &mut T,
    refusal: &Error,
    doing: &str,
) -> Result<(), Error> {
    let own = |e: Error| Error::refused(format!("{refusal}; {e}"));
    for record in crate::read::records_named_in_root(io, "hiberfil.sys").map_err(own)? {
        if let Some(why) = header_says_hibernated(io, record).map_err(own)? {
            return Err(hibernated(doing, &why));
        }
    }
    Ok(())
}

/// The volume with writes laid over it in order, for reading only.
#[cfg(feature = "plan-file")]
struct After<'a, T: ?Sized> {
    io: &'a mut T,
    writes: &'a [(u64, &'a [u8])],
    /// For each page of the volume written to, which writes do, in order.
    pages: std::collections::HashMap<u64, Vec<usize>>,
}

#[cfg(feature = "plan-file")]
impl<'a, T: ?Sized> After<'a, T> {
    const PAGE: u64 = 4096;

    fn new(io: &'a mut T, writes: &'a [(u64, &'a [u8])]) -> Self {
        let mut pages: std::collections::HashMap<u64, Vec<usize>> = Default::default();
        for (i, (at, bytes)) in writes.iter().enumerate() {
            let end = at.saturating_add(bytes.len() as u64);
            for page in at / Self::PAGE..end.div_ceil(Self::PAGE) {
                pages.entry(page).or_default().push(i);
            }
        }
        Self { io, writes, pages }
    }
}

#[cfg(feature = "plan-file")]
impl<T: BlockIo + ?Sized> BlockIo for After<'_, T> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.io.read_exact_at(offset, buf)?;
        let end = offset + buf.len() as u64;
        for page in offset / Self::PAGE..end.div_ceil(Self::PAGE) {
            let (start, stop) = (page * Self::PAGE, (page + 1) * Self::PAGE);
            for &i in self.pages.get(&page).into_iter().flatten() {
                let (at, bytes) = self.writes[i];
                let from = at.max(offset).max(start);
                let to = at.saturating_add(bytes.len() as u64).min(end).min(stop);
                if from < to {
                    buf[(from - offset) as usize..(to - offset) as usize]
                        .copy_from_slice(&bytes[(from - at) as usize..(to - at) as usize]);
                }
            }
        }
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, _: &[u8]) -> Result<(), String> {
        Err(format!(
            "planned writes are read, not made (byte {offset:#x})"
        ))
    }
    fn size(&self) -> u64 {
        self.io.size()
    }
}

/// Plan the replay of a log that holds work, on a volume that as it is does
/// not read as one Windows is hibernated on, or whose `hiberfil.sys` could
/// not be read. Refused, and nothing written, when the replay cannot be
/// planned in full, or the volume as the replay leaves it reads as hibernated
/// or its `hiberfil.sys` cannot be read: an entry for it, or a block the
/// look-up needs, may be in the log alone.
///
/// Where it could not be read as it is, the file's own MFT record is looked
/// for too, and refused unless its header shows it is not hibernated.
fn plan_unhibernated<T: FsckIo>(
    io: &mut T,
    doing: &str,
    seen: Seen,
    refused: impl Fn(Error) -> Error,
) -> Result<PlannedReplay, Error> {
    let planned = match (plan_replay_io(io), &seen) {
        (Ok(planned), _) => planned,
        (Err(e), Seen::NotHibernated) => return Err(refused(e)),
        (Err(e), Seen::Unreadable(refusal)) => {
            return Err(Error::refused(format!("{refusal}; {e}")))
        }
    };
    if let Seen::Unreadable(refusal) = seen {
        refuse_known_record_io(io, &refusal, doing)?;
    }
    refuse_hibernated_io(&mut Replayed::new(io, &planned.plan.writes), doing)?;
    Ok(planned)
}

/// Check a volume before it is opened for writing, and write nothing.
///
/// Refused when:
/// * the dirty flag is set. It asks for a check of the whole volume;
/// * `$LogFile` cannot be read;
/// * `$LogFile` holds work (#137). Windows leaves a log holding work after
///   a crash, which replaying it recovers, and after a Fast Startup
///   shutdown or a hibernation, which replaying it corrupts: Windows
///   resumes from what it cached and does not see the replay's changes.
///   Only `hiberfil.sys` tells the two apart, and only on the volume
///   Windows boots from, so the replay is the caller's to ask for: run
///   `fsck`, or [`prepare_rw_mount_replaying_io`].
///
/// Returns `None`: nothing was replayed.
pub fn prepare_rw_mount_io<T: FsckIo>(io: &mut T) -> Result<Option<ReplayReport>, Error> {
    prepare_rw_mount_as(io, false)
}

/// Make a volume ready to be opened for writing, as Windows does when it
/// mounts one after a crash: a `$LogFile` holding work is replayed first
/// ([`replay_logfile_io`]), so this crate's changes land on metadata that
/// already holds every change the log committed (#137). For a caller that
/// knows Windows is not going to resume from a Fast Startup shutdown or a
/// hibernation on this volume; see [`prepare_rw_mount_io`].
///
/// Refused with nothing written when:
/// * the dirty flag is set. It asks for a check of the whole volume, which
///   a replay is not, and it is not replayed first: nothing is written to a
///   volume the mount then declines;
/// * Windows is hibernated on the volume ([`hibernation_io`]);
/// * `$LogFile` cannot be read;
/// * the log holds work that cannot be replayed in full.
///
/// Returns what the replay did, or `None` when the log held nothing to
/// replay, in which case nothing was written. `io` needs to be writable
/// only when the log holds work.
pub fn prepare_rw_mount_replaying_io<T: FsckIo>(io: &mut T) -> Result<Option<ReplayReport>, Error> {
    prepare_rw_mount_as(io, true)
}

fn prepare_rw_mount_as<T: FsckIo>(io: &mut T, replay: bool) -> Result<Option<ReplayReport>, Error> {
    if is_dirty_io(io)? {
        return Err(Error::refused(
            "dirty NTFS volume: read-write mount refused; the dirty flag asks for the whole \
             volume to be checked (chkdsk on Windows, or fsck.ntfs) before it is written",
        ));
    }
    let seen = refuse_if_hibernated(io, "read-write mount")?;
    let (state, seen) = match (logfile_state_io(io), seen) {
        (Ok(state @ LogfileState::Pending(_)), seen) if replay => (state, seen),
        (_, Seen::Unreadable(refusal)) => return Err(refusal),
        (state, seen) => {
            let state = state.map_err(|e| {
                Error::refused(format!(
                    "read-write mount refused: $LogFile could not be read ({e}), so it may hold \
                     transactions that have not reached the volume"
                ))
            })?;
            (state, seen)
        }
    };
    let LogfileState::Pending(why) = &state else {
        return Ok(None);
    };
    if !replay {
        return Err(Error::refused(format!(
            "read-write mount refused: {why}. Windows leaves a $LogFile holding work after a \
             crash, which replaying it recovers, and after a Fast Startup shutdown or a \
             hibernation, which replaying it corrupts: Windows resumes from what it cached \
             and does not see the replay. Once Windows is known to have shut down fully, \
             replay the log with `fsck.ntfs -y` (fs_ntfs::fsck::fsck), or, through the \
             library, with a mount that asks for it (Filesystem::mount_rw_replaying_log, the \
             _replaying_log C ABI mounts)"
        )));
    }
    let refused = |e| Error::refused(format!("read-write mount refused: {why}; {e}"));
    let planned = plan_unhibernated(io, "read-write mount", seen, refused)?;
    let report = write_replay_io(io, planned).map_err(refused)?;
    log::info!(
        target: "fs_ntfs::fsck",
        "read-write mount replayed $LogFile first: {} redo operations from checkpoint LSN \
         {:#x} to LSN {:#x}",
        report.applied,
        report.checkpoint_lsn,
        report.last_lsn
    );
    Ok(Some(report))
}

// ---------------------------------------------------------------------------
// Read-only check: what a checker reports without writing anything
// ---------------------------------------------------------------------------

/// One thing [`check_io`] found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckFinding {
    /// `$MFTMirr`'s copy of this record is not byte-for-byte the record in
    /// `$MFT`. chkdsk compares the two and reports the same.
    MirrorMismatch { record: u64 },
    /// `$MFT`'s bitmap says this record is in use, and it does not read as
    /// one: no `FILE` signature, update-sequence fixups that do not match
    /// (a torn write), a header describing more bytes than the record
    /// has, or attributes a reader cannot walk (#515).
    BadRecord { record: u64, reason: String },
    /// `$MFTMirr` itself could not be read, so nothing was compared.
    MirrorUnreadable { reason: String },
    /// A non-resident attribute's run list does not decode, so which
    /// clusters it claims is not known.
    BadRunList {
        record: u64,
        type_code: u32,
        reason: String,
    },
    /// A run claims clusters past the volume's last: storage there is none
    /// of, which every read and write through it runs off the end of.
    RunOutsideVolume {
        record: u64,
        lcn: u64,
        clusters: u64,
    },
    /// Two run lists claim the same clusters, so a write through either
    /// corrupts the other.
    CrossLinkedClusters {
        lcn: u64,
        clusters: u64,
        records: (u64, u64),
    },
    /// `$Bitmap` marks clusters in use that no run list claims. Nothing can
    /// allocate them again until a checker frees them.
    LeakedClusters { clusters: u64, first_lcn: u64 },
    /// A run list claims clusters `$Bitmap` marks free, so the next
    /// allocation hands them out again.
    ClustersInUseMarkedFree { clusters: u64, first_lcn: u64 },
    /// `$Bitmap` could not be read, so no cluster was accounted for.
    BitmapUnreadable { reason: String },
    /// The `$ATTRIBUTE_LIST` of this base record names a record that is not
    /// one of the file's: one `$MFT`'s bitmap marks free, whose header is
    /// not in use, whose sequence number is not the entry's, or whose base
    /// reference names another file (#820); or an entry's type, name,
    /// lowest VCN and instance identify no attribute there (#821).
    BadAttributeList { record: u64, reason: String },
    /// On a volume tracking quotas, this owner's usage in
    /// `$Extend\$Quota:$Q` is not the sum of what its files'
    /// `$STANDARD_INFORMATION` charge it (#678). `usage` is `None` when
    /// `$Q` has no entry for an owner files are charged to. chkdsk recounts
    /// `$Q` and reports the same.
    QuotaUsageDrift {
        owner: u32,
        usage: Option<u64>,
        charged: u64,
    },
    /// The volume's `$Extend\$Quota:$Q` could not be read, so no owner's
    /// usage was compared.
    QuotaUnreadable { reason: String },
    /// On a volume tracking quotas, the file whose base record is `record`
    /// is `charged` in its `$STANDARD_INFORMATION`, but its allocation is
    /// `due`: its record plus each non-resident `$DATA` stream's allocated
    /// size, what this crate's recharge charges it (#861). Directories and
    /// compressed streams are not compared: what Windows charges them is
    /// still being measured (#1098). A listed file is compared through its
    /// list and a sparse stream as its allocation, as Windows charges it
    /// (#1093; `win-format-win-quota-mac-sparse-win-chkdsk`).
    QuotaChargeDrift { record: u64, charged: u64, due: u64 },
    /// The hard-link count in this base record's header is `links`, and
    /// the record holds `names` `$FILE_NAME` attributes a link counts: every
    /// one but a DOS-namespace name, which shares its link with the Win32
    /// name it shortens (#583). chkdsk recounts the names and reports the
    /// same. A file with an `$ATTRIBUTE_LIST`, whose names may live in
    /// extension records, and a record with no `$FILE_NAME` at all are not
    /// compared.
    LinkCountDrift { record: u64, links: u16, names: u16 },
    /// Directory `parent` indexes `name` for `record`, whose base and
    /// extension records have no matching `$FILE_NAME`.
    IndexEntryMissingFileName {
        record: u64,
        parent: u64,
        name: String,
    },
    /// File `record` has a `$FILE_NAME` for `name` under `parent`,
    /// whose `$I30` has no matching entry for that name and file.
    FileNameMissingIndexEntry {
        record: u64,
        parent: u64,
        name: String,
    },
    /// A directory's `$I30` could not be read to compare its names.
    DirectoryIndexUnreadable { parent: u64, reason: String },
}

/// What [`check_io`] read, and what it found.
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// `$Volume`'s dirty flag.
    pub dirty: bool,
    /// Whether `$LogFile` is all `0xFF` -- empty, nothing to replay. A log
    /// that is not empty may hold transactions, and this crate cannot
    /// replay them (#137), so a dirty volume with one is not repaired.
    pub logfile_empty: bool,
    /// What `$LogFile` holds as far as replay is concerned: empty, clean
    /// (a restart area recording nothing to redo or undo), or possibly
    /// transactions. A dirty volume is repairable unless this is
    /// [`LogfileState::Pending`] (#375).
    pub logfile: LogfileState,
    /// How many MFT records the bitmap marks in use, each of which was read.
    pub records_scanned: u64,
    /// How many clusters were compared with `$Bitmap`: every cluster of
    /// the volume, or none when `$LogFile` holds work. Mid-transaction,
    /// `$Bitmap` and the run lists disagree until the log is replayed, so
    /// they are compared after the replay, not before.
    pub clusters_scanned: u64,
    pub findings: Vec<CheckFinding>,
}

/// Is `$LogFile` all `0xFF` bytes? Reads the whole log; writes nothing.
pub fn logfile_is_empty_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    let (logfile_disk_offset, logfile_size) = locate_logfile_data_io(io)?;
    let mut buf = [0u8; LOGFILE_CHUNK];
    let mut checked = 0;
    while checked < logfile_size {
        let n = std::cmp::min(logfile_size - checked, LOGFILE_CHUNK as u64) as usize;
        io.read_exact_at(logfile_disk_offset + checked, &mut buf[..n])
            .map_err(|e| format!("read $LogFile: {e}"))?;
        if buf[..n].iter().any(|&byte| byte != LOGFILE_EMPTY_FILL) {
            return Ok(false);
        }
        checked += n as u64;
    }
    Ok(true)
}

/// What `$LogFile` holds, as far as replay is concerned. Reads the whole
/// log only to see whether it is all `0xFF`; otherwise the two restart
/// pages and at most the one page holding the last checkpoint. Writes
/// nothing. See [`crate::logfile`].
pub fn logfile_state_io<T: FsckIo>(io: &mut T) -> Result<LogfileState, Error> {
    if logfile_is_empty_io(io)? {
        return Ok(LogfileState::Empty);
    }
    let (logfile_disk_offset, logfile_size) = locate_logfile_data_io(io)?;
    Ok(crate::logfile::state_of_nonempty(&mut |off, len| {
        let end = off.checked_add(len as u64)?;
        if end > logfile_size {
            return None;
        }
        let mut buf = vec![0u8; len];
        io.read_exact_at(logfile_disk_offset + off, &mut buf).ok()?;
        Some(buf)
    }))
}

/// Check a volume WITHOUT WRITING ANYTHING: the dirty flag, whether
/// `$LogFile` is empty, `$MFTMirr` against `$MFT`, the header and attribute
/// chain of every MFT record `$MFT`'s bitmap marks in use (#515), and
/// `$Bitmap` against the clusters every run list in those records claims
/// (#517), the records every base record's `$ATTRIBUTE_LIST` names
/// (#820), each entry's attribute identity (#821), every extension
/// attribute's presence in its base record's list (#822), and, on a volume
/// tracking quotas, each owner's usage in `$Extend\$Quota:$Q` against what
/// its files are charged (#678), and each base record's hard-link count
/// against its `$FILE_NAME` attributes (#583). When the log has no work
/// to replay, compare directory `$I30` entries with the names in their
/// targets' base and extension records (#1506).
///
/// Windows' chkdsk remains the authority for a full structural check.
/// An error is a volume too damaged to answer the questions at all (no boot
/// sector, no `$MFT`, no `$Volume`).
pub fn check_io<T: FsckIo>(io: &mut T) -> Result<CheckReport, Error> {
    let dirty = is_dirty_io(io)?;
    let logfile = logfile_state_io(io)?;
    let logfile_empty = logfile == LogfileState::Empty;
    let params = crate::mft_io::read_boot_params_io(io)?;
    let record_size = params.file_record_size;
    let mut findings = Vec::new();

    // Clusters are counted only over a log with no work in it: see
    // `CheckReport::clusters_scanned`. The volume's clusters are the whole
    // ones total_sectors covers; NTFS's total_sectors leaves out the last
    // sector, the backup boot sector, so the last cluster may be partial,
    // and it is not the volume's.
    let account = !logfile.needs_replay();
    let volume_clusters = params.total_sectors / params.sectors_per_cluster.max(1);
    let mut claims = Vec::new();
    let mut every_claim_known = true;
    // What each owner's files are charged, from their
    // `$STANDARD_INFORMATION`, and whether every in-use record was read.
    let mut charged = std::collections::BTreeMap::<u32, u64>::new();
    let mut every_charge_known = true;
    // Files whose own charge is not what their allocation costs, reported
    // only if the volume turns out to track quotas.
    let mut charge_drift = Vec::new();
    let mut file_names = FileNameLinks::default();

    // Every in-use record reads as a record.
    let bitmap = crate::mft_bitmap::locate_io(io)?;
    let total = match &bitmap.layout {
        crate::mft_bitmap::MftBitmapLayout::Resident { total_bits, .. } => *total_bits,
        crate::mft_bitmap::MftBitmapLayout::NonResident { total_bits, .. } => *total_bits,
    };
    let mut records_scanned = 0;
    let mut raw = vec![0u8; record_size as usize];
    for record in 0..total {
        if !crate::mft_bitmap::is_allocated_io(io, &bitmap, record)? {
            continue;
        }
        records_scanned += 1;
        match read_in_use_record(io, &params, record, &mut raw) {
            Err(reason) => {
                findings.push(CheckFinding::BadRecord { record, reason });
                every_claim_known = false;
                every_charge_known = false;
            }
            Ok(rec) => {
                if let Some((owner, charge)) =
                    crate::write::quota_charge_of(&rec).filter(|&(o, _)| o != 0)
                {
                    *charged.entry(owner).or_default() += charge;
                    if let Some(due) = quota_charge_compared(io, record, &rec, record_size)? {
                        if charge != 0 && charge != due {
                            charge_drift.push(CheckFinding::QuotaChargeDrift {
                                record,
                                charged: charge,
                                due,
                            });
                        }
                    }
                }
                if account {
                    every_claim_known &=
                        claims_of(record, &rec, volume_clusters, &mut claims, &mut findings);
                }
                check_list_records(
                    io,
                    &bitmap,
                    record,
                    &rec,
                    &mut file_names.name_extensions,
                    &mut findings,
                );
                check_extension_list(io, record, &rec, &mut findings);
                check_link_count(record, &rec, &mut findings);
                if account {
                    file_names.collect(record, &rec);
                }
            }
        }
    }

    if account {
        file_names.check(io, &mut findings);
    }

    // $MFTMirr agrees with $MFT, byte for byte, on disk (fixups included:
    // the mirror is a copy of the stored record, not a re-encoding).
    match read_mirror(io, record_size) {
        Err(reason) => findings.push(CheckFinding::MirrorUnreadable {
            reason: reason.into(),
        }),
        Ok(mirror) => {
            let mirrored = mirror.len() as u64 / record_size;
            for record in 0..mirrored {
                let at = crate::mft_io::mft_record_offset_io(io, &params, record)?;
                io.read_exact_at(at, &mut raw)
                    .map_err(|e| format!("read MFT record {record}: {e}"))?;
                let start = (record * record_size) as usize;
                if mirror.get(start..start + raw.len()) != Some(&raw[..]) {
                    findings.push(CheckFinding::MirrorMismatch { record });
                }
            }
        }
    }

    let clusters_scanned = if account {
        account_clusters(
            io,
            volume_clusters,
            claims,
            every_claim_known,
            &mut findings,
        )
    } else {
        0
    };

    // Quota usage is compared only when every record's charge is known and
    // the log holds no work, for the same reason clusters are.
    if account && every_charge_known {
        if let Err(e) = check_quota_usage(io, &charged, charge_drift, &mut findings) {
            findings.push(CheckFinding::QuotaUnreadable {
                reason: e.to_string(),
            });
        }
    }

    Ok(CheckReport {
        dirty,
        logfile_empty,
        logfile,
        records_scanned,
        clusters_scanned,
        findings,
    })
}

/// Keep only linkage keys, grouped by parent. Like the cluster accounting
/// pass, this retains metadata proportional to the claims being compared.
type DirectoryNames = BTreeMap<(u64, Vec<u8>), bool>;

#[derive(Default)]
struct FileNameLinks {
    by_parent: BTreeMap<u64, DirectoryNames>,
    directories: Vec<u64>,
    name_extensions: BTreeSet<(u64, u64)>,
}

impl FileNameLinks {
    fn collect(&mut self, record: u64, rec: &[u8]) {
        use crate::mft_io::{record_flags, record_sequence, MFT_FLAG_DIRECTORY};
        use crate::read::{FIRST_LISTED_RECORD, ROOT_RECORD_NUMBER};

        let base_reference = u64_le(rec, REC_BASE_REFERENCE);
        let reference = record | (u64::from(record_sequence(rec)) << 48);
        if base_reference == 0
            && record_flags(rec) & MFT_FLAG_DIRECTORY != 0
            && (record == ROOT_RECORD_NUMBER
                || record >= FIRST_LISTED_RECORD
                || crate::attr_io::find_attribute(
                    rec,
                    AttrType::IndexRoot,
                    Some(crate::mkfs::stream::I30),
                )
                .is_some())
        {
            self.directories.push(reference);
        }

        let file_reference = if base_reference == 0 {
            reference
        } else {
            base_reference
        };
        // The root self-name and the reserved metadata records have special
        // linkage, and are also excluded by the ordinary directory listing.
        if file_reference & RECORD_NUMBER_MASK < FIRST_LISTED_RECORD {
            return;
        }

        for attr in crate::attr_io::iter_attributes(rec)
            .filter(|attr| attr.type_code == AttrType::FileName as u32)
        {
            let Some((start, len)) =
                crate::attr_io::resident_value_start(&attr).zip(attr.resident_value_length)
            else {
                continue;
            };
            let value = &rec[start..start + len as usize];
            let Some(&units) = value.get(0x40) else {
                continue;
            };
            let Some(name) = value.get(0x42..0x42 + usize::from(units) * 2) else {
                continue;
            };
            let parent = u64_le(value, 0);
            self.by_parent
                .entry(parent)
                .or_default()
                .insert((file_reference, name.to_vec()), false);
        }
    }

    fn check<T: FsckIo>(mut self, io: &mut T, findings: &mut Vec<CheckFinding>) {
        let unreadable: BTreeSet<u64> = findings
            .iter()
            .filter_map(|finding| match finding {
                CheckFinding::BadRecord { record, .. } => Some(*record),
                _ => None,
            })
            .collect();
        let unknown_names: BTreeSet<u64> = self
            .name_extensions
            .into_iter()
            .filter_map(|(base, extension)| unreadable.contains(&extension).then_some(base))
            .collect();
        for reference in self.directories {
            let parent = reference & RECORD_NUMBER_MASK;
            let mut names = self.by_parent.remove(&reference).unwrap_or_default();
            if let Err(error) = visit_directory_index_for_check(io, parent, |reference, name| {
                let record = reference & RECORD_NUMBER_MASK;
                if record < crate::read::FIRST_LISTED_RECORD || unreadable.contains(&record) {
                    return false;
                }
                if let Some(indexed) = names.get_mut(&(reference, name.to_vec())) {
                    *indexed = true;
                } else if !unknown_names.contains(&reference) {
                    findings.push(CheckFinding::IndexEntryMissingFileName {
                        record,
                        parent,
                        name: display_link_name(name),
                    });
                }
                false
            }) {
                findings.push(CheckFinding::DirectoryIndexUnreadable {
                    parent,
                    reason: error.to_string(),
                });
            } else {
                report_unindexed_names(parent, names, &unreadable, findings);
            }
        }
        // These references name a free slot, a non-directory, or an older
        // directory sequence. An unreadable slot already has a BadRecord.
        for (reference, names) in self.by_parent {
            let parent = reference & RECORD_NUMBER_MASK;
            if !unreadable.contains(&parent) {
                report_unindexed_names(parent, names, &unreadable, findings);
            }
        }
    }
}

fn report_unindexed_names(
    parent: u64,
    names: DirectoryNames,
    unreadable: &BTreeSet<u64>,
    findings: &mut Vec<CheckFinding>,
) {
    for ((reference, name), indexed) in names {
        let record = reference & RECORD_NUMBER_MASK;
        if !indexed && !unreadable.contains(&record) {
            findings.push(CheckFinding::FileNameMissingIndexEntry {
                record,
                parent,
                name: display_link_name(&name),
            });
        }
    }
}

fn display_link_name(name: &[u8]) -> String {
    let (pairs, _) = name.as_chunks::<2>();
    char::decode_utf16(pairs.iter().copied().map(u16::from_le_bytes))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Visit directory entries from one index node at a time. The visitor
/// returns true when it has found all the entries it needs.
fn visit_directory_index_for_check<T: FsckIo>(
    io: &mut T,
    parent: u64,
    mut visit: impl FnMut(u64, &[u8]) -> bool,
) -> Result<(), Error> {
    use crate::mkfs::stream::I30;
    use crate::{idx_block, index_io};

    let (_, _, directory, _) =
        crate::read::locate_attribute(io, parent, AttrType::IndexRoot, Some(I30))?
            .ok_or_else(|| Error::io("$INDEX_ROOT:$I30 not found"))?;
    let mut done = false;
    index_io::visit_index_root_entries(&directory, |reference, name, _, _| {
        done = done || visit(reference, name);
    })?;
    if !done
        && index_io::index_root_flags(&directory)
            .is_some_and(|flags| flags & index_io::IH_FLAG_HAS_SUBNODES != 0)
    {
        let allocation = idx_block::load_for_directory_check_io(io, parent, &directory)?;
        for ordinal in allocation.allocated_block_indices() {
            let block = idx_block::read_allocated_indx_block_io(io, &allocation, ordinal)?;
            index_io::visit_indx_block_entries(&block, |reference, name, _, _| {
                done = done || visit(reference, name);
            })?;
            if done {
                break;
            }
        }
    }
    Ok(())
}

/// The hard-link count in base record `record`'s header against the
/// `$FILE_NAME` attributes it holds, every one but a DOS-namespace name
/// (#583). `rec` is fixed up and its attributes walk. An extension record,
/// a file with an `$ATTRIBUTE_LIST`, and a record with no `$FILE_NAME` are
/// not compared: see [`CheckFinding::LinkCountDrift`].
fn check_link_count(record: u64, rec: &[u8], findings: &mut Vec<CheckFinding>) {
    const FILE_NAME_NAMESPACE: usize = 0x41;
    const NAMESPACE_DOS: u8 = 2;
    if u64_le(rec, REC_BASE_REFERENCE) != 0 {
        return;
    }
    let mut names = 0u16;
    let mut any_name = false;
    for loc in crate::attr_io::iter_attributes(rec) {
        if loc.type_code == AttrType::AttributeList as u32 {
            return;
        }
        if loc.type_code != AttrType::FileName as u32 {
            continue;
        }
        any_name = true;
        let namespace = crate::attr_io::resident_value_start(&loc)
            .and_then(|value| rec.get(value + FILE_NAME_NAMESPACE));
        match namespace {
            Some(&NAMESPACE_DOS) => {}
            Some(_) => names = names.saturating_add(1),
            // A non-resident or truncated $FILE_NAME is a malformed record,
            // which the attribute walk reports; its links are not counted.
            None => return,
        }
    }
    let links = u16::from_le_bytes([rec[REC_LINK_COUNT], rec[REC_LINK_COUNT + 1]]);
    if any_name && links != names {
        findings.push(CheckFinding::LinkCountDrift {
            record,
            links,
            names,
        });
    }
}

/// On a volume tracking quotas, each owner's usage in `$Extend\$Quota:$Q`
/// against `charged`, the sum of what its files' `$STANDARD_INFORMATION`
/// charge it, as chkdsk recounts it (#678). A volume with no `$Quota`, or
/// one whose quota control entry is missing or has tracking off, is not
/// checked. On a volume that is, `charge_drift`, the files whose own charge
/// is not what their allocation costs (#861), is reported too.
fn check_quota_usage<T: FsckIo>(
    io: &mut T,
    charged: &std::collections::BTreeMap<u32, u64>,
    charge_drift: Vec<CheckFinding>,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), Error> {
    use crate::view_index::{listed_data_io, listed_keys_io, QUOTA_INDEX, QUOTA_PATH};
    use crate::write::{
        QUOTA_CONTROL_OWNER, QUOTA_DATA_BYTES_USED, QUOTA_DATA_FLAGS, QUOTA_FLAG_TRACKING_ENABLED,
    };
    let upcase = crate::upcase::UpcaseTable::load_io(io)?;
    let mut quota_rec = crate::read::ROOT_RECORD_NUMBER;
    for component in QUOTA_PATH.trim_start_matches('/').split('/') {
        // `$Extend` is record 11, not whatever the root's case-insensitive
        // index lists first: a regular file named `$EXTEND` can sort ahead of
        // it (#1509). The rest are looked up by name in the checker's own
        // reader, which validates the index blocks the writer's does not.
        if let Some(extend) = crate::read::system_record_in_root(io, quota_rec, component) {
            quota_rec = extend;
            continue;
        }
        let wanted: Vec<_> = component.encode_utf16().collect();
        let mut child = None;
        visit_directory_index_for_check(io, quota_rec, |reference, name| {
            let (pairs, _) = name.as_chunks::<2>();
            let units: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
            if upcase.cmp_names(&wanted, &units).is_eq() {
                child = Some(reference);
            }
            child.is_some()
        })?;
        let Some(reference) = child else {
            return Ok(());
        };
        quota_rec = reference & RECORD_NUMBER_MASK;
        let (_, record) = crate::mft_io::read_mft_record_io(io, quota_rec)?;
        crate::read::refuse_if_stale(&record, quota_rec, (reference >> 48) as u16, component)?;
    }
    let field = |data: &[u8], at: usize, n: usize| -> Result<u64, Error> {
        let bytes = data.get(at..at + n).ok_or_else(|| {
            Error::io(format!("{QUOTA_PATH}: a $Q entry of {} bytes", data.len()))
        })?;
        let mut value = [0u8; 8];
        value[..n].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    };
    // No quota control entry, as earlier versions of this crate's mkfs
    // wrote `$Q`, is no flags saying tracking is on (#1111 revisits this).
    let control_key = QUOTA_CONTROL_OWNER.to_le_bytes();
    let Some(control) = listed_data_io(io, quota_rec, QUOTA_INDEX, &control_key)? else {
        return Ok(());
    };
    if field(&control, QUOTA_DATA_FLAGS, 4)? & u64::from(QUOTA_FLAG_TRACKING_ENABLED) == 0 {
        return Ok(());
    }
    findings.extend(charge_drift);
    let mut seen = std::collections::BTreeSet::new();
    for (key, _) in listed_keys_io(io, quota_rec, QUOTA_INDEX)? {
        let owner =
            u32::from_le_bytes(key.as_slice().try_into().map_err(|_| {
                Error::io(format!("{QUOTA_PATH}: a $Q key of {} bytes", key.len()))
            })?);
        if owner == QUOTA_CONTROL_OWNER {
            continue;
        }
        seen.insert(owner);
        let data = listed_data_io(io, quota_rec, QUOTA_INDEX, &key)?
            .ok_or_else(|| Error::io(format!("{QUOTA_PATH}: owner {owner}'s entry is gone")))?;
        let usage = field(&data, QUOTA_DATA_BYTES_USED, 8)?;
        let files = charged.get(&owner).copied().unwrap_or(0);
        if usage != files {
            findings.push(CheckFinding::QuotaUsageDrift {
                owner,
                usage: Some(usage),
                charged: files,
            });
        }
    }
    for (&owner, &files) in charged {
        if !seen.contains(&owner) {
            findings.push(CheckFinding::QuotaUsageDrift {
                owner,
                usage: None,
                charged: files,
            });
        }
    }
    Ok(())
}

/// What the file whose base record is `record` is due to be charged, as
/// this crate's recharge works it out ([`crate::write::quota_charge_due_io`]),
/// or `None` when its charge is not compared: an extension record, which
/// carries no charge of its own; a directory; and one with a compressed
/// `$DATA` stream, whose charge Windows has not been measured making yet
/// (#1098). A sparse stream is compared as its allocation, as Windows
/// charges it. A file whose `$ATTRIBUTE_LIST` keeps a stream or an
/// extension record elsewhere is compared through the list, as recharging
/// it is.
fn quota_charge_compared<T: FsckIo>(
    io: &mut T,
    record_number: u64,
    record: &[u8],
    record_size: u64,
) -> Result<Option<u64>, Error> {
    const COMPRESSED: u16 = 0x00FF;
    const ATTR_FLAGS: usize = 0x0C;
    let Some(base) = record.get(REC_BASE_REFERENCE..REC_BASE_REFERENCE + 8) else {
        return Ok(None);
    };
    if base != [0; 8]
        || crate::mft_io::record_flags(record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0
    {
        return Ok(None);
    }
    let plain = |rec: &[u8]| {
        crate::attr_io::iter_attributes(rec)
            .filter(|a| a.type_code == AttrType::Data as u32)
            .all(|a| {
                rec.get(a.attr_offset + ATTR_FLAGS..a.attr_offset + ATTR_FLAGS + 2)
                    .is_some_and(|f| u16::from_le_bytes([f[0], f[1]]) & COMPRESSED == 0)
            })
    };
    if !plain(record)
        || crate::attr_io::find_attribute(record, AttrType::AttributeList, None).is_none()
    {
        return Ok(plain(record).then(|| crate::write::quota_charge_due(record, record_size)));
    }
    let list = crate::read::read_attribute_value(io, record_number, AttrType::AttributeList, None)?;
    let mut holders: Vec<u64> = crate::read::parse_attribute_list(&list)?
        .into_iter()
        .filter(|e| e.type_code == AttrType::Data as u32 && e.starting_vcn == 0)
        .map(|e| e.record_number)
        .filter(|&n| n != record_number)
        .collect();
    holders.sort_unstable();
    holders.dedup();
    for n in holders {
        let (_, extension) = crate::mft_io::read_mft_record_io(io, n)?;
        if !plain(&extension) {
            return Ok(None);
        }
    }
    Ok(Some(crate::write::quota_charge_due_io(
        io,
        record_number,
        record,
        record_size,
    )?))
}

/// The records `$MFTMirr` holds, as stored: as many as its data declares,
/// up to [`crate::mft_io::mirror_records_bound`] -- the first four
/// (`$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`), or a whole cluster of
/// records when a cluster holds more, as Windows formats it (#481).
fn read_mirror<T: FsckIo>(io: &mut T, record_size: u64) -> Result<Vec<u8>, Error> {
    let params = crate::mft_io::read_boot_params_io(io)?;
    let mirror_bytes = crate::read::read_stat(io, 1)?.size;
    let mirrored = crate::mft_io::mirror_records_bound(&params).min(mirror_bytes / record_size);
    crate::read::read_attribute_range(
        io,
        1,
        AttrType::Data,
        None,
        0,
        (mirrored * record_size) as usize,
    )
}

/// An in-use record, fixups applied, or why it does not read as one.
fn read_in_use_record<T: FsckIo>(
    io: &mut T,
    params: &crate::mft_io::BootParams,
    record: u64,
    raw: &mut [u8],
) -> Result<Vec<u8>, String> {
    let at = crate::mft_io::mft_record_offset_io(io, params, record).map_err(String::from)?;
    io.read_exact_at(at, raw)
        .map_err(|e| format!("unreadable: {e}"))?;
    if &raw[0..4] != b"FILE" {
        return Err(format!(
            "no FILE signature (found {:02x} {:02x} {:02x} {:02x})",
            raw[0], raw[1], raw[2], raw[3]
        ));
    }
    let mut fixed = raw.to_vec();
    crate::mft_io::apply_fixup_on_read(&mut fixed, params.bytes_per_sector)
        .map_err(|e| format!("update sequence: {e}"))?;
    if crate::mft_io::record_flags(&fixed) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
        return Err("the bitmap marks it in use and its header does not".to_string());
    }
    // The header's own lengths, as every reader of the record checks them.
    let (_, rec) = crate::mft_io::read_mft_record_io(io, record).map_err(String::from)?;
    match attribute_structure_reason(&rec, params.cluster_size) {
        Some(reason) => Err(reason),
        None => Ok(rec),
    }
}

/// The record-number half of an MFT reference; the top 16 bits are the
/// sequence number.
const RECORD_NUMBER_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const REC_SEQUENCE: usize = 0x10;
/// Where an `$ATTRIBUTE_LIST` entry keeps its length and the MFT reference
/// of the record holding its attribute.
const LIST_ENTRY_LENGTH: usize = 4;
const LIST_ENTRY_REFERENCE: usize = 0x10;
const LIST_ENTRY_MIN: usize = 0x1A;

/// Report a `BadAttributeList` for base record `base` when its
/// `$ATTRIBUTE_LIST` names a record that is not one of the file's (#820):
/// one `$MFT`'s bitmap marks free, that does not read, whose header is not
/// in use, whose sequence number is not the entry's, or whose base
/// reference names another file; or an entry identifies no attribute in
/// that record by type, exact UTF-16 name, lowest VCN and instance (#821).
/// An entry for the list itself is invalid even when it matches (#1040).
/// Descending attribute type codes identify the out-of-order entry (#1043).
/// `rec` is the fixed-up base record. A record with no list, or an
/// extension record, is left alone.
fn check_list_records<T: FsckIo>(
    io: &mut T,
    bitmap: &crate::mft_bitmap::MftBitmap,
    base: u64,
    rec: &[u8],
    name_extensions: &mut BTreeSet<(u64, u64)>,
    findings: &mut Vec<CheckFinding>,
) {
    if u64_le(rec, REC_BASE_REFERENCE) != 0
        || crate::attr_io::find_attribute(rec, AttrType::AttributeList, None).is_none()
    {
        return;
    }
    let mut report = |reason: String| {
        findings.push(CheckFinding::BadAttributeList {
            record: base,
            reason,
        })
    };
    let value = match crate::read::read_attribute_value(io, base, AttrType::AttributeList, None) {
        Ok(value) => value,
        Err(e) => return report(format!("its $ATTRIBUTE_LIST does not read: {e}")),
    };
    let mut references: Vec<u64> = Vec::new();
    let mut entries = Vec::new();
    let mut previous_type = None;
    let mut at = 0;
    while at + LIST_ENTRY_MIN <= value.len() {
        let length = u16::from_le_bytes([
            value[at + LIST_ENTRY_LENGTH],
            value[at + LIST_ENTRY_LENGTH + 1],
        ]) as usize;
        if length < LIST_ENTRY_MIN || at + length > value.len() {
            return report(format!(
                "its $ATTRIBUTE_LIST entry at {at} has length {length}, which the list's {} \
                 bytes cannot hold",
                value.len()
            ));
        }
        let ty = u32::from_le_bytes(value[at..at + 4].try_into().expect("type"));
        if let Some((previous_at, previous)) = previous_type {
            if ty < previous {
                report(format!(
                    "its $ATTRIBUTE_LIST entry at {at} has type {ty:#x}, out of type order \
                     after entry at {previous_at} with type {previous:#x}"
                ));
            }
        }
        previous_type = Some((at, ty));
        if ty == AttrType::AttributeList as u32 {
            report(format!(
                "its $ATTRIBUTE_LIST entry at {at} has type 0x20 and lists itself"
            ));
        }
        let reference = u64_le(&value, at + LIST_ENTRY_REFERENCE);
        let holder = reference & RECORD_NUMBER_MASK;
        if ty == AttrType::FileName as u32 && holder != base {
            // The list identifies the name attribute's holder and instance,
            // but its parent and spelling live only in the holder's value.
            let base_reference = base | (u64::from(crate::mft_io::record_sequence(rec)) << 48);
            name_extensions.insert((base_reference, holder));
        }
        if !references.contains(&reference) {
            references.push(reference);
        }
        entries.push((at, &value[at..at + length]));
        at += length;
    }
    for reference in references {
        let n = reference & RECORD_NUMBER_MASK;
        let sequence = (reference >> 48) as u16;
        match crate::mft_bitmap::is_allocated_io(io, bitmap, n) {
            Ok(true) => {}
            Ok(false) => {
                report(format!(
                    "its $ATTRIBUTE_LIST names record {n}, which $MFT's bitmap marks free"
                ));
                continue;
            }
            Err(e) => {
                report(format!(
                    "its $ATTRIBUTE_LIST names record {n}, past $MFT's bitmap: {e}"
                ));
                continue;
            }
        }
        let named = match crate::mft_io::read_mft_record_io(io, n) {
            Ok((_, named)) => named,
            Err(e) => {
                report(format!(
                    "its $ATTRIBUTE_LIST names record {n}, which does not read: {e}"
                ));
                continue;
            }
        };
        if crate::mft_io::record_flags(&named) & crate::mft_io::MFT_FLAG_IN_USE == 0 {
            report(format!(
                "its $ATTRIBUTE_LIST names record {n}, which is not in use"
            ));
        }
        let stored = u16::from_le_bytes([named[REC_SEQUENCE], named[REC_SEQUENCE + 1]]);
        if stored != sequence {
            report(format!(
                "its $ATTRIBUTE_LIST names record {n} with sequence {sequence}, and the record's \
                 sequence is {stored}"
            ));
        }
        let owner = u64_le(&named, REC_BASE_REFERENCE) & RECORD_NUMBER_MASK;
        if n != base && owner != base {
            report(format!(
                "its $ATTRIBUTE_LIST names record {n}, whose base record is {owner}"
            ));
        }
        for &(at, entry) in &entries {
            if u64_le(entry, LIST_ENTRY_REFERENCE) != reference {
                continue;
            }
            let ty = u32::from_le_bytes(entry[..4].try_into().expect("type"));
            let vcn = u64_le(entry, 8);
            let id = u16::from_le_bytes([entry[24], entry[25]]);
            let name_len = usize::from(entry[6]) * 2;
            let name_at = if name_len == 0 {
                0
            } else {
                usize::from(entry[7])
            };
            let Some(name) = entry
                .get(name_at..name_at + name_len)
                .filter(|_| name_len == 0 || name_at >= LIST_ENTRY_MIN)
            else {
                report(format!(
                    "its $ATTRIBUTE_LIST entry at {at} has a name outside the entry"
                ));
                continue;
            };
            let found = crate::attr_io::iter_attributes(&named).any(|a| {
                if a.type_code != ty
                    || a.attribute_id != id
                    || usize::from(a.name_length) * 2 != name_len
                {
                    return false;
                }
                let attr = &named[a.attr_offset..a.attr_offset + a.attr_length];
                let first_vcn = if a.is_resident { 0 } else { u64_le(attr, 16) };
                let start = if name_len == 0 {
                    0
                } else {
                    usize::from(a.name_offset)
                };
                first_vcn == vcn && attr.get(start..start + name_len) == Some(name)
            });
            if !found {
                let (pairs, _) = name.as_chunks::<2>();
                let name = String::from_utf16_lossy(
                    &pairs
                        .iter()
                        .copied()
                        .map(u16::from_le_bytes)
                        .collect::<Vec<_>>(),
                );
                report(format!(
                    "its $ATTRIBUTE_LIST entry at {at} names record {n}, which holds no attribute \
                     with type {ty:#x}, name {name:?}, lowest VCN {vcn}, instance {id}"
                ));
            }
        }
    }
}

/// Walk extensions independently of the list: an extension whose last
/// entry was removed cannot be discovered by following list references.
fn check_extension_list<T: FsckIo>(
    io: &mut T,
    extension: u64,
    rec: &[u8],
    findings: &mut Vec<CheckFinding>,
) {
    let owner = u64_le(rec, REC_BASE_REFERENCE);
    if owner == 0 {
        return;
    }
    let base = owner & RECORD_NUMBER_MASK;
    let mut report = |reason| {
        findings.push(CheckFinding::BadAttributeList {
            record: base,
            reason,
        })
    };
    let value = match crate::read::read_attribute_value(io, base, AttrType::AttributeList, None) {
        Ok(value) => value,
        Err(e) => {
            return report(format!(
                "extension record {extension} has no readable base $ATTRIBUTE_LIST: {e}"
            ))
        }
    };
    let mut entries = Vec::new();
    let mut at = 0;
    while at + LIST_ENTRY_MIN <= value.len() {
        let len = u16::from_le_bytes([value[at + 4], value[at + 5]]) as usize;
        if len < LIST_ENTRY_MIN || at + len > value.len() {
            // The base-record walk reports the malformed entry itself.
            return;
        }
        entries.push(&value[at..at + len]);
        at += len;
    }
    let sequence = u16::from_le_bytes([rec[REC_SEQUENCE], rec[REC_SEQUENCE + 1]]);
    let reference = extension | (u64::from(sequence) << 48);
    for loc in crate::attr_io::iter_attributes(rec) {
        let attr = &rec[loc.attr_offset..loc.attr_offset + loc.attr_length];
        let name_len = usize::from(loc.name_length) * 2;
        let name_at = if name_len == 0 {
            0
        } else {
            usize::from(loc.name_offset)
        };
        let name = &attr[name_at..name_at + name_len];
        let vcn = if loc.is_resident { 0 } else { u64_le(attr, 16) };
        let found = entries.iter().any(|entry| {
            let entry_name_len = usize::from(entry[6]) * 2;
            let entry_name_at = if entry_name_len == 0 {
                0
            } else {
                usize::from(entry[7])
            };
            u64_le(entry, LIST_ENTRY_REFERENCE) == reference
                && u32::from_le_bytes(entry[..4].try_into().expect("type")) == loc.type_code
                && u16::from_le_bytes([entry[24], entry[25]]) == loc.attribute_id
                && u64_le(entry, 8) == vcn
                && entry_name_len == name_len
                && (entry_name_len == 0 || entry_name_at >= LIST_ENTRY_MIN)
                && entry.get(entry_name_at..entry_name_at + entry_name_len) == Some(name)
        });
        if !found {
            let (pairs, _) = name.as_chunks::<2>();
            let name = String::from_utf16_lossy(
                &pairs
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>(),
            );
            report(format!(
                "extension record {extension} holds attribute at {}, type {:#x}, name {name:?}, \
                 lowest VCN {vcn}, instance {}, which no $ATTRIBUTE_LIST entry names",
                loc.attr_offset, loc.type_code, loc.attribute_id
            ));
        }
    }
}

fn u64_le(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// Record-header and attribute-header offsets the walk below reads.
const REC_ATTRS_OFFSET: usize = 0x14;
const REC_BYTES_IN_USE: usize = 0x18;
const REC_LINK_COUNT: usize = 0x12;
const REC_BASE_REFERENCE: usize = 0x20;
const REC_NEXT_ATTRIBUTE_ID: usize = 0x28;
const ATTR_END: u32 = 0xFFFF_FFFF;
const RESIDENT_HEADER: usize = 0x18;
const NON_RESIDENT_HEADER: usize = 0x40;

/// What a reader walking `record`'s attributes would find wrong with them,
/// or `None` (#515). `record` is fixed up, and its header's lengths are
/// already known to fit it.
///
/// Each attribute is checked as Windows writes one, and as ntfs-3g
/// refuses one that is not: a length that holds its own header and stays
/// inside the bytes in use; a non-resident flag of 0 or 1; a type NTFS
/// defines, in non-descending order; a name inside the attribute; an id
/// below the header's next id and shared with no other attribute; a
/// resident value 8-aligned and inside the attribute; a run list that
/// decodes and holds exactly the clusters from the lowest VCN to the
/// highest, and, in a base record with no `$ATTRIBUTE_LIST` (where an
/// attribute is never split), the allocated size those clusters make.
/// The chain must end with the end marker, and the bytes in use eight
/// bytes after it.
///
/// Attributes of one type are not checked for name order: that order is
/// a collation this check does not hold the volume's `$UpCase` for.
fn attribute_structure_reason(record: &[u8], cluster_size: u64) -> Option<String> {
    let u16_at = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().expect("4 bytes"));
    let u64_at = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().expect("8 bytes"));
    let bytes_in_use = u32_at(REC_BYTES_IN_USE) as usize;
    let next_id = u16_at(REC_NEXT_ATTRIBUTE_ID);
    let base_record = u64_at(REC_BASE_REFERENCE) == 0;
    let mut at = u16_at(REC_ATTRS_OFFSET) as usize;
    let mut previous = 0u32;
    let mut ids = Vec::new();
    let mut has_list = false;
    loop {
        if at + 4 > bytes_in_use {
            return Some(format!(
                "its attributes reach the {bytes_in_use} bytes in use with no end marker"
            ));
        }
        let ty = u32_at(at);
        if ty == ATTR_END {
            if at + 8 != bytes_in_use {
                return Some(format!(
                    "its end marker is at {at}, so {} bytes are in use, and its header says \
                     {bytes_in_use}",
                    at + 8
                ));
            }
            return None;
        }
        if at + RESIDENT_HEADER > bytes_in_use {
            return Some(format!(
                "attribute {ty:#x} at {at} runs past the {bytes_in_use} bytes in use"
            ));
        }
        let len = u32_at(at + 4) as usize;
        let non_resident = record[at + 8];
        if non_resident > 1 {
            return Some(format!(
                "attribute {ty:#x} at {at} has non-resident flag {non_resident}, not 0 or 1"
            ));
        }
        let header = if non_resident == 1 {
            NON_RESIDENT_HEADER
        } else {
            RESIDENT_HEADER
        };
        if len < header || !len.is_multiple_of(8) || at + len > bytes_in_use {
            return Some(format!(
                "attribute {ty:#x} at {at} has length {len}, which is not a multiple of 8 of at \
                 least {header} inside the {bytes_in_use} bytes in use"
            ));
        }
        if !ty.is_multiple_of(0x10) || !(0x10..=0x100).contains(&ty) {
            return Some(format!(
                "attribute {ty:#x} at {at} is of a type NTFS does not define"
            ));
        }
        if ty < previous {
            return Some(format!(
                "attribute {ty:#x} at {at} follows attribute {previous:#x}, out of type order"
            ));
        }
        previous = ty;
        has_list |= ty == AttrType::AttributeList as u32;
        let name_length = record[at + 9] as usize;
        let name_offset = u16_at(at + 0x0A) as usize;
        if name_length > 0 && name_offset + 2 * name_length > len {
            return Some(format!(
                "attribute {ty:#x} at {at} has a name of {name_length} characters at \
                 {name_offset}, past its {len} bytes"
            ));
        }
        let id = u16_at(at + 0x0E);
        if id >= next_id {
            return Some(format!(
                "attribute {ty:#x} at {at} has id {id}, and the header's next id is {next_id}"
            ));
        }
        if ids.contains(&id) {
            return Some(format!(
                "attribute {ty:#x} at {at} has id {id}, which another attribute has"
            ));
        }
        ids.push(id);
        if non_resident == 0 {
            let value_length = u32_at(at + 0x10) as usize;
            let value_offset = u16_at(at + 0x14) as usize;
            if !value_offset.is_multiple_of(8)
                || value_offset < RESIDENT_HEADER
                || value_offset + value_length > len
            {
                return Some(format!(
                    "attribute {ty:#x} at {at} has a {value_length}-byte value at \
                     {value_offset}, which is not 8-aligned inside its {len} bytes"
                ));
            }
        } else {
            let lowest = u64_at(at + 0x10);
            let highest = u64_at(at + 0x18) as i64;
            let pairs = u16_at(at + 0x20) as usize;
            if pairs < NON_RESIDENT_HEADER || pairs > len {
                return Some(format!(
                    "attribute {ty:#x} at {at} has its run list at {pairs}, outside its \
                     {len} bytes"
                ));
            }
            // A run list that does not decode is [`CheckFinding::BadRunList`],
            // which the cluster accounting reports with the attribute.
            let Ok(runs) = crate::data_runs::decode_runs(&record[at + pairs..at + len]) else {
                at += len;
                continue;
            };
            let clusters: u64 = runs.iter().map(|r| r.length).sum();
            let span = highest as i128 + 1 - lowest as i128;
            if span != clusters as i128 {
                return Some(format!(
                    "attribute {ty:#x} at {at} covers VCNs {lowest} to {highest}, and its run \
                     list holds {clusters} clusters"
                ));
            }
            let allocated = u64_at(at + 0x28);
            if lowest == 0
                && base_record
                && !has_list
                && Some(allocated) != clusters.checked_mul(cluster_size)
            {
                return Some(format!(
                    "attribute {ty:#x} at {at} says {allocated} bytes are allocated, and its \
                     run list holds {clusters} clusters of {cluster_size}"
                ));
            }
        }
        at += len;
    }
}

/// Clusters [`account_clusters`] reads of `$Bitmap` at a time: 32 KiB.
const BITMAP_CHUNK_BITS: u64 = 1 << 18;

/// A run of clusters an attribute's run list claims, and the record whose
/// attribute claims it.
#[derive(Debug, Clone, Copy)]
struct Claim {
    lcn: u64,
    clusters: u64,
    record: u64,
}

/// Every cluster the run lists in `rec` claim, into `claims`. A run past
/// the volume's last cluster, or a run list that does not decode, is a
/// finding instead. `false` when not every claim the record makes is known.
fn claims_of(
    record: u64,
    rec: &[u8],
    volume_clusters: u64,
    claims: &mut Vec<Claim>,
    findings: &mut Vec<CheckFinding>,
) -> bool {
    let mut every_claim_known = true;
    for loc in crate::attr_io::iter_attributes(rec) {
        let Some(mapping_pairs) = loc.non_resident_mapping_pairs_offset else {
            continue;
        };
        let start = loc.attr_offset + usize::from(mapping_pairs);
        let end = loc.attr_offset + loc.attr_length;
        let decoded = match rec.get(start..end) {
            Some(bytes) => crate::data_runs::decode_runs(bytes).map_err(String::from),
            None => Err(format!(
                "its mapping pairs start at {start}, past the attribute's end at {end}"
            )),
        };
        let runs = match decoded {
            Ok(runs) => runs,
            Err(reason) => {
                findings.push(CheckFinding::BadRunList {
                    record,
                    type_code: loc.type_code,
                    reason,
                });
                every_claim_known = false;
                continue;
            }
        };
        for run in runs {
            let Some(lcn) = run.lcn else { continue };
            match lcn.checked_add(run.length) {
                Some(end) if end <= volume_clusters => claims.push(Claim {
                    lcn,
                    clusters: run.length,
                    record,
                }),
                _ => findings.push(CheckFinding::RunOutsideVolume {
                    record,
                    lcn,
                    clusters: run.length,
                }),
            }
        }
    }
    every_claim_known
}

/// `$Bitmap` against `claims`: two claims on one cluster, a claimed cluster
/// marked free, and -- when `every_claim_known` -- a cluster marked in use
/// that nothing claims. A record that could not be read claims clusters no
/// one can see, which would all look leaked; that record is the finding.
/// Returns how many clusters were compared.
///
/// What this holds is the claims, which the records' run lists already
/// bound, and one chunk of `$Bitmap`: nothing is sized by a count read off
/// the disk.
fn account_clusters<T: FsckIo>(
    io: &mut T,
    volume_clusters: u64,
    mut claims: Vec<Claim>,
    every_claim_known: bool,
    findings: &mut Vec<CheckFinding>,
) -> u64 {
    claims.sort_unstable_by_key(|c| (c.lcn, c.record));

    // Cross-links, against the claim reaching furthest so far. Every claim
    // ends inside the volume, so `lcn + clusters` cannot overflow.
    let mut reach: Option<(u64, u64)> = None;
    for claim in &claims {
        let end = claim.lcn + claim.clusters;
        if let Some((reach_end, owner)) = reach {
            if claim.lcn < reach_end {
                findings.push(CheckFinding::CrossLinkedClusters {
                    lcn: claim.lcn,
                    clusters: reach_end.min(end) - claim.lcn,
                    records: (owner, claim.record),
                });
            }
        }
        if reach.is_none_or(|(reach_end, _)| end > reach_end) {
            reach = Some((end, claim.record));
        }
    }

    // The claimed clusters as disjoint ranges, in order.
    let mut claimed: Vec<(u64, u64)> = Vec::new();
    for claim in &claims {
        let end = claim.lcn + claim.clusters;
        match claimed.last_mut() {
            Some((_, last_end)) if claim.lcn <= *last_end => *last_end = (*last_end).max(end),
            _ => claimed.push((claim.lcn, end)),
        }
    }

    let bitmap = match crate::bitmap::locate_bitmap_io(io) {
        Ok(bitmap) => bitmap,
        Err(e) => {
            findings.push(CheckFinding::BitmapUnreadable { reason: e.into() });
            return 0;
        }
    };
    // Bits past the volume's last whole cluster are padding: NTFS sets
    // them so no search runs off the end, and nothing claims them.
    let compared = volume_clusters.min(bitmap.total_bits);
    let mut leaked = (0u64, None);
    let mut marked_free = (0u64, None);
    let mut next = 0;
    let mut start = 0;
    while start < compared {
        let n = BITMAP_CHUNK_BITS.min(compared - start);
        let bits = match crate::bitmap::read_range_io(io, &bitmap, start, n) {
            Ok(bits) => bits,
            Err(e) => {
                findings.push(CheckFinding::BitmapUnreadable { reason: e.into() });
                return start;
            }
        };
        for i in 0..n {
            let lcn = start + i;
            while next < claimed.len() && claimed[next].1 <= lcn {
                next += 1;
            }
            let is_claimed = next < claimed.len() && claimed[next].0 <= lcn;
            let in_use = bits[(i / 8) as usize] & (1 << (i % 8)) != 0;
            let tally = match (in_use, is_claimed) {
                (true, false) => &mut leaked,
                (false, true) => &mut marked_free,
                _ => continue,
            };
            tally.0 += 1;
            tally.1.get_or_insert(lcn);
        }
        start += n;
    }
    if let (true, (clusters, Some(first_lcn))) = (every_claim_known, leaked) {
        findings.push(CheckFinding::LeakedClusters {
            clusters,
            first_lcn,
        });
    }
    if let (clusters, Some(first_lcn)) = marked_free {
        findings.push(CheckFinding::ClustersInUseMarkedFree {
            clusters,
            first_lcn,
        });
    }
    compared
}

/// Clear the dirty flag when that is all that is wrong and it is safe:
/// when `$LogFile` is empty, or its restart area records nothing to redo
/// or undo (#375), through [`fsck_io_with`] asking for the flag to be
/// cleared. For a caller that knows the volume is consistent by some other
/// means; see [`FsckOptions::clear_dirty`]. Any other log may hold
/// transactions this crate cannot replay (#137), and clearing the flag
/// over them would discard them; that is refused, with the reason, and
/// nothing is written.
///
/// `Ok(true)` when the flag was cleared, `Ok(false)` when it was not set.
pub fn repair_dirty_io<T: FsckIo>(io: &mut T) -> Result<bool, Error> {
    if !is_dirty_io(io)? {
        return Ok(false);
    }
    Ok(fsck_io_with(io, FsckOptions { clear_dirty: true }, None)?.dirty_cleared)
}

// ---------------------------------------------------------------------------
// Internals — NTFS parsing via an IoReader<'_, T: FsckIo>
// ---------------------------------------------------------------------------

/// Parse the volume, locate `$Volume`'s `$VOLUME_INFORMATION` attribute,
/// and return (on-disk byte offset of the 2-byte flags field, current
/// flags value).
fn locate_volume_flags_io<T: FsckIo>(io: &mut T) -> Result<(u64, u16), Error> {
    // Native: on-disk offset of `$VOLUME_INFORMATION`'s resident value on
    // `$Volume`, plus the fixed flags-field offset within it.
    // Require the value to be long enough to hold the full version+flags
    // region (reserved 8 + major 1 + minor 1 + flags 2 = 12), so neither the
    // dirty-flag write (+10) nor the upgrade write (major at +8) can run past
    // a truncated value into adjacent record bytes.
    let value_start = crate::read::resident_value_disk_offset(
        io,
        VOLUME_RECORD_NUMBER,
        AttrType::VolumeInformation,
        None,
        VOLUME_FLAGS_OFFSET as usize + 2,
    )?;
    let flag_offset = value_start + VOLUME_FLAGS_OFFSET;
    let current = read_u16_le_io(io, flag_offset).map_err(|e| e.context("read volume flags"))?;
    Ok((flag_offset, current))
}

/// Locate `$LogFile`'s `$DATA` on disk. Returns (on-disk byte offset of
/// the first data byte, total byte length to overwrite).
/// Ranges `fsck` must not fill, whatever the `$LogFile` record says.
///
/// `reset_logfile_io` writes `0xFF` over the range it is given, and
/// that range comes from the `$LogFile` record on the image being
/// repaired -- which is exactly the class of image where that record is
/// expected to be damaged. Requiring the range to be on the device
/// stops it leaving the volume; it does nothing about a run aimed at
/// the volume's own structures.
///
/// The boot sector is where a volume starts, and `$MFT` is where
/// everything else is -- both were already forbidden. `other`
/// (see rust-fs-ntfs#157) is what `$LogFile` reaching `$MFTMirr`,
/// `$Bitmap`, `$AttrDef`, `$Secure` or `$UpCase` adds to the same check
/// below. It is BEST-EFFORT PER METAFILE: one that cannot be located
/// contributes no range, and costs only its own protection. It never
/// widens to the whole volume -- that refusal existed for one revision
/// of #157 and broke `rm` on an ordinary file. `fsck_io` runs the reset FIRST, so filling any of
/// these destroys the volume and then reports success, counting the
/// bytes it destroyed.
fn forbidden_fill_ranges(
    params: &crate::mft_io::BootParams,
    other: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    // $BOOT IS NOT ONE SECTOR, and this range used to be one. `$Boot`
    // is record 7, its $DATA is 8192 bytes on an ordinary volume, and a
    // one-sector forbidden range left a `$LogFile` reset anywhere in
    // 512..8192 inside `$Boot` and unrefused. Measured on a
    // 512-byte-cluster third-party volume: fifteen of the sixteen
    // boot-region clusters were freeable, and only `lcn == 0` was
    // refused on the bitmap side. See rust-fs-ntfs#157.
    //
    // `$Boot`'s REAL extent arrives through `other`, since record 7 is
    // now in `read::PROTECTED_METAFILE_RECORDS` -- bounded by
    // `run_protected_range` like every other run. This is deliberately
    // NOT a second read of record 7's declared length: an unbounded
    // length read off a damaged record is the other half of what
    // rust-fs-ntfs#157 was returned for, and here it would make the
    // whole volume forbidden and refuse every `$LogFile` reset. So
    // what stays here is a CONSTANT FLOOR for the case where record 7
    // cannot be located at all.
    let boot = (
        0u64,
        BOOT_REGION_BYTES
            .max(u64::from(params.bytes_per_sector))
            .max(512),
    );
    // $MFT IS IN `other`, AND ITS RANGES THERE ARE BOUNDED. There used to
    // be a second, separate `$MFT` range here, computed from
    // `nonresident_contiguous_disk_range` -- which REFUSES a fragmented
    // attribute -- with `params.volume_bytes()` as the fallback. A
    // fragmented `$MFT` is ordinary (the `ntfs` crate's own testdata has
    // six runs), so on those volumes the range ran from `$MFT`'s start,
    // which is near LCN 0 on every measured layout, to past the end of
    // the device. `$LogFile` sits after that start on any realistic
    // layout, so the reset was refused with "the volume's own
    // structures" on every volume with a fragmented `$MFT` (#249).
    //
    // `other_protected_metafile_ranges_io` already folds in
    // `mft_ranges_io`'s bounded, three-tier answer for record 0 whenever
    // the caller has not excluded it -- and this caller excludes record
    // 2, not 0. So the separate computation was redundant on the healthy
    // path and actively wrong on the fragmented one.
    let mut ranges = Vec::with_capacity(1 + other.len());
    ranges.push(boot);
    ranges.extend_from_slice(other);
    ranges
}

fn ranges_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

pub(crate) fn locate_logfile_data_io<T: FsckIo>(io: &mut T) -> Result<(u64, u64), Error> {
    // Native: `$LogFile`'s unnamed `$DATA` is non-resident and laid out as a
    // single contiguous extent; the helper returns its on-disk offset + the
    // logical length to overwrite, and fails closed if it's ever fragmented.
    let (offset, length) = crate::read::nonresident_contiguous_disk_range(
        io,
        LOGFILE_RECORD_NUMBER,
        AttrType::Data,
        None,
    )?;
    if length == 0 {
        return Err(Error::io("$LogFile $DATA has zero length"));
    }
    // Not over the boot sector, and not over $MFT. See
    // `forbidden_fill_ranges`.
    let params = crate::mft_io::read_boot_params_io(io)?;
    // The other five system metafiles, by the same shared helper
    // `bitmap::locate_bitmap_io` uses -- best-effort per metafile: one
    // that cannot be located contributes no range rather than widening
    // the refusal to the volume. `$MFT` is the exception, and has its
    // own bounded fallback tiers in `mft_ranges_io`. `$LogFile` itself
    // (record 2) is excluded: this is the reset that legitimately
    // overwrites `$LogFile`'s own storage, so its own target must not
    // "overlap" a list checking it against itself. See
    // rust-fs-ntfs#157.
    let other = crate::read::other_protected_metafile_ranges_io(io, Some(LOGFILE_RECORD_NUMBER));
    let fill = (offset, offset.saturating_add(length));
    for forbidden in forbidden_fill_ranges(&params, &other) {
        if ranges_overlap(fill, forbidden) {
            return Err(Error::io(format!(
                "$LogFile says its data is at [{}, {}), which overlaps [{}, {}) -- the \
                 volume's own structures",
                fill.0, fill.1, forbidden.0, forbidden.1
            )));
        }
    }
    Ok((offset, length))
}

fn read_u16_le_io<T: FsckIo>(io: &mut T, offset: u64) -> Result<u16, Error> {
    let mut buf = [0u8; 2];
    io.read_exact_at(offset, &mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_io::BlockIo;
    use crate::mkfs::format_filesystem;
    use crate::test_image::ScratchVolume;
    // Upstream `ntfs` is used only here, as the oracle the native fsck reads
    // are cross-checked against.
    use ntfs::structured_values::NtfsVolumeFlags;
    use ntfs::Ntfs;

    /// A few bytes for the `IoReader` tests, which model a device of 3 to
    /// 64 bytes and never a volume; every formatted volume here is a
    /// [`ScratchVolume`] on disk. The blanket impl in this module makes it
    /// an `FsckIo` too.
    struct MemDev {
        buf: Vec<u8>,
    }

    impl BlockIo for MemDev {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            let off = offset as usize;
            buf.copy_from_slice(&self.buf[off..off + buf.len()]);
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
            let off = offset as usize;
            self.buf[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn size(&self) -> u64 {
            self.buf.len() as u64
        }
    }

    /// A record the log names in a block it finds already written has to be where
    /// this volume has it too, or the log is not this volume's.
    #[test]
    fn a_named_record_at_the_wrong_place_refuses_the_replay_before_anything_is_written() {
        const SIZE: u64 = 8 * 1024 * 1024;
        let mut dev = ScratchVolume::new("fsck-named-record", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            1024,
            None,
            Some(1),
        )
        .expect("format_filesystem");
        let params = crate::mft_io::read_boot_params_io(&mut dev).expect("boot parameters");
        let writes = std::collections::BTreeMap::new();
        let here = crate::mft_io::mft_record_offset_io(&mut dev, &params, 3).expect("record 3");
        check_record_places(&mut dev, &params, &writes, [(3, here)].into_iter())
            .expect("the right place passes");
        let err = check_record_places(&mut dev, &params, &writes, [(3, here + 4096)].into_iter())
            .expect_err("a log that puts record 3 elsewhere is not this volume's");
        assert!(
            err.to_string().contains("the log is not this volume's"),
            "{err}"
        );
    }

    #[test]
    fn check_reads_quota_from_extend_beside_a_regular_file_named_extend() {
        // #1509: a regular root file `$EXTEND` must not stand in for `$Extend`.
        let mut dev = crate::test_extend_decoy::volume();
        let report = check_io(&mut dev).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn retire_usn_journal_looks_in_extend_beside_a_regular_file_named_extend() {
        // #1509: no journal in `$Extend`, so nothing to retire, not an error
        // from looking inside the regular file `$EXTEND`.
        let mut dev = crate::test_extend_decoy::volume();
        assert!(!retire_usn_journal_io(&mut dev).unwrap());
    }

    #[test]
    fn upgrade_flips_fresh_mkfs_volume_to_3_1_and_clears_flag() {
        // S3.1 2026-05-24: fresh mkfs volumes stamp 3.1 + 0x0080 (no
        // UPGRADE_ON_MOUNT). `upgrade_volume_version_io` exists to
        // handle externally-supplied 1.2 + UPGRADE_ON_MOUNT volumes
        // (e.g. imaged mid-mount from an older Windows format), so
        // this test manually downgrades a fresh volume before
        // exercising the upgrade path.
        const SIZE: u64 = 64 * 1024 * 1024;
        let mut dev = ScratchVolume::new("fsck-upgrade", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some("UPGTEST"),
            Some(0xCAFEBABE),
        )
        .expect("format_filesystem");

        // Downgrade in place: locate the flags field, then overwrite
        // major/minor/flags with 1.2 + UPGRADE_ON_MOUNT.
        {
            let (flag_off, _) = locate_volume_flags_io(&mut dev).unwrap();
            let major_off = flag_off - 2;
            let upgrade_flags = NtfsVolumeFlags::UPGRADE_ON_MOUNT.bits();
            let mut buf = [0u8; 4];
            buf[0] = 1;
            buf[1] = 2;
            buf[2..4].copy_from_slice(&upgrade_flags.to_le_bytes());
            BlockIo::write_all_at(&mut dev, major_off, &buf).expect("downgrade write");
        }

        // Pre-condition: downgrade succeeded — 1.2 + UPGRADE_ON_MOUNT.
        {
            let (_flag_off, flags_pre) = locate_volume_flags_io(&mut dev).unwrap();
            assert!(
                NtfsVolumeFlags::from_bits_truncate(flags_pre)
                    .contains(NtfsVolumeFlags::UPGRADE_ON_MOUNT),
                "manually downgraded volume should carry UPGRADE_ON_MOUNT"
            );
        }

        // Apply.
        let upgraded = upgrade_volume_version_io(&mut dev).expect("upgrade");
        assert!(
            upgraded,
            "upgrade should fire on a downgraded 1.2 + UPGRADE_ON_MOUNT volume"
        );

        // Post: re-parse and verify version + flag. Scope the reader
        // so the borrow on `dev` ends before the idempotency check.
        {
            let mut reader = IoReader::new(&mut dev);
            let ntfs = Ntfs::new(&mut reader).expect("re-parse");
            let vi = ntfs.volume_info(&mut reader).expect("read volume info");
            assert_eq!(vi.major_version(), 3);
            assert_eq!(vi.minor_version(), 1);
            assert!(
                !vi.flags().contains(NtfsVolumeFlags::UPGRADE_ON_MOUNT),
                "UPGRADE_ON_MOUNT must be cleared post-upgrade"
            );
        }

        // Idempotent: a second call is a no-op.
        let again = upgrade_volume_version_io(&mut dev).expect("upgrade idempotent");
        assert!(!again, "second upgrade call must be a no-op");
    }

    /// S3.1 2026-05-24: a fresh mkfs volume stamps
    /// `$VOLUME_INFORMATION` = `version 3.1 + flags 0x0080`. Each
    /// half has its own failure mode if changed:
    ///
    /// * **`version = 3.1`** — consistent with v3.x 72-byte $STD_INFO
    ///   on every system record (S3.1 upgrade). Earlier iterations used
    ///   1.2 to avoid a v3.1+v1.x mismatch that ntfs.sys flagged as a
    ///   Critical Event 55 (Iter M-1); that mismatch is now resolved.
    ///
    /// * **`flags = 0x0080`** — `MODIFIED_BY_CHKDSK` per Tuxera docs
    ///   (what a clean Windows-fresh format stamps). Without it,
    ///   ntfs.sys queues a proactive scan on every mount, surfacing as
    ///   chkdsk /scan exit 13 even with all stages clean (Iter M-3).
    ///
    /// NB: the upstream `ntfs` crate's `NtfsVolumeFlags` enum
    /// defines `MODIFIED_BY_CHKDSK = 0x8000`, which disagrees with
    /// both Tuxera's public NTFS docs and our Windows-fresh dump
    /// (both 0x0080). We assert the raw bit value rather than going
    /// through the crate constant so this test stays correct
    /// regardless of which interpretation is right.
    ///
    /// Also implies `upgrade_volume_version_io` is a no-op on the
    /// fresh-format output (since UPGRADE_ON_MOUNT is clear).
    #[test]
    fn fresh_mkfs_volume_is_1_2_with_modified_by_chkdsk_flag() {
        const SIZE: u64 = 64 * 1024 * 1024;
        const EXPECTED_FLAGS: u16 = 0x0080; // MODIFIED_BY_CHKDSK per Tuxera public docs.
        let mut dev = ScratchVolume::new("fsck-fresh-flags", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some("FRSH31"),
            Some(0xCAFEBABE),
        )
        .expect("format_filesystem");

        {
            let mut reader = IoReader::new(&mut dev);
            let ntfs = Ntfs::new(&mut reader).expect("re-parse");
            let vi = ntfs.volume_info(&mut reader).expect("read volume info");
            assert_eq!(vi.major_version(), 3);
            assert_eq!(vi.minor_version(), 1);
            assert!(
                !vi.flags().contains(NtfsVolumeFlags::UPGRADE_ON_MOUNT),
                "fresh mkfs must NOT set UPGRADE_ON_MOUNT (Iter M-2)"
            );
        }
        // Read the raw 2-byte flags field directly from the device.
        // The upstream `NtfsVolumeFlags::from_bits_truncate` strips
        // any bit it doesn't know about (its enum is missing
        // 0x0080), so `vi.flags().bits()` returns 0 even when we
        // wrote 0x0080. Going through `locate_volume_flags_io` gets
        // the true on-disk byte.
        let (_, raw_flags) = locate_volume_flags_io(&mut dev).expect("locate $VOLUME_INFORMATION");
        assert_eq!(
            raw_flags, EXPECTED_FLAGS,
            "fresh mkfs must stamp exactly {EXPECTED_FLAGS:#06x} (MODIFIED_BY_CHKDSK); \
             without this bit ntfs.sys raises Event 55 on every mount"
        );

        let upgraded = upgrade_volume_version_io(&mut dev).expect("upgrade");
        assert!(
            !upgraded,
            "upgrade helper must be a no-op on a fresh 3.1 volume without UPGRADE_ON_MOUNT"
        );
    }

    fn fresh_dev() -> ScratchVolume {
        const SIZE: u64 = 64 * 1024 * 1024;
        let mut dev = ScratchVolume::new("fsck-fresh", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some("TESTFS"),
            Some(0xDEAD_BEEF),
        )
        .expect("format_filesystem");
        dev
    }

    fn populated_index<T: crate::block_io::BlockIo + ?Sized>(io: &mut T, path: &str) {
        for n in 0..90 {
            crate::write::create_file_io(
                io,
                path,
                &format!("long-name-for-a-spilled-directory-{n:03}"),
            )
            .unwrap();
        }
    }

    fn split_index_allocation<T: crate::block_io::BlockIo + ?Sized>(io: &mut T, parent: u64) {
        use crate::attr_list::ListedFile;
        use crate::data_runs::{encode_runs, DataRun};
        use crate::mkfs::stream::I30;
        use crate::record_build::build_nonresident_attribute;

        let allocation = crate::idx_block::load_for_directory_io(io, parent).unwrap();
        let clusters: Vec<_> = allocation
            .runs
            .iter()
            .flat_map(|run| {
                let start = run.lcn.unwrap();
                start..start + run.length
            })
            .collect();
        assert!(clusters.len() > 1);

        // Re-describe the same clusters as two extents in extension records.
        // The index entries and their block offsets stay exactly as written.
        let mut listed = ListedFile::open(io, parent).unwrap();
        listed.remove(AttrType::IndexAllocation, I30).unwrap();
        let cluster_size = allocation.params.cluster_size;
        let instance = 0x100;
        for (start_vcn, lcns) in [(0u64, &clusters[..1]), (1, &clusters[1..])] {
            let runs: Vec<_> = lcns
                .iter()
                .enumerate()
                .map(|(vcn, &lcn)| DataRun {
                    starting_vcn: vcn as u64,
                    length: 1,
                    lcn: Some(lcn),
                })
                .collect();
            let pairs = encode_runs(&runs).unwrap();
            let mut segment = build_nonresident_attribute(
                AttrType::IndexAllocation as u32,
                Some(I30),
                instance,
                allocation.data_length,
                clusters.len() as u64 * cluster_size,
                allocation.data_length,
                (start_vcn + lcns.len() as u64 - 1) as i64,
                &pairs,
            )
            .unwrap();
            segment[0x10..0x18].copy_from_slice(&start_vcn.to_le_bytes());
            listed.add_extent(io, segment, instance).unwrap();
        }
        listed.commit(io).unwrap();
    }

    #[test]
    fn a_directory_with_a_split_index_allocation_checks_clean() {
        let mut io = fresh_dev();
        let parent = crate::write::mkdir_io(&mut io, "/", "d").unwrap();
        populated_index(&mut io, "/d");
        assert!(check_io(&mut io).unwrap().findings.is_empty());
        split_index_allocation(&mut io, parent);
        let report = check_io(&mut io).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn quota_lookup_reads_a_split_root_index_allocation() {
        let mut io = fresh_dev();
        populated_index(&mut io, "/");
        assert!(check_io(&mut io).unwrap().findings.is_empty());
        split_index_allocation(&mut io, crate::read::ROOT_RECORD_NUMBER);
        let report = check_io(&mut io).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn directory_bitmap_sizes_are_bounded_by_the_index_allocation() {
        use crate::attr_io::{attr_off, find_attribute};
        use crate::mkfs::stream::I30;

        let mut io = fresh_dev();
        let parent = crate::write::mkdir_io(&mut io, "/", "d").unwrap();
        populated_index(&mut io, "/d");
        let allocation = crate::idx_block::load_for_directory_io(&mut io, parent).unwrap();
        crate::write::promote_attribute_to_nonresident_io(
            &mut io,
            "/d",
            AttrType::Bitmap,
            Some(I30),
            &allocation.bitmap,
        )
        .unwrap();
        assert!(check_io(&mut io).unwrap().findings.is_empty());

        let valid_size = allocation.bitmap.len() as u64;
        for (size, initialized) in [
            (16 * 1024 * 1024u64, valid_size),
            (valid_size, valid_size + 1),
            (valid_size, 0),
        ] {
            crate::mft_io::update_mft_record_io(&mut io, parent, |rec| {
                let attr = find_attribute(rec, AttrType::Bitmap, Some(I30)).unwrap();
                for (field, value) in [
                    (attr_off::NONRES_DATA_LENGTH, size),
                    (attr_off::NONRES_INITIALIZED_LENGTH, initialized),
                ] {
                    let at = attr.attr_offset + field;
                    rec[at..at + 8].copy_from_slice(&value.to_le_bytes());
                }
                Ok(())
            })
            .unwrap();
            let report = check_io(&mut io).unwrap();
            assert!(
                report.findings.iter().any(|finding| matches!(
                    finding, CheckFinding::DirectoryIndexUnreadable { parent: record, reason }
                        if *record == parent && reason.contains("$Bitmap:$I30")
                )),
                "{:?}",
                report.findings
            );
        }
    }

    #[test]
    fn split_index_rejects_an_invalid_first_extent_header_or_span() {
        use crate::attr_io::{attr_off, find_attribute};
        use crate::mkfs::stream::I30;

        let mut io = fresh_dev();
        let parent = crate::write::mkdir_io(&mut io, "/", "d").unwrap();
        populated_index(&mut io, "/d");
        split_index_allocation(&mut io, parent);
        let read = |io: &mut crate::test_image::ScratchVolume| {
            crate::read::attribute_allocation_io(io, parent, AttrType::IndexAllocation, Some(I30))
        };
        assert!(read(&mut io).unwrap().is_some());
        let list =
            crate::read::read_attribute_value(&mut io, parent, AttrType::AttributeList, None)
                .unwrap();
        let holder = crate::read::parse_attribute_list(&list)
            .unwrap()
            .into_iter()
            .find(|entry| {
                entry.type_code == AttrType::IndexAllocation as u32 && entry.starting_vcn == 0
            })
            .unwrap()
            .record_number;
        for (lowest, highest) in [(1u64, 0u64), (0, 1)] {
            crate::mft_io::update_mft_record_io(&mut io, holder, |rec| {
                let attr = find_attribute(rec, AttrType::IndexAllocation, Some(I30)).unwrap();
                for (field, value) in [
                    (attr_off::NONRES_FIRST_VCN, lowest),
                    (attr_off::NONRES_LAST_VCN, highest),
                ] {
                    let at = attr.attr_offset + field;
                    rec[at..at + 8].copy_from_slice(&value.to_le_bytes());
                }
                Ok(())
            })
            .unwrap();
            assert!(
                read(&mut io).is_err(),
                "accepted first extent VCNs {lowest}..={highest}"
            );
        }
    }

    // --- is_dirty_io -------------------------------------------------------

    #[test]
    fn fresh_volume_is_not_dirty() {
        let mut dev = fresh_dev();
        assert!(!is_dirty_io(&mut dev).unwrap());
    }

    // --- set_dirty_io / clear_dirty_io -------------------------------------

    #[test]
    fn set_dirty_marks_volume_dirty() {
        let mut dev = fresh_dev();
        let changed = set_dirty_io(&mut dev).unwrap();
        assert!(
            changed,
            "first set_dirty on clean volume should return true"
        );
        assert!(is_dirty_io(&mut dev).unwrap());
    }

    #[test]
    fn set_dirty_is_idempotent() {
        let mut dev = fresh_dev();
        set_dirty_io(&mut dev).unwrap();
        let again = set_dirty_io(&mut dev).unwrap();
        assert!(!again, "second set_dirty should be a no-op (returns false)");
    }

    #[test]
    fn clear_dirty_clears_dirty_flag() {
        let mut dev = fresh_dev();
        set_dirty_io(&mut dev).unwrap();
        assert!(is_dirty_io(&mut dev).unwrap());
        let changed = clear_dirty_io(&mut dev).unwrap();
        assert!(changed, "clear_dirty on a dirty volume should return true");
        assert!(!is_dirty_io(&mut dev).unwrap());
    }

    #[test]
    fn clear_dirty_is_idempotent_on_clean_volume() {
        let mut dev = fresh_dev();
        // Fresh volume is already clean.
        let changed = clear_dirty_io(&mut dev).unwrap();
        assert!(
            !changed,
            "clear_dirty on already-clean volume should be a no-op"
        );
    }

    #[test]
    fn set_then_clear_dirty_roundtrip() {
        let mut dev = fresh_dev();
        set_dirty_io(&mut dev).unwrap();
        clear_dirty_io(&mut dev).unwrap();
        set_dirty_io(&mut dev).unwrap();
        assert!(is_dirty_io(&mut dev).unwrap());
        clear_dirty_io(&mut dev).unwrap();
        assert!(!is_dirty_io(&mut dev).unwrap());
    }

    // --- reset_logfile_io --------------------------------------------------

    #[test]
    fn reset_logfile_returns_nonzero_length() {
        let mut dev = fresh_dev();
        let n = reset_logfile_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        assert!(n > 0, "reset_logfile should return the bytes zeroed");
    }

    #[test]
    fn reset_logfile_fills_logfile_with_0xff() {
        let mut dev = fresh_dev();
        let (offset, _len) = locate_logfile_data_io(&mut dev).unwrap();
        // Write a zero sentinel, then verify reset fills with 0xFF.
        BlockIo::write_all_at(&mut dev, offset, &[0x00u8; 8]).unwrap();
        reset_logfile_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        let mut check = [0x00u8; 8];
        BlockIo::read_exact_at(&mut dev, offset, &mut check).unwrap();
        assert_eq!(
            check, [0xFFu8; 8],
            "reset_logfile must fill $LogFile with 0xFF"
        );
    }

    // --- read_u16_le_io ----------------------------------------------------

    #[test]
    fn read_u16_le_io_reads_correct_bytes() {
        let mut dev = fresh_dev();
        // Write a known u16 at some offset and read it back.
        let offset = 512u64;
        BlockIo::write_all_at(&mut dev, offset, &[0x34u8, 0x12]).unwrap();
        let val = read_u16_le_io(&mut dev, offset).unwrap();
        assert_eq!(val, 0x1234);
    }

    // --- locate_logfile_data_io --------------------------------------------

    #[test]
    fn locate_logfile_data_returns_nonzero_offset_and_length() {
        let mut dev = fresh_dev();
        let (offset, length) = locate_logfile_data_io(&mut dev).unwrap();
        assert!(offset > 0);
        assert!(length > 0);
    }

    /// THE WIRING between `locate_logfile_data_io` and the shared
    /// helper, on a real device. `a_fill_over_another_system_metafile_is_also_refused`
    /// and `a_range_spanning_the_volume_refuses_a_fill_anywhere` prove
    /// `forbidden_fill_ranges` uses whatever `other` it is given
    /// correctly; neither would notice `locate_logfile_data_io` itself
    /// no longer calling `other_protected_metafile_ranges_io` at all,
    /// since they construct `other` by hand. This calls the real
    /// function against a real formatted volume and checks it actually
    /// finds something, with `$LogFile` (record 2) correctly excluded
    /// from its own answer -- `$LogFile`'s own range must not appear,
    /// or `locate_logfile_data_io` would refuse every volume, including
    /// this one.
    #[test]
    fn other_protected_metafile_ranges_io_finds_real_metafiles_and_excludes_logfile_itself() {
        let mut dev = fresh_dev();
        let params = crate::mft_io::read_boot_params_io(&mut dev).unwrap();
        let other =
            crate::read::other_protected_metafile_ranges_io(&mut dev, Some(LOGFILE_RECORD_NUMBER));

        // NON-EMPTINESS IS NOT ENOUGH -- see the matching test in
        // `bitmap`. The whole-volume fallback this used to produce was
        // one non-empty range, so `!is_empty()` passed on exactly the
        // failure it was meant to catch.
        assert!(
            !other.is_empty(),
            "a freshly formatted volume has real, locatable system metafiles to report"
        );
        let volume_bytes = params.volume_bytes();
        assert!(
            !other
                .iter()
                .any(|&(start, end)| start == 0 && end >= volume_bytes),
            "no single range may span the whole volume ({volume_bytes} bytes) -- that shape \
             refuses every fill anywhere. Got {other:?}"
        );
        assert!(
            other.len() > 1,
            "several metafiles are located separately, so several ranges are expected; one \
             range is the signature of the old whole-volume fallback. Got {other:?}"
        );

        // $BOOT'S REAL EXTENT, which is how the boot region gets more
        // than the constant floor here. Record 7's $DATA is 8192 bytes
        // on this volume and on a third-party one, so the range starts
        // at 0 and reaches at least 8192; the old forbidden range was
        // ONE SECTOR, leaving a fill anywhere in 512..8192 inside
        // `$Boot` and unrefused. See rust-fs-ntfs#157.
        assert!(
            other.iter().any(|&(start, end)| start == 0 && end >= 8192),
            "$Boot (record 7) must contribute its own extent, got {other:?}"
        );

        let (logfile_offset, logfile_length) = locate_logfile_data_io(&mut dev).unwrap();
        let logfile_range = (logfile_offset, logfile_offset + logfile_length);
        assert!(
            !other.contains(&logfile_range),
            "excluding $LogFile means its OWN range must not be in the answer, or \
             locate_logfile_data_io would refuse to reset $LogFile on every volume"
        );
    }

    // --- IoReader (Read + Seek adapter) ------------------------------------

    #[test]
    fn ioreader_read_returns_bytes_and_advances_position() {
        let mut dev = MemDev {
            buf: vec![1u8, 2, 3, 4, 5],
        };
        let mut r = IoReader::new(&mut dev);
        let mut buf = [0u8; 3];
        let n = std::io::Read::read(&mut r, &mut buf).unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf, &[1, 2, 3]);
        assert_eq!(r.position, 3);
    }

    #[test]
    fn ioreader_read_at_eof_returns_zero() {
        let mut dev = MemDev { buf: vec![0u8; 4] };
        let mut r = IoReader::new(&mut dev);
        r.position = 4; // at end
        let mut buf = [0u8; 4];
        let n = std::io::Read::read(&mut r, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn ioreader_read_clamps_to_end_of_device() {
        let mut dev = MemDev {
            buf: vec![0xAAu8; 3],
        };
        let mut r = IoReader::new(&mut dev);
        r.position = 2; // 1 byte left
        let mut buf = [0u8; 4];
        let n = std::io::Read::read(&mut r, &mut buf).unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf[0], 0xAA);
    }

    #[test]
    fn ioreader_seek_from_start() {
        let mut dev = MemDev { buf: vec![0u8; 64] };
        let mut r = IoReader::new(&mut dev);
        let pos = std::io::Seek::seek(&mut r, std::io::SeekFrom::Start(32)).unwrap();
        assert_eq!(pos, 32);
        assert_eq!(r.position, 32);
    }

    #[test]
    fn ioreader_seek_from_end() {
        let mut dev = MemDev { buf: vec![0u8; 64] };
        let mut r = IoReader::new(&mut dev);
        let pos = std::io::Seek::seek(&mut r, std::io::SeekFrom::End(-8)).unwrap();
        assert_eq!(pos, 56);
    }

    #[test]
    fn ioreader_seek_from_current() {
        let mut dev = MemDev { buf: vec![0u8; 64] };
        let mut r = IoReader::new(&mut dev);
        r.position = 10;
        let pos = std::io::Seek::seek(&mut r, std::io::SeekFrom::Current(5)).unwrap();
        assert_eq!(pos, 15);
    }

    #[test]
    fn ioreader_seek_before_start_errors() {
        let mut dev = MemDev { buf: vec![0u8; 64] };
        let mut r = IoReader::new(&mut dev);
        assert!(std::io::Seek::seek(&mut r, std::io::SeekFrom::Current(-1)).is_err());
    }

    // --- fsck_io -----------------------------------------------------------

    #[test]
    fn fsck_io_on_fresh_volume_returns_report() {
        let mut dev = fresh_dev();
        let report = fsck_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        // Fresh volume is clean so dirty_cleared = false.
        assert!(!report.dirty_cleared);
        // mkfs writes a log marked clean (#377), which fsck keeps.
        assert!(
            matches!(report.logfile, LogfileState::Clean(_)),
            "{report:?}"
        );
    }

    #[test]
    fn fsck_io_clears_dirty_flag_when_asked() {
        let mut dev = fresh_dev();
        // The formatter's canonical log has restart/record pages. Make the
        // log empty before simulating a dirty flag with no pending records.
        reset_logfile_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        set_dirty_io(&mut dev).unwrap();
        let report = fsck_io_with(
            &mut dev,
            FsckOptions { clear_dirty: true },
            None::<&mut dyn FnMut(&str, u64, u64)>,
        )
        .unwrap();
        assert!(report.dirty_cleared, "fsck should clear the dirty flag");
        assert!(!report.dirty);
        assert!(
            !is_dirty_io(&mut dev).unwrap(),
            "volume should be clean after fsck"
        );
    }

    /// The flag asks for chkdsk, which fsck is not, so it is left set
    /// unless the caller asks (#519).
    #[test]
    fn fsck_io_leaves_dirty_flag_by_default() {
        let mut dev = fresh_dev();
        reset_logfile_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        set_dirty_io(&mut dev).unwrap();
        let report = fsck_io(&mut dev, None::<&mut dyn FnMut(&str, u64, u64)>).unwrap();
        assert!(!report.dirty_cleared);
        assert!(report.dirty, "the report says the flag is still set");
        assert!(is_dirty_io(&mut dev).unwrap());
    }

    #[test]
    fn fsck_io_with_progress_callback_fires() {
        let mut dev = fresh_dev();
        let mut events: Vec<String> = Vec::new();
        fsck_io_with(
            &mut dev,
            FsckOptions { clear_dirty: true },
            Some(&mut |label: &str, _done: u64, _total: u64| {
                events.push(label.to_string());
            }),
        )
        .unwrap();
        assert_eq!(
            events,
            [
                "check_logfile",
                "check_logfile",
                "clear_dirty",
                "clear_dirty"
            ],
            "fsck reads the log and clears the flag; it never resets the log (#376)"
        );
    }
}

#[cfg(test)]
mod hostile_logfile_tests {
    use super::*;
    use crate::attr_io::{self, attr_off, AttrType};
    use crate::block_io::BlockIo;
    use crate::mft_io::update_mft_record_io;
    use crate::mkfs::format_filesystem;
    use crate::test_image::ScratchVolume;

    /// A volume that grows when written past its end, like an image file
    /// does: that is the point, since a write past the end of an image is
    /// not an error, it is a bigger image. The volume itself stays a
    /// [`ScratchVolume`] on disk; bytes written past its end are not kept,
    /// only how far the image would have grown, which is all the test asks.
    struct GrowingVolume {
        volume: ScratchVolume,
        length: u64,
    }

    impl GrowingVolume {
        fn new(size: u64) -> Self {
            Self {
                volume: ScratchVolume::new("fsck-hostile-logfile", size),
                length: size,
            }
        }
    }

    impl BlockIo for GrowingVolume {
        fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
            let start = offset;
            let end = start
                .checked_add(out.len() as u64)
                .ok_or("read past the address space")?;
            if end > self.length {
                return Err(format!("read [{start}, {end}) past {}", self.length));
            }
            // What lies past the volume was written past its end and not
            // kept; it reads as the zeros a grown image holds.
            let inside = self
                .volume
                .len()
                .saturating_sub(start)
                .min(out.len() as u64) as usize;
            let (kept, grown) = out.split_at_mut(inside);
            if !kept.is_empty() {
                self.volume.read_exact_at(start, kept)?;
            }
            grown.fill(0);
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
            let start = offset;
            let end = start
                .checked_add(data.len() as u64)
                .ok_or("write past the address space")?;
            // Grows, like a file does. That is the point: a write past
            // the end of an image is not an error, it is a bigger
            // image.
            self.length = self.length.max(end);
            let inside = self
                .volume
                .len()
                .saturating_sub(start)
                .min(data.len() as u64) as usize;
            if inside != 0 {
                self.volume.write_all_at(start, &data[..inside])?;
            }
            Ok(())
        }
        fn sync(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn size(&self) -> u64 {
            self.length
        }
    }

    /// `fsck` fills `$LogFile` with 0xFF, and it asks the record where
    /// that is. Both numbers -- the run's starting cluster and its
    /// length -- come off the disk, and the only guard compared two
    /// fields of the same attribute against each other, with a multiply
    /// that wrapped.
    ///
    /// A `$LogFile` naming a run at a cluster of the caller's choosing
    /// therefore directed the fill anywhere: over the MFT on a raw
    /// disk, or -- as here, and as with any image file -- growing the
    /// image until the host volume filled.
    #[test]
    fn a_logfile_run_outside_the_volume_is_refused_before_anything_is_written() {
        const SIZE: u64 = 16 * 1024 * 1024;
        let mut dev = GrowingVolume::new(SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some("LOGTEST"),
            Some(0x0BADF00D),
        )
        .expect("format_filesystem");

        // The control: on the volume as formatted, the reset works.
        reset_logfile_io(&mut dev, None).expect("reset a well-formed $LogFile");

        // Point $LogFile's only data run at cluster 0x7FFF_FFFF -- 8.8
        // terabytes into a 16 MiB volume -- keeping the run long enough
        // that the existing extent-versus-length check still passes.
        update_mft_record_io(&mut dev, LOGFILE_RECORD_NUMBER, |record| {
            let data = attr_io::find_attribute(record, AttrType::Data, None)
                .ok_or("no $DATA on $LogFile")?;
            let mpo = data
                .non_resident_mapping_pairs_offset
                .ok_or("$LogFile $DATA is resident")? as usize;
            let at = data.attr_offset + mpo;
            let length_clusters: u32 = 0x0000_0800; // 8 MiB at 4 KiB clusters
            let lcn: u32 = 0x7FFF_FFFF;
            // Header nibbles: 4 bytes of lcn, 2 bytes of length.
            record[at] = 0x42;
            record[at + 1..at + 3].copy_from_slice(&(length_clusters as u16).to_le_bytes());
            record[at + 3..at + 7].copy_from_slice(&lcn.to_le_bytes());
            record[at + 7] = 0; // end of runs
                                // And say the value is that long, so the extent check passes.
            let value_length: u64 = u64::from(length_clusters) * 4096;
            record[data.attr_offset + attr_off::NONRES_DATA_LENGTH
                ..data.attr_offset + attr_off::NONRES_DATA_LENGTH + 8]
                .copy_from_slice(&value_length.to_le_bytes());
            Ok(())
        })
        .expect("patch the $LogFile record");

        let before = dev.length;
        let outcome = reset_logfile_io(&mut dev, None);
        assert!(
            outcome.is_err(),
            "a $LogFile at cluster 0x7FFFFFFF of a 16 MiB volume was accepted"
        );
        assert_eq!(
            dev.length, before,
            "the image grew from {before} to {} bytes -- the fill was written past \
             the end of the volume",
            dev.length
        );
    }
}

#[cfg(test)]
mod fill_range_tests {
    use super::*;
    use crate::mft_io::BootParams;

    fn params() -> BootParams {
        BootParams {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            cluster_size: 4096,
            mft_lcn: 1024,
            mft_mirror_lcn: 2,
            file_record_size: 1024,
            total_sectors: 1 << 20,
            serial_number: 0,
            index_block_size: 4096,
            oem_id: *b"NTFS    ",
        }
    }

    /// The fill's range comes from the `$LogFile` record on the image
    /// being repaired -- exactly the class of image where that record
    /// is expected to be damaged -- and `reset_logfile_io` fills
    /// whatever it is given. Requiring the range to be on the device stops it leaving
    /// the volume and says nothing about a run aimed at the volume's
    /// own structures.
    #[test]
    fn a_fill_over_the_boot_sector_or_the_mft_is_refused() {
        let p = params();
        let mft_at = 1024 * 4096;
        let mft_bytes = 16 * 1024 * 1024;
        // $MFT ARRIVES THROUGH `other` NOW, the way the other metafiles
        // do: `other_protected_metafile_ranges_io` folds in
        // `mft_ranges_io`'s bounded ranges. The separate, unbounded
        // computation this used to take is gone (#249), so the test
        // hands it the range the real caller would.
        let forbidden = forbidden_fill_ranges(&p, &[(mft_at, mft_at + mft_bytes)]);

        // $Boot, and $MFT. THIS EXPECTATION WAS (0, 512) AND THAT WAS
        // THE DEFECT: one sector, where `$Boot`'s $DATA is 8192 bytes,
        // so a fill anywhere in 512..8192 landed inside `$Boot` and was
        // not refused. The test encoded the too-narrow range as
        // correct. See rust-fs-ntfs#157.
        assert_eq!(forbidden[0], (0, 8192));
        assert_eq!(forbidden[1], (mft_at, mft_at + mft_bytes));

        let overlaps = |fill: (u64, u64)| forbidden.iter().any(|f| ranges_overlap(fill, *f));

        assert!(overlaps((0, 4096)), "starting at the boot sector");
        assert!(
            overlaps((512, 1024)),
            "a fill entirely INSIDE $Boot past its first sector must be refused -- this is \
             the range a one-sector forbidden range left open"
        );
        assert!(overlaps((8191, 9000)), "and the last byte of $Boot");
        assert!(
            !overlaps((8192, 9000)),
            "but not past $Boot's end, or the range has stopped being bounded"
        );
        assert!(overlaps((511, 8192)), "one byte into the boot sector");
        assert!(overlaps((mft_at, mft_at + 4096)), "the start of $MFT");
        assert!(
            overlaps((mft_at + mft_bytes - 1, mft_at + mft_bytes + 4096)),
            "the last byte of $MFT"
        );

        // Where a $LogFile actually lives: past $Boot and clear of $MFT.
        //
        // THIS WAS `(512, 4096)` AND ASSERTED NOT-REFUSED, which is the
        // other half of the same defect: 512..4096 is inside `$Boot`'s
        // 8192-byte $DATA, so the old expectation required the boot
        // region to be under-guarded in order to pass. The gap between
        // `$Boot` and `$MFT` starts at 8192.
        assert!(!overlaps((8192, 12288)), "between the two");
        assert!(!overlaps((mft_at + mft_bytes, mft_at + mft_bytes + 4096)));
        assert!(!overlaps((64 * 1024 * 1024, 64 * 1024 * 1024 + 4096)));
    }

    /// The other five system metafiles this issue names -- `$MFTMirr`,
    /// `$LogFile` itself, `$AttrDef`, `$Bitmap`, `$Secure`, `$UpCase` --
    /// are refused via the SAME mechanism as the boot sector and $MFT,
    /// not a second hardcoded check. `other` here stands in for
    /// whatever `other_protected_metafile_ranges_io` located.
    #[test]
    fn a_fill_over_another_system_metafile_is_also_refused() {
        let p = params();
        let mft_at = 1024 * 4096;
        let mft_bytes = 16 * 1024 * 1024;
        // $MFTMirr, well clear of the boot sector and $MFT.
        let mftmirr = (64 * 1024 * 1024, 64 * 1024 * 1024 + 4 * 1024 * 1024);
        let forbidden = forbidden_fill_ranges(&p, &[(mft_at, mft_at + mft_bytes), mftmirr]);

        let overlaps = |fill: (u64, u64)| forbidden.iter().any(|f| ranges_overlap(fill, *f));

        assert!(overlaps(mftmirr), "$MFTMirr's own range");
        assert!(
            overlaps((mftmirr.0 - 4096, mftmirr.0 + 4096)),
            "a fill straddling $MFTMirr's start"
        );
        // Still clear of everything, between $MFT and $MFTMirr.
        assert!(!overlaps((mft_at + mft_bytes, mftmirr.0 - 4096)));
    }

    /// `forbidden_fill_ranges` refuses against whatever ranges it is
    /// handed, wherever they fall and however large -- including one
    /// spanning the volume, which is the widest case the overlap check
    /// has to survive and needs no special case.
    ///
    /// NOTHING PRODUCES THAT RANGE. `read::other_protected_metafile_ranges_io`
    /// is best-effort per metafile: one it cannot locate contributes
    /// nothing. A volume-wide range existed for one revision of #157,
    /// refused 4,095 of 4,095 clusters and was removed. This test names
    /// the property, not a fallback.
    #[test]
    fn a_range_spanning_the_volume_refuses_a_fill_anywhere() {
        let p = params();
        let mft_at = 1024 * 4096;
        let mft_bytes = 16 * 1024 * 1024;
        let whole_volume = (0u64, p.volume_bytes());
        let forbidden = forbidden_fill_ranges(&p, &[whole_volume]);

        let overlaps = |fill: (u64, u64)| forbidden.iter().any(|f| ranges_overlap(fill, *f));

        assert!(
            overlaps((mft_at + mft_bytes, mft_at + mft_bytes + 4096)),
            "a range that was clear of the boot sector and $MFT alone must now be refused too"
        );
    }
}

#[cfg(test)]
mod check_tests {
    use super::*;
    use crate::block_io::BlockIo;
    use crate::mkfs::format_filesystem;
    use crate::test_image::ScratchVolume;

    /// Whether `len` bytes of `dev` from `offset` still hold what
    /// `before` holds there, compared a chunk at a time.
    fn region_unchanged(
        dev: &ScratchVolume,
        before: &crate::test_image::ImageSnapshot,
        offset: usize,
        len: usize,
    ) -> bool {
        const CHUNK: usize = 1 << 20;
        (offset..offset + len).step_by(CHUNK).all(|at| {
            let count = CHUNK.min(offset + len - at);
            dev.read(at as u64, count) == before.read(at..at + count)
        })
    }

    fn fresh() -> ScratchVolume {
        const SIZE: u64 = 64 << 20;
        let mut dev = ScratchVolume::new("fsck-check", SIZE);
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            None,
            Some(7),
        )
        .expect("format");
        dev
    }

    fn record_at(dev: &mut ScratchVolume, record: u64) -> u64 {
        let params = crate::mft_io::read_boot_params_io(dev).unwrap();
        crate::mft_io::mft_record_offset_io(dev, &params, record).unwrap()
    }

    #[test]
    fn a_fresh_volume_is_clean_and_every_in_use_record_is_read() {
        let mut dev = fresh();
        let report = check_io(&mut dev).expect("check");
        assert!(!report.dirty);
        assert_eq!(report.findings, vec![]);
        assert!(report.records_scanned >= 16, "{}", report.records_scanned);
        // mkfs writes format.com's restart pages and checkpoint record,
        // marked clean as Windows marks a cleanly dismounted volume (#377).
        assert!(!report.logfile_empty);
        assert_eq!(
            report.logfile,
            LogfileState::Clean(crate::logfile::CleanBecause::MarkedClean)
        );
    }

    #[test]
    fn an_attribute_list_type_inversion_is_reported() {
        let mut dev = fresh();
        let base = crate::write::create_file_io(&mut dev, "/", "listed").unwrap();
        for i in 0..16 {
            crate::write::write_named_stream_io(
                &mut dev,
                "/listed",
                &format!("stream{i:02}"),
                &[42; 400],
            )
            .unwrap();
        }
        let before = dev.snapshot();
        assert!(check_io(&mut dev).unwrap().findings.is_empty());
        dev.assert_unchanged(&before, "checking the sorted control must not write");
        let mut list =
            crate::read::read_attribute_value(&mut dev, base, AttrType::AttributeList, None)
                .unwrap();
        let first = u16::from_le_bytes([list[4], list[5]]) as usize;
        let second = u16::from_le_bytes([list[first + 4], list[first + 5]]) as usize;
        assert_eq!(
            u32::from_le_bytes(list[..4].try_into().unwrap()),
            AttrType::StandardInformation as u32
        );
        assert_eq!(
            u32::from_le_bytes(list[first..first + 4].try_into().unwrap()),
            AttrType::FileName as u32
        );
        // Exchange complete entries: both still identify their original
        // attributes, and no length, name, VCN, reference or instance changes.
        list[..first + second].rotate_left(first);
        crate::mft_io::update_mft_record_io(&mut dev, base, |record| {
            let loc =
                crate::attr_io::find_attribute(record, AttrType::AttributeList, None).unwrap();
            assert!(loc.is_resident);
            let at = loc.attr_offset + loc.resident_value_offset.unwrap() as usize;
            record[at..at + list.len()].copy_from_slice(&list);
            Ok(())
        })
        .unwrap();
        let before = dev.snapshot();
        let report = check_io(&mut dev).unwrap();
        assert_eq!(report.findings.len(), 1, "{report:#?}");
        assert!(
            report.findings.iter().any(|f| matches!(f,
                CheckFinding::BadAttributeList { record, reason }
                    if *record == base && reason.contains(&format!("entry at {second}"))
                        && reason.contains("out of type order")
                        && reason.contains("0x10") && reason.contains("0x30")
            )),
            "{report:#?}"
        );
        dev.assert_unchanged(&before, "checking must not write");
    }

    #[test]
    fn an_attribute_list_entry_for_itself_is_reported() {
        let mut dev = fresh();
        let base = crate::write::create_file_io(&mut dev, "/", "listed").unwrap();
        for i in 0..16 {
            crate::write::write_named_stream_io(
                &mut dev,
                "/listed",
                &format!("stream{i:02}"),
                &[42; 400],
            )
            .unwrap();
        }
        assert!(check_io(&mut dev).unwrap().findings.is_empty());
        let mut list =
            crate::read::read_attribute_value(&mut dev, base, AttrType::AttributeList, None)
                .unwrap();
        let (_, record) = crate::mft_io::read_mft_record_io(&mut dev, base).unwrap();
        let loc = crate::attr_io::find_attribute(&record, AttrType::AttributeList, None).unwrap();
        assert!(loc.is_resident);
        // Insert after $STANDARD_INFORMATION, preserving type order and every
        // existing entry. Every field identifies the actual list attribute.
        let at = u16::from_le_bytes([list[4], list[5]]) as usize;
        assert_eq!(
            u32::from_le_bytes(list[..4].try_into().unwrap()),
            AttrType::StandardInformation as u32
        );
        assert!(
            u32::from_le_bytes(list[at..at + 4].try_into().unwrap())
                > AttrType::AttributeList as u32
        );
        let mut entry = [0u8; 32];
        entry[..4].copy_from_slice(&(AttrType::AttributeList as u32).to_le_bytes());
        entry[4..6].copy_from_slice(&32u16.to_le_bytes());
        entry[7] = LIST_ENTRY_MIN as u8;
        let sequence = u16::from_le_bytes([record[REC_SEQUENCE], record[REC_SEQUENCE + 1]]);
        let reference = base | (u64::from(sequence) << 48);
        entry[16..24].copy_from_slice(&reference.to_le_bytes());
        entry[24..26].copy_from_slice(&loc.attribute_id.to_le_bytes());
        list.splice(at..at, entry);
        crate::mft_io::update_mft_record_io(&mut dev, base, |record| {
            crate::attr_resize::resize_resident_value(record, loc.attr_offset, list.len() as u32)?;
            let value_at = loc.attr_offset + loc.resident_value_offset.unwrap() as usize;
            record[value_at..value_at + list.len()].copy_from_slice(&list);
            Ok(())
        })
        .unwrap();
        let before = dev.snapshot();
        let report = check_io(&mut dev).unwrap();
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings.iter().any(|f| matches!(f,
                CheckFinding::BadAttributeList { record, reason }
                    if *record == base && reason.contains(&format!("entry at {at}"))
                        && reason.contains("lists itself") && reason.contains("0x20")
            )),
            "{:?}",
            report.findings
        );
        dev.assert_unchanged(&before, "checking must not write");
    }

    #[test]
    fn a_list_entry_whose_named_attribute_is_absent_is_reported() {
        let mut dev = fresh();
        let base = crate::write::create_file_io(&mut dev, "/", "listed").unwrap();
        for i in 0..16 {
            crate::write::write_named_stream_io(
                &mut dev,
                "/listed",
                &format!("stream{i:02}"),
                &[42; 400],
            )
            .unwrap();
        }
        assert!(check_io(&mut dev).unwrap().findings.is_empty());
        let list = crate::read::read_attribute_value(&mut dev, base, AttrType::AttributeList, None)
            .unwrap();
        let entry = crate::read::parse_attribute_list(&list)
            .unwrap()
            .into_iter()
            .find(|e| e.record_number != base && e.name.is_some())
            .unwrap();
        crate::mft_io::update_mft_record_io(&mut dev, entry.record_number, |record| {
            let loc = crate::attr_io::iter_attributes(record)
                .find(|a| a.attribute_id == entry.attribute_id)
                .unwrap();
            let at = loc.attr_offset + loc.name_offset as usize;
            record[at] ^= 1;
            Ok(())
        })
        .unwrap();
        let before = dev.snapshot();
        let report = check_io(&mut dev).unwrap();
        assert!(
            report.findings.iter().any(|f| matches!(f,
                CheckFinding::BadAttributeList { record, reason }
                    if *record == base && reason.contains("entry") && reason.contains("instance")
            )),
            "{:?}",
            report.findings
        );
        dev.assert_unchanged(&before, "checking must not write");
    }

    #[test]
    fn extension_attributes_missing_from_the_list_are_reported() {
        for whole_record in [false, true] {
            let mut dev = fresh();
            let base = crate::write::create_file_io(&mut dev, "/", "listed").unwrap();
            for i in 0..16 {
                crate::write::write_named_stream_io(
                    &mut dev,
                    "/listed",
                    &format!("stream{i:02}"),
                    &[42; 400],
                )
                .unwrap();
            }
            assert!(check_io(&mut dev).unwrap().findings.is_empty());
            let list =
                crate::read::read_attribute_value(&mut dev, base, AttrType::AttributeList, None)
                    .unwrap();
            let entries = crate::read::parse_attribute_list(&list).unwrap();
            let entry = entries
                .iter()
                .find(|e| {
                    e.record_number != base
                        && e.name.is_some()
                        && entries
                            .iter()
                            .filter(|p| p.record_number == e.record_number)
                            .count()
                            > 1
                })
                .unwrap();
            let mut kept = Vec::new();
            let mut at = 0;
            for e in &entries {
                let len = u16::from_le_bytes([list[at + 4], list[at + 5]]) as usize;
                if e.record_number != entry.record_number
                    || (!whole_record && e.attribute_id != entry.attribute_id)
                {
                    kept.extend_from_slice(&list[at..at + len]);
                }
                at += len;
            }
            crate::mft_io::update_mft_record_io(&mut dev, base, |record| {
                let loc =
                    crate::attr_io::find_attribute(record, AttrType::AttributeList, None).unwrap();
                let at = loc.attr_offset + loc.resident_value_offset.unwrap() as usize;
                record[at..at + kept.len()].copy_from_slice(&kept);
                record[loc.attr_offset + 16..loc.attr_offset + 20]
                    .copy_from_slice(&(kept.len() as u32).to_le_bytes());
                Ok(())
            })
            .unwrap();
            let before = dev.snapshot();
            let report = check_io(&mut dev).unwrap();
            assert!(
                report.findings.iter().any(|f| matches!(f,
                    CheckFinding::BadAttributeList { record, reason }
                        if *record == base
                            && reason.contains(&format!("extension record {}", entry.record_number))
                            && reason.contains("no $ATTRIBUTE_LIST entry")
                            && reason.contains(&format!("instance {}", entry.attribute_id))
                )),
                "whole_record={whole_record}: {:?}",
                report.findings
            );
            dev.assert_unchanged(&before, "checking must not write");
        }
    }

    /// Make the log say records were written after its last checkpoint:
    /// the clean flag cleared and the authoritative restart area's
    /// `current_lsn` moved past the client's restart LSN. Neither field
    /// sits under the page's update sequence array.
    fn unclean_log(dev: &mut ScratchVolume) {
        let (log, _) = locate_logfile_data_io(dev).unwrap();
        let page = log as usize;
        let ra_offset = dev.read(page as u64 + 0x18, 2);
        let ra = page + u16::from_le_bytes([ra_offset[0], ra_offset[1]]) as usize;
        let flags = ra + crate::logfile::RESTART_AREA_FLAGS_OFFSET;
        dev.update(flags as u64, |byte| {
            byte & !(crate::logfile::RESTART_VOLUME_IS_CLEAN as u8)
        });
        let lsn = u64::from_le_bytes(dev.read(ra as u64, 8).try_into().unwrap()) + 0x100;
        dev.write(ra as u64, &lsn.to_le_bytes());
    }

    #[test]
    fn a_dirty_volume_whose_log_is_clean_is_repaired_and_its_log_kept() {
        let mut dev = fresh();
        let (log, len) = locate_logfile_data_io(&mut dev).unwrap();
        let (log, len) = (log as usize, len as usize);
        let log_before = dev.snapshot();
        set_dirty_io(&mut dev).unwrap();
        assert!(repair_dirty_io(&mut dev).expect("repair"));
        assert!(
            region_unchanged(&dev, &log_before, log, len),
            "a clean log is kept, not overwritten"
        );
        let report = check_io(&mut dev).unwrap();
        assert!(!report.dirty);
        assert_eq!(report.findings, vec![]);
    }

    #[test]
    fn a_checkpoint_with_nothing_after_it_is_clean_without_the_flag() {
        let mut dev = fresh();
        let (log, _) = locate_logfile_data_io(&mut dev).unwrap();
        let page = log as usize;
        let ra_offset = dev.read(page as u64 + 0x18, 2);
        let ra = page + u16::from_le_bytes([ra_offset[0], ra_offset[1]]) as usize;
        dev.update(
            (ra + crate::logfile::RESTART_AREA_FLAGS_OFFSET) as u64,
            |byte| byte & !(crate::logfile::RESTART_VOLUME_IS_CLEAN as u8),
        );
        // The checkpoint record is at its home (0x22040) and in both LFS
        // tail copies (0x2000, 0x3000), as on Windows' clean log. It lists
        // nothing, and nothing follows it.
        assert_eq!(
            logfile_state_io(&mut dev).unwrap(),
            LogfileState::Clean(crate::logfile::CleanBecause::CheckpointOnly)
        );
        // Either copy is enough to find it...
        dev.write((page + 0x22000) as u64, &[0xFF; 0x1000]);
        assert_eq!(
            logfile_state_io(&mut dev).unwrap(),
            LogfileState::Clean(crate::logfile::CleanBecause::CheckpointOnly)
        );
        // ...and with none of them the checkpoint is nowhere, and a log
        // whose checkpoint cannot be read may hold work.
        dev.write((page + 0x2000) as u64, &[0xFF; 0x2000]);
        assert!(logfile_state_io(&mut dev).unwrap().needs_replay());
    }

    #[test]
    fn this_crates_own_dirty_flag_edits_keep_the_mirror_in_step() {
        let mut dev = fresh();
        set_dirty_io(&mut dev).unwrap();
        let report = check_io(&mut dev).unwrap();
        assert!(report.dirty);
        assert_eq!(report.findings, vec![]);
    }

    #[test]
    fn a_mirror_that_disagrees_is_found_by_record() {
        let mut dev = fresh();
        let params = crate::mft_io::read_boot_params_io(&mut dev).unwrap();
        // $MFTMirr is one run at the LCN the boot sector names (+0x38).
        let mirror_lcn = u64::from_le_bytes(dev.read(0x38, 8).try_into().unwrap());
        let at = (mirror_lcn * params.cluster_size + 2 * params.file_record_size + 100) as usize;
        dev.update(at as u64, |byte| byte ^ 0xff);
        let report = check_io(&mut dev).unwrap();
        assert_eq!(
            report.findings,
            vec![CheckFinding::MirrorMismatch { record: 2 }]
        );
    }

    #[test]
    fn an_in_use_record_without_its_signature_is_found() {
        let mut dev = fresh();
        let at = record_at(&mut dev, 13) as usize;
        dev.write(at as u64, b"XXXX");
        let report = check_io(&mut dev).unwrap();
        assert!(
            matches!(&report.findings[..], [CheckFinding::BadRecord { record: 13, reason }] if reason.contains("FILE")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn a_torn_record_is_found_by_its_update_sequence() {
        let mut dev = fresh();
        let at = record_at(&mut dev, 14) as usize;
        // The last two bytes of the record's first sector carry the update
        // sequence number; a sector written without the rest disagrees.
        dev.update((at + 510) as u64, |byte| byte ^ 0xff);
        let report = check_io(&mut dev).unwrap();
        assert!(
            matches!(
                &report.findings[..],
                [CheckFinding::BadRecord { record: 14, .. }]
            ),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn a_dirty_volume_whose_log_holds_records_is_refused_and_left_alone() {
        let mut dev = fresh();
        unclean_log(&mut dev);
        set_dirty_io(&mut dev).unwrap();
        let before = dev.snapshot();
        let err = repair_dirty_io(&mut dev).expect_err("a log with records is not discarded");
        assert!(err.contains("#137"), "{err}");
        assert!(dev.matches(&before), "a refused repair wrote to the volume");
    }

    /// #376: the dirty flag and the log are separate facts. A volume whose
    /// flag is clear can still have a log recording an unclean shutdown --
    /// hibernation, Fast Startup -- and fsck must not discard it.
    #[test]
    fn a_clean_flag_volume_whose_log_holds_records_is_refused_and_left_alone() {
        let mut dev = fresh();
        unclean_log(&mut dev);
        assert!(!is_dirty_io(&mut dev).unwrap());
        let before = dev.snapshot();
        let err = fsck_io(&mut dev, None).expect_err("a log with records is not discarded");
        assert!(err.contains("#137"), "{err}");
        assert!(dev.matches(&before), "a refused fsck wrote to the volume");
    }

    #[test]
    fn fsck_on_a_clean_volume_leaves_its_log_alone() {
        let mut dev = fresh();
        let before = dev.snapshot();
        let report = fsck_io(&mut dev, None).expect("fsck");
        assert!(!report.dirty_cleared);
        assert!(
            dev.matches(&before),
            "fsck wrote to a volume with nothing to repair"
        );
    }

    #[test]
    fn a_dirty_volume_with_an_empty_log_is_repaired_and_then_clean() {
        let mut dev = fresh();
        reset_logfile_io(&mut dev, None).unwrap();
        set_dirty_io(&mut dev).unwrap();
        assert!(repair_dirty_io(&mut dev).expect("repair"));
        let report = check_io(&mut dev).unwrap();
        assert!(!report.dirty && report.logfile_empty);
        assert_eq!(report.findings, vec![]);
        assert!(
            !repair_dirty_io(&mut dev).unwrap(),
            "a clean volume needs nothing"
        );
    }
}
