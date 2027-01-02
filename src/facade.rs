//! Rust-native ergonomic facade (§4.2).
//!
//! The C ABI in `lib.rs` is the primary entrypoint for FSKit / Swift
//! consumers — it deals in raw pointers, fixed-size buffers, and out-
//! parameters. That shape is awkward for direct Rust consumers.
//!
//! This module exposes idiomatic wrappers with `Result<_, Error>`
//! returns, `String` names, owned `Vec<u8>` payloads, and typed enums.
//! It's stateless: every operation opens the image fresh. The mount
//! call is validation-only, so `Filesystem::mount` doubles as "does
//! this look like a usable NTFS volume?".
//!
//! No performance-critical consumer should use this — it re-parses the
//! boot sector and MFT per call. FSKit and friends stay on the C ABI
//! via `fs_ntfs_mount` which keeps the parsed volume hot.

use std::path::{Path, PathBuf};

// The facade is fully off the upstream `ntfs` crate: mount validation,
// volume_info, and the per-path read methods all use the native read layer.
use crate::attr_io::AttrType;
use crate::block_io::PathIo;
pub use crate::posix_mode::AccessConfig;
pub use crate::unix_metadata::UnixMetadata;
use crate::{fsck, read, write};

/// Generic facade error. Wraps the lower-level error's message and keeps
/// its [`crate::error::Kind`] so callers can dispatch on a refusal.
#[derive(Debug, Clone)]
pub struct Error(pub String, crate::error::Kind);

impl Error {
    /// The kind of the underlying failure.
    pub fn kind(&self) -> crate::error::Kind {
        self.1
    }

    /// The failure message.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error(s, crate::error::Kind::Io)
    }
}

impl From<crate::error::Error> for Error {
    fn from(e: crate::error::Error) -> Self {
        let kind = e.kind();
        Error(e.into(), kind)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string(), crate::error::Kind::Io)
    }
}

impl From<Error> for String {
    fn from(e: Error) -> Self {
        e.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
    Junction,
    Other,
}

#[derive(Debug, Clone)]
pub struct Attr {
    pub file_record_number: u64,
    pub size: u64,
    pub atime_sec: i64,
    pub mtime_sec: i64,
    pub ctime_sec: i64,
    pub crtime_sec: i64,
    pub atime_nsec: u32,
    pub mtime_nsec: u32,
    pub ctime_nsec: u32,
    pub crtime_nsec: u32,
    pub mode: u16,
    pub link_count: u16,
    pub file_type: FileType,
    pub attributes: u32,
}

/// One entry returned by [`Filesystem::read_dir`].
///
/// Real entries are decoded from the directory index without reading their
/// target records. `file_type` is therefore the index's duplicated type and
/// can be stale; a subsequent operation by name may reject the entry if its
/// file-reference sequence no longer matches the target record. `.` and `..`
/// are synthesized as directories.
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub file_record_number: u64,
    pub file_type: FileType,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct VolumeInfo {
    pub volume_name: String,
    pub cluster_size: u32,
    pub total_clusters: u64,
    pub ntfs_version_major: u16,
    pub ntfs_version_minor: u16,
    pub serial_number: u64,
    pub total_size: u64,
}

#[derive(Debug, Clone)]
pub struct VolumeStats {
    pub total_clusters: u64,
    pub free_clusters: u64,
    pub mft_total_records: u64,
    pub mft_free_records: u64,
    pub dirty: bool,
}

/// Stateless facade around a disk image. `mount` validates the image
/// once; all subsequent methods re-open it.
#[derive(Debug)]
pub struct Filesystem {
    image: PathBuf,
}

impl Filesystem {
    /// Open and validate the image. Returns an error if it isn't a
    /// parseable NTFS volume.
    pub fn mount(path: impl AsRef<Path>) -> Result<Self, Error> {
        let image = path.as_ref().to_path_buf();
        // Validate it's a parseable NTFS volume via the native reader (boot
        // sector + MFT + `$Volume` record) — no upstream `ntfs` crate.
        let mut io = PathIo::open_ro(&image).map_err(Error::from)?;
        read::read_volume_info(&mut io).map_err(Error::from)?;
        Ok(Self { image })
    }

    /// Open and validate the image, then apply `ntfs.sys`-style
    /// "upgrade on mount" (`$VOLUME_INFORMATION` 1.2 -> 3.1, clear
    /// `UPGRADE_ON_MOUNT`) best-effort. Use this when a mutation is
    /// imminent — CLI write commands, RW FFI flows, anything that
    /// will modify the volume. Read-only callers should use
    /// [`mount`](Self::mount).
    ///
    /// Upgrade failure is logged at `warn` but doesn't fail the
    /// mount; the volume is still usable in its pre-upgrade form.
    ///
    /// Refused, with nothing written, when the dirty flag is set, the log
    /// cannot be read, or `$LogFile` holds work (#137): Windows leaves a log
    /// holding work after a Fast Startup shutdown or a hibernation as well
    /// as after a crash, and replaying it in the first case corrupts the
    /// volume. [`mount_rw_replaying_log`](Self::mount_rw_replaying_log)
    /// asks for the replay. Windows 8 and later record an unclean shutdown
    /// in the log alone and leave the flag clear, so the log is read
    /// whatever the flag says.
    pub fn mount_rw(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::mount_rw_as(path, false)
    }

    /// [`mount_rw`](Self::mount_rw), replaying a `$LogFile` that holds work
    /// first, as Windows does when it mounts a volume after a crash, so the
    /// changes made through this handle land on metadata that already holds
    /// every change the log committed (#137). For a caller that knows
    /// Windows is not going to resume from a Fast Startup shutdown or a
    /// hibernation on this volume. Refused, with nothing written, when the
    /// dirty flag is set or the log cannot be read or replayed in full.
    pub fn mount_rw_replaying_log(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::mount_rw_as(path, true)
    }

    fn mount_rw_as(path: impl AsRef<Path>, replay: bool) -> Result<Self, Error> {
        let fs = Self::mount(path)?;
        crate::prepare_rw_mount_path(&fs.image, replay).map_err(|e| Error::from(e.to_string()))?;
        match fs.upgrade_volume_version() {
            Ok(true) => log::info!(
                target: "fs_ntfs::facade",
                "upgraded $VOLUME_INFORMATION 1.2 -> 3.1 on {}",
                fs.image.display()
            ),
            Ok(false) => log::debug!(
                target: "fs_ntfs::facade",
                "no $VOLUME_INFORMATION upgrade needed on {}",
                fs.image.display()
            ),
            Err(e) => log::warn!(
                target: "fs_ntfs::facade",
                "$VOLUME_INFORMATION upgrade skipped on {}: {e}",
                fs.image.display()
            ),
        }
        Ok(fs)
    }

    /// Absolute path of the backing image.
    pub fn image_path(&self) -> &Path {
        &self.image
    }

    /// Is the volume's DIRTY flag set in `$Volume`?
    pub fn is_dirty(&self) -> Result<bool, Error> {
        fsck::is_dirty(&self.image).map_err(Error::from)
    }

    pub fn clear_dirty(&self) -> Result<bool, Error> {
        fsck::clear_dirty(&self.image).map_err(Error::from)
    }

    /// Mimic `ntfs.sys`'s "upgrade on mount" transition: rewrite
    /// `$VOLUME_INFORMATION` from `major=1, minor=2` (the fresh-format
    /// state Microsoft `format.com` and our `mkfs` produce) to
    /// `major=3, minor=1` and clear the `UPGRADE_ON_MOUNT` flag.
    ///
    /// Returns `Ok(true)` if the upgrade fired, `Ok(false)` if the
    /// volume didn't need upgrading (already 3.1, different version,
    /// or flag clear). Idempotent; safe to call before every RW open.
    pub fn upgrade_volume_version(&self) -> Result<bool, Error> {
        fsck::upgrade_volume_version(&self.image).map_err(Error::from)
    }

    /// Rich stats: free clusters, MFT free records, dirty flag.
    /// Two full bitmap scans — not cheap.
    pub fn volume_stats(&self) -> Result<VolumeStats, Error> {
        let bm = crate::bitmap::locate_bitmap(&self.image).map_err(Error::from)?;
        let free_clusters = crate::bitmap::count_free(&self.image, &bm).map_err(Error::from)?;
        let mft_bm = crate::mft_bitmap::locate(&self.image).map_err(Error::from)?;
        // The records `$MFT` holds and the bitmap describes, not the
        // bitmap's capacity: Windows sizes the bitmap far ahead of `$MFT`.
        let mft_total_records = mft_bm.record_limit();
        let mft_free_records =
            crate::mft_bitmap::count_free(&self.image, &mft_bm).map_err(Error::from)?;
        let dirty = fsck::is_dirty(&self.image).map_err(Error::from)?;
        Ok(VolumeStats {
            total_clusters: bm.total_bits,
            free_clusters,
            mft_total_records,
            mft_free_records,
            dirty,
        })
    }

    pub fn volume_info(&self) -> Result<VolumeInfo, Error> {
        // Native read layer: boot geometry + serial, real
        // `$VOLUME_INFORMATION` version/flags, and the `$VOLUME_NAME` label.
        // (A fresh-format volume reads back as 1.2 with UPGRADE_ON_MOUNT set;
        // ntfs.sys rewrites it to 3.1 on first RW mount — we report the real
        // on-disk version rather than hardcoding 3.1.)
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let vi = read::read_volume_info(&mut io).map_err(Error::from)?;
        Ok(VolumeInfo {
            volume_name: vi.label,
            cluster_size: vi.cluster_size,
            total_clusters: vi.total_clusters,
            ntfs_version_major: vi.version_major as u16,
            ntfs_version_minor: vi.version_minor as u16,
            serial_number: vi.serial_number,
            total_size: vi.total_size,
        })
    }

    pub fn stat(&self, path: &str) -> Result<Attr, Error> {
        self.stat_with(path, &AccessConfig::default())
    }

    /// Stat `path` with an optional UID/GID mapping or authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is [`stat`].
    pub fn stat_with(&self, path: &str, config: &AccessConfig) -> Result<Attr, Error> {
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
        let st = read::read_stat_with(&mut io, rec, config).map_err(Error::from)?;
        let (crtime_sec, crtime_nsec) = nt_parts(st.created_nt);
        let (mtime_sec, mtime_nsec) = nt_parts(st.modified_nt);
        let (atime_sec, atime_nsec) = nt_parts(st.accessed_nt);
        let (ctime_sec, ctime_nsec) = nt_parts(st.mft_modified_nt);
        let mut attr = Attr {
            file_record_number: rec,
            size: st.size,
            atime_sec,
            mtime_sec,
            ctime_sec,
            crtime_sec,
            atime_nsec,
            mtime_nsec,
            ctime_nsec,
            crtime_nsec,
            mode: st.mode,
            link_count: st.link_count,
            file_type: if st.is_dir {
                FileType::Directory
            } else {
                FileType::Regular
            },
            attributes: st.file_attributes,
        };
        // Reparse tag (symlink / junction), if the file has a $REPARSE_POINT.
        if let Ok(rp) = read::read_attribute_value(&mut io, rec, AttrType::ReparsePoint, None) {
            if rp.len() >= 4 {
                let tag = u32::from_le_bytes([rp[0], rp[1], rp[2], rp[3]]);
                attr.file_type = match tag {
                    0xA000_000C => FileType::Symlink,
                    0xA000_0003 => FileType::Junction,
                    tag if crate::unix_metadata::SpecialKind::from_reparse_tag(tag).is_some() => {
                        FileType::Other
                    }
                    _ => attr.file_type,
                };
                if attr.file_type == FileType::Symlink {
                    attr.mode = 0o120777;
                }
            }
        }
        Ok(attr)
    }

    /// Enumerate `path` from its `$I30` directory index.
    ///
    /// This intentionally avoids one target-record read per entry. A stale
    /// index row can therefore be listed, with the type copied into that row,
    /// and then be refused by `stat`, `read_file`, or another path-based call.
    /// Callers must handle that race/consistency boundary just as they would a
    /// file disappearing after an ordinary directory enumeration.
    pub fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, Error> {
        self.read_dir_with(path, &AccessConfig::default())
    }

    /// Enumerate `path` with an optional authenticated caller token; see
    /// [`AccessConfig`]. Without configuration this is [`read_dir`]. A token
    /// must satisfy the directory's native DACL for `FILE_LIST_DIRECTORY`;
    /// with a mapping configured as well, an explicit `$LXMOD` must also
    /// grant its class the read bit.
    pub fn read_dir_with(&self, path: &str, config: &AccessConfig) -> Result<Vec<DirEntry>, Error> {
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let current_rn = read::resolve_path(&mut io, path).map_err(Error::from)?;
        refuse_mapping_only_policy_io(&mut io, current_rn, config)?;
        if let Some(token) = &config.token {
            crate::posix_mode::check_access_record_io(
                &mut io,
                current_rn,
                token,
                crate::posix_mode::FILE_READ_DATA,
            )
            .map_err(Error::from)?;
        }
        if let (Some(mapping), Some(token)) = (&config.mapping, &config.token) {
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                current_rn,
                mapping,
                token,
                crate::posix_mode::CLASS_READ,
            )
            .map_err(Error::from)?;
        }
        let parent_rn = if current_rn == read::ROOT_RECORD_NUMBER {
            current_rn
        } else {
            read::read_parent_record(&mut io, current_rn).unwrap_or(current_rn)
        };
        let mut out = vec![
            DirEntry {
                file_record_number: current_rn,
                file_type: FileType::Directory,
                name: ".".into(),
            },
            DirEntry {
                file_record_number: parent_rn,
                file_type: FileType::Directory,
                name: "..".into(),
            },
        ];
        // read_dir_entries already merges $INDEX_ROOT + INDX blocks, skips the
        // DOS 8.3 shadow names, and sets is_dir from each entry's $FILE_NAME bit.
        // The metafiles stay out, as on Windows (#499).
        for e in read::read_dir_entries(&mut io, current_rn)
            .map_err(Error::from)?
            .into_iter()
            .filter(read::listed_to_hosts)
        {
            out.push(DirEntry {
                file_record_number: e.record_number,
                file_type: if e.is_dir {
                    FileType::Directory
                } else {
                    FileType::Regular
                },
                name: e.name,
            });
        }
        Ok(out)
    }

    /// Read `buf.len()` bytes from the unnamed `$DATA` stream starting at
    /// `offset`. Returns the number of bytes actually read (may be less
    /// than `buf.len()` if EOF is hit).
    pub fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        self.read_file_with(path, offset, buf, &AccessConfig::default())
    }

    /// Read from `path` with an optional authenticated caller token; see
    /// [`AccessConfig`]. Without configuration this is [`read_file`]. A token
    /// must satisfy the native DACL; with a mapping configured as well, an
    /// explicit `$LXMOD` must also grant its class the read bit.
    pub fn read_file_with(
        &self,
        path: &str,
        offset: u64,
        buf: &mut [u8],
        config: &AccessConfig,
    ) -> Result<usize, Error> {
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
        refuse_mapping_only_policy_io(&mut io, rec, config)?;
        if let Some(token) = &config.token {
            crate::posix_mode::check_access_record_io(
                &mut io,
                rec,
                token,
                crate::posix_mode::FILE_READ_DATA,
            )
            .map_err(Error::from)?;
        }
        if let (Some(mapping), Some(token)) = (&config.mapping, &config.token) {
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                rec,
                mapping,
                token,
                crate::posix_mode::CLASS_READ,
            )
            .map_err(Error::from)?;
        }
        // Ranged native read of the unnamed $DATA (resident / non-resident /
        // sparse / LZNT1) — reads only the clusters overlapping the window, so
        // a small read of a huge file doesn't materialise the whole file.
        let data =
            read::read_attribute_range(&mut io, rec, AttrType::Data, None, offset, buf.len())
                .map_err(Error::from)?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    // ---------- mutations ----------

    pub fn create_file(&self, parent: &str, basename: &str) -> Result<u64, Error> {
        self.create_file_with(parent, basename, &AccessConfig::default())
    }

    /// Create an empty regular file in `parent` with an optional
    /// authenticated caller token; see [`AccessConfig`]. Without
    /// configuration this is [`create_file`]. A token must satisfy the
    /// parent directory's native DACL for `FILE_ADD_FILE`; with a mapping
    /// configured as well, an explicit `$LXMOD` on the parent directory must
    /// also grant its class write and execute.
    pub fn create_file_with(
        &self,
        parent: &str,
        basename: &str,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_create(parent, config, crate::posix_mode::FILE_ADD_FILE)?;
        let rec = write::create_file(&self.image, parent, basename).map_err(Error::from)?;
        self.inherit_setgid_after_configured_create(parent, basename, config, false)?;
        Ok(rec)
    }

    pub fn mkdir(&self, parent: &str, basename: &str) -> Result<u64, Error> {
        self.mkdir_with(parent, basename, &AccessConfig::default())
    }

    /// Create a directory in `parent` with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is [`mkdir`].
    /// A token must satisfy the parent directory's native DACL for
    /// `FILE_ADD_SUBDIRECTORY`; with a mapping configured as well, an
    /// explicit `$LXMOD` on the parent directory must also grant its class
    /// write and execute.
    pub fn mkdir_with(
        &self,
        parent: &str,
        basename: &str,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_create(parent, config, crate::posix_mode::FILE_ADD_SUBDIRECTORY)?;
        let rec = write::mkdir(&self.image, parent, basename).map_err(Error::from)?;
        self.inherit_setgid_after_configured_create(parent, basename, config, true)?;
        Ok(rec)
    }

    /// Give a child created through a configured create the parent directory's
    /// group when the parent's explicit `$LXMOD` has set-group-ID, as Linux
    /// does, and give a new directory the set-group-ID bit too. A parent
    /// without `$LXMOD`, without the set-group-ID bit or without `$LXGID`
    /// leaves the child's metadata alone, and the unconfigured create paths do
    /// not touch it.
    fn inherit_setgid_after_configured_create(
        &self,
        parent: &str,
        basename: &str,
        config: &AccessConfig,
        is_dir: bool,
    ) -> Result<(), Error> {
        if config.token.is_none() {
            return Ok(());
        }
        let meta = write::read_unix_metadata(&self.image, parent).map_err(Error::from)?;
        if meta.mode.is_none_or(|mode| mode & 0o2000 == 0) {
            return Ok(());
        }
        let Some(gid) = meta.gid else {
            return Ok(());
        };
        let child = child_path_of(parent, basename);
        let mut inherited = UnixMetadata {
            gid: Some(gid),
            ..UnixMetadata::default()
        };
        if is_dir {
            let child_meta = write::read_unix_metadata(&self.image, &child).map_err(Error::from)?;
            let mode = match child_meta.mode {
                Some(mode) => mode | 0o2000,
                None => u32::from(self.stat(&child)?.mode) | 0o2000,
            };
            inherited.mode = Some(mode);
        }
        write::set_unix_metadata(&self.image, &child, &inherited).map_err(Error::from)
    }

    /// Enforce `config` on creating an entry in `parent`: a supplied token
    /// must be granted `desired` by the parent directory's native DACL, and
    /// with a mapping supplied as well the parent directory's explicit
    /// `$LXMOD` must grant the caller's class write and execute. Without a
    /// token the default path enforces neither.
    fn authorize_create(
        &self,
        parent: &str,
        config: &AccessConfig,
        desired: u32,
    ) -> Result<(), Error> {
        if config.token.is_none() {
            if config.mapping.is_some() {
                let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
                let rec = read::resolve_path(&mut io, parent).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
            }
            return Ok(());
        }
        let token = config.token.as_ref().expect("token checked above");
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, parent).map_err(Error::from)?;
        crate::posix_mode::check_access_record_io(&mut io, rec, token, desired)?;
        if let Some(mapping) = &config.mapping {
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                rec,
                mapping,
                token,
                crate::posix_mode::CLASS_WRITE | crate::posix_mode::CLASS_EXECUTE,
            )?;
        }
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> Result<(), Error> {
        self.unlink_with(path, &AccessConfig::default())
    }

    /// Unlink `path` with an optional authenticated caller token; see
    /// [`AccessConfig`]. Without configuration this is [`unlink`]. A token
    /// must satisfy the entry's native DACL for `DELETE`; with a mapping
    /// configured as well, an explicit `$LXMOD` on the parent directory must
    /// also grant its class write and execute.
    pub fn unlink_with(&self, path: &str, config: &AccessConfig) -> Result<(), Error> {
        self.authorize_delete(path, config)?;
        write::unlink(&self.image, path).map_err(Error::from)
    }

    pub fn rmdir(&self, path: &str) -> Result<(), Error> {
        self.rmdir_with(path, &AccessConfig::default())
    }

    /// Remove the directory at `path` with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is [`rmdir`].
    /// A token must satisfy the directory's native DACL for `DELETE`; with a
    /// mapping configured as well, an explicit `$LXMOD` on the parent
    /// directory must also grant its class write and execute.
    pub fn rmdir_with(&self, path: &str, config: &AccessConfig) -> Result<(), Error> {
        self.authorize_delete(path, config)?;
        write::rmdir(&self.image, path).map_err(Error::from)
    }

    /// POSIX-style remove: dispatches to `rmdir` for directories and
    /// `unlink` for regular files.
    pub fn remove(&self, path: &str) -> Result<(), Error> {
        self.remove_with(path, &AccessConfig::default())
    }

    /// Remove the file or directory at `path` with an optional authenticated
    /// caller token; see [`AccessConfig`]. Without configuration this is
    /// [`remove`], and the configured checks are those of [`unlink_with`] and
    /// [`rmdir_with`].
    pub fn remove_with(&self, path: &str, config: &AccessConfig) -> Result<(), Error> {
        self.authorize_delete(path, config)?;
        write::remove(&self.image, path).map_err(Error::from)
    }

    /// Enforce `config` on deleting an existing entry: a supplied token must
    /// be granted `DELETE` by the entry's native DACL, and with a mapping
    /// supplied as well the parent directory's explicit `$LXMOD` must grant
    /// the caller's class write and execute. Without a token the default path
    /// enforces neither.
    fn authorize_delete(&self, path: &str, config: &AccessConfig) -> Result<(), Error> {
        if config.token.is_none() {
            if config.mapping.is_some() {
                let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
                let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
                let parent_rec =
                    read::resolve_path(&mut io, &parent_path_of(path)).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, parent_rec)?;
            }
            return Ok(());
        }
        let token = config.token.as_ref().expect("token checked above");
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
        crate::posix_mode::check_access_record_io(
            &mut io,
            rec,
            token,
            crate::access_check::DELETE,
        )?;
        if let Some(mapping) = &config.mapping {
            let parent = parent_path_of(path);
            let parent_rec = read::resolve_path(&mut io, &parent).map_err(Error::from)?;
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                parent_rec,
                mapping,
                token,
                crate::posix_mode::CLASS_WRITE | crate::posix_mode::CLASS_EXECUTE,
            )?;
            crate::posix_mode::check_sticky_entry_io(&mut io, parent_rec, rec, mapping, token)?;
        }
        Ok(())
    }

    pub fn rename(&self, old_path: &str, new_basename: &str) -> Result<(), Error> {
        write::rename(&self.image, old_path, new_basename).map_err(Error::from)
    }

    /// Rename `old_path` to `new_basename` in the same directory with an
    /// optional authenticated caller token; see [`AccessConfig`]. Without
    /// configuration this is [`rename`]. A token must satisfy the entry's
    /// native DACL for `DELETE` and the parent directory's native DACL for
    /// `FILE_ADD_FILE` or `FILE_ADD_SUBDIRECTORY`; with a mapping configured
    /// as well, the parent's explicit `$LXMOD` must also grant its class write
    /// and execute.
    pub fn rename_with(
        &self,
        old_path: &str,
        new_basename: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        let parent = parent_path_of(old_path);
        self.authorize_rename(old_path, &parent, config)?;
        write::rename(&self.image, old_path, new_basename).map_err(Error::from)
    }

    /// Move the regular file at `old_path` to `new_parent/new_basename`,
    /// perhaps in another directory; see [`write::move_to`].
    pub fn move_to(
        &self,
        old_path: &str,
        new_parent: &str,
        new_basename: &str,
    ) -> Result<(), Error> {
        write::move_to(&self.image, old_path, new_parent, new_basename).map_err(Error::from)
    }

    /// Move the file or directory at `old_path` to
    /// `new_parent/new_basename` with an optional authenticated caller token;
    /// see [`AccessConfig`]. Without configuration this is [`move_to`]. A
    /// token must satisfy the source entry's native DACL for `DELETE` and the
    /// target parent directory's native DACL for `FILE_ADD_FILE` or
    /// `FILE_ADD_SUBDIRECTORY`; with a mapping configured as well, both the
    /// source and target parents' explicit `$LXMOD` must grant its class
    /// write and execute.
    pub fn move_to_with(
        &self,
        old_path: &str,
        new_parent: &str,
        new_basename: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_rename(old_path, new_parent, config)?;
        write::move_to(&self.image, old_path, new_parent, new_basename).map_err(Error::from)
    }

    /// Enforce `config` on renaming or moving an existing entry: a supplied
    /// token must be granted `DELETE` by the entry's native DACL and
    /// `FILE_ADD_FILE` or `FILE_ADD_SUBDIRECTORY` by the target parent
    /// directory's native DACL; with a mapping supplied as well, the source
    /// and target parents' explicit `$LXMOD` must grant the caller's class
    /// write and execute. Without a token the default path enforces neither.
    fn authorize_rename(
        &self,
        old_path: &str,
        new_parent: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        if config.token.is_none() {
            if config.mapping.is_some() {
                let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
                let source = read::resolve_path(&mut io, old_path).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, source)?;
                let source_parent =
                    read::resolve_path(&mut io, &parent_path_of(old_path)).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, source_parent)?;
                let target_parent = read::resolve_path(&mut io, new_parent).map_err(Error::from)?;
                if target_parent != source_parent {
                    crate::posix_mode::refuse_unsupported_policy_io(&mut io, target_parent)?;
                }
            }
            return Ok(());
        }
        let token = config.token.as_ref().expect("token checked above");
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let source = read::resolve_path(&mut io, old_path).map_err(Error::from)?;
        let (_, record) = crate::mft_io::read_mft_record_io(&mut io, source)?;
        let source_is_dir =
            crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
        crate::posix_mode::check_access_record_io(
            &mut io,
            source,
            token,
            crate::access_check::DELETE,
        )?;
        let target_parent = read::resolve_path(&mut io, new_parent).map_err(Error::from)?;
        let add_right = if source_is_dir {
            crate::posix_mode::FILE_ADD_SUBDIRECTORY
        } else {
            crate::posix_mode::FILE_ADD_FILE
        };
        crate::posix_mode::check_access_record_io(&mut io, target_parent, token, add_right)?;
        if let Some(mapping) = &config.mapping {
            let source_parent =
                read::resolve_path(&mut io, &parent_path_of(old_path)).map_err(Error::from)?;
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                source_parent,
                mapping,
                token,
                crate::posix_mode::CLASS_WRITE | crate::posix_mode::CLASS_EXECUTE,
            )?;
            crate::posix_mode::check_sticky_entry_io(
                &mut io,
                source_parent,
                source,
                mapping,
                token,
            )?;
            if target_parent != source_parent {
                crate::posix_mode::check_unix_permission_record_io(
                    &mut io,
                    target_parent,
                    mapping,
                    token,
                    crate::posix_mode::CLASS_WRITE | crate::posix_mode::CLASS_EXECUTE,
                )?;
            }
        }
        Ok(())
    }

    pub fn rename_same_length(&self, old_path: &str, new_name: &str) -> Result<(), Error> {
        self.rename_same_length_with(old_path, new_name, &AccessConfig::default())
    }

    /// Rename `old_path` to a same-length `new_name` with an optional
    /// authenticated caller token; see [`AccessConfig`]. Without
    /// configuration this is [`rename_same_length`]. A token must satisfy the
    /// entry's native DACL for `DELETE` and the parent directory's native
    /// DACL for `FILE_ADD_FILE` or `FILE_ADD_SUBDIRECTORY`; with a mapping
    /// configured as well, the parent's explicit `$LXMOD` must also grant its
    /// class write and execute.
    pub fn rename_same_length_with(
        &self,
        old_path: &str,
        new_name: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        let parent = parent_path_of(old_path);
        self.authorize_rename(old_path, &parent, config)?;
        write::rename_same_length(&self.image, old_path, new_name).map_err(Error::from)
    }

    /// Rename `old_path` to `new_basename` in the same directory, replacing
    /// an existing destination name; see [`rename_replace_with`].
    pub fn rename_replace(&self, old_path: &str, new_basename: &str) -> Result<(), Error> {
        self.rename_replace_with(old_path, new_basename, &AccessConfig::default())
    }

    /// Rename `old_path` to `new_basename`, atomically replacing an existing
    /// destination entry, with an optional authenticated caller token; see
    /// [`AccessConfig`]. Without configuration this is [`rename_replace`]. A
    /// token must satisfy the source entry's native DACL for `DELETE` and the
    /// parent directory's native DACL for `FILE_ADD_FILE` or
    /// `FILE_ADD_SUBDIRECTORY`; when a destination entry exists it must also
    /// allow `DELETE`, and with a mapping configured as well the parent's
    /// explicit `$LXMOD` must grant its class write and execute and, if it is
    /// sticky, own the replaced entry or the caller must own it or the parent.
    pub fn rename_replace_with(
        &self,
        old_path: &str,
        new_basename: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        let parent = parent_path_of(old_path);
        self.authorize_rename(old_path, &parent, config)?;
        self.authorize_replaced_entry(old_path, &parent, new_basename, config)?;
        write::rename_replace(&self.image, old_path, new_basename).map_err(Error::from)
    }

    /// Enforce `config` on the entry a replacing rename removes. With a
    /// mapping alone, an unevaluated Linux policy attribute on the replaced
    /// entry refuses; with a token, the replaced entry's native DACL must
    /// grant `DELETE`, and with a mapping the parent's sticky-bit rule is
    /// applied to the replaced entry too.
    fn authorize_replaced_entry(
        &self,
        old_path: &str,
        parent: &str,
        new_basename: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        if config.token.is_none() && config.mapping.is_none() {
            return Ok(());
        }
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let target = child_path_of(parent, new_basename);
        let existing = match read::resolve_path(&mut io, &target) {
            Ok(rec) => rec,
            Err(_) => return Ok(()),
        };
        let source = read::resolve_path(&mut io, old_path).map_err(Error::from)?;
        if existing == source {
            return Ok(());
        }
        match &config.token {
            None => crate::posix_mode::refuse_unsupported_policy_io(&mut io, existing)
                .map_err(Error::from),
            Some(token) => {
                crate::posix_mode::check_access_record_io(
                    &mut io,
                    existing,
                    token,
                    crate::access_check::DELETE,
                )?;
                if let Some(mapping) = &config.mapping {
                    let parent_rec = read::resolve_path(&mut io, parent).map_err(Error::from)?;
                    crate::posix_mode::check_sticky_entry_io(
                        &mut io, parent_rec, existing, mapping, token,
                    )?;
                }
                Ok(())
            }
        }
    }

    pub fn truncate(&self, path: &str, new_size: u64) -> Result<u64, Error> {
        self.truncate_with(path, new_size, &AccessConfig::default())
    }

    /// Truncate `path` with an optional authenticated caller token; see
    /// [`AccessConfig`]. Without configuration this is [`truncate`]. A token
    /// must satisfy the native DACL for `FILE_WRITE_DATA`; with a mapping
    /// configured as well, an explicit `$LXMOD` must also grant its class the
    /// write bit.
    pub fn truncate_with(
        &self,
        path: &str,
        new_size: u64,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_DATA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        let truncated = write::truncate(&self.image, path, new_size).map_err(Error::from)?;
        self.strip_set_id_after_configured_data_write(path, config)?;
        Ok(truncated)
    }

    pub fn grow(&self, path: &str, new_size: u64) -> Result<u64, Error> {
        self.grow_with(path, new_size, &AccessConfig::default())
    }

    /// Grow `path` to `new_size` with an optional authenticated caller token;
    /// see [`AccessConfig`]. Without configuration this is [`grow`]. A token
    /// must satisfy the native DACL for `FILE_WRITE_DATA`; with a mapping
    /// configured as well, an explicit `$LXMOD` must also grant its class the
    /// write bit.
    pub fn grow_with(
        &self,
        path: &str,
        new_size: u64,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_DATA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        let grown = write::grow_nonresident(&self.image, path, new_size).map_err(Error::from)?;
        self.strip_set_id_after_configured_data_write(path, config)?;
        Ok(grown)
    }

    pub fn write_file_contents(&self, path: &str, data: &[u8]) -> Result<u64, Error> {
        self.write_file_contents_with(path, data, &AccessConfig::default())
    }

    /// Replace the contents of `path` with `data` under an optional
    /// authenticated caller token; see [`AccessConfig`]. Without configuration
    /// this is [`write_file_contents`]. A token must satisfy the native DACL
    /// for `FILE_WRITE_DATA`; with a mapping configured as well, an explicit
    /// `$LXMOD` must also grant its class the write bit.
    pub fn write_file_contents_with(
        &self,
        path: &str,
        data: &[u8],
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_DATA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        let written = write::write_file_contents(&self.image, path, data).map_err(Error::from)?;
        self.strip_set_id_after_configured_data_write(path, config)?;
        Ok(written)
    }

    /// Clear a file's explicit `$LXMOD` set-ID bits after a configured data
    /// write, as Linux's write path does without `CAP_FSETID`: set-user-ID
    /// always clears, set-group-ID clears only when group execute is set
    /// (otherwise it is mandatory locking), and sticky and permission bits
    /// stay. A file without `$LXMOD` gains none and the unconfigured path
    /// leaves the mode alone.
    fn strip_set_id_after_configured_data_write(
        &self,
        path: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        if config.token.is_none() {
            return Ok(());
        }
        let meta = write::read_unix_metadata(&self.image, path).map_err(Error::from)?;
        let Some(mode) = meta.mode else {
            return Ok(());
        };
        let stripped = crate::unix_metadata::strip_set_id(mode);
        if stripped == mode {
            return Ok(());
        }
        write::set_unix_metadata(
            &self.image,
            path,
            &crate::unix_metadata::UnixMetadata {
                mode: Some(stripped),
                ..crate::unix_metadata::UnixMetadata::default()
            },
        )
        .map_err(Error::from)
    }

    /// Enforce `config` on an existing file's `$DATA` write: a supplied token
    /// must be granted `desired`, and with a mapping supplied as well an
    /// explicit `$LXMOD` must grant the caller's class `posix`. Without a token
    /// the default path enforces neither.
    fn authorize_data_write(
        &self,
        path: &str,
        config: &AccessConfig,
        desired: u32,
        posix: u16,
    ) -> Result<(), Error> {
        if config.token.is_none() {
            if config.mapping.is_some() {
                let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
                let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
            }
            return Ok(());
        }
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
        if let Some(token) = &config.token {
            crate::posix_mode::check_access_record_io(&mut io, rec, token, desired)?;
        }
        if let (Some(mapping), Some(token)) = (&config.mapping, &config.token) {
            crate::posix_mode::check_unix_permission_record_io(
                &mut io, rec, mapping, token, posix,
            )?;
        }
        Ok(())
    }

    pub fn write_resident_contents(&self, path: &str, data: &[u8]) -> Result<u64, Error> {
        self.write_resident_contents_with(path, data, &AccessConfig::default())
    }

    /// Replace a file's resident unnamed `$DATA` with `data` under an optional
    /// authenticated caller token; see [`AccessConfig`]. Without configuration
    /// this is [`write_resident_contents`]. A token must satisfy the native
    /// DACL for `FILE_WRITE_DATA`; with a mapping configured as well, an
    /// explicit `$LXMOD` must also grant its class the write bit.
    pub fn write_resident_contents_with(
        &self,
        path: &str,
        data: &[u8],
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_DATA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        let written =
            write::write_resident_contents(&self.image, path, data).map_err(Error::from)?;
        self.strip_set_id_after_configured_data_write(path, config)?;
        Ok(written)
    }

    pub fn write_named_stream(
        &self,
        path: &str,
        stream_name: &str,
        data: &[u8],
    ) -> Result<(), Error> {
        self.write_named_stream_with(path, stream_name, data, &AccessConfig::default())
    }

    /// Write a named `$DATA` stream with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is
    /// [`write_named_stream`]. A token must satisfy the native DACL for
    /// `FILE_WRITE_DATA`; with a mapping configured as well, an explicit
    /// `$LXMOD` must also grant its class the write bit.
    pub fn write_named_stream_with(
        &self,
        path: &str,
        stream_name: &str,
        data: &[u8],
        config: &AccessConfig,
    ) -> Result<(), Error> {
        if let Some(token) = &config.token {
            let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::check_access_record_io(&mut io, rec, token, 0x2)?;
            if let Some(mapping) = &config.mapping {
                crate::posix_mode::check_unix_permission_record_io(
                    &mut io, rec, mapping, token, 0o2,
                )?;
            }
        } else if config.mapping.is_some() {
            let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
        }
        write::write_named_stream(&self.image, path, stream_name, data).map_err(Error::from)?;
        self.strip_set_id_after_configured_data_write(path, config)
    }

    pub fn delete_named_stream(&self, path: &str, stream_name: &str) -> Result<(), Error> {
        self.delete_named_stream_with(path, stream_name, &AccessConfig::default())
    }

    /// Delete a named `$DATA` stream with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is
    /// [`delete_named_stream`]. A token must satisfy the file's native DACL
    /// for `DELETE`; with a mapping configured as well, an explicit `$LXMOD`
    /// must also grant its class the write bit.
    pub fn delete_named_stream_with(
        &self,
        path: &str,
        stream_name: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        if let Some(token) = &config.token {
            let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::check_access_record_io(
                &mut io,
                rec,
                token,
                crate::access_check::DELETE,
            )?;
            if let Some(mapping) = &config.mapping {
                crate::posix_mode::check_unix_permission_record_io(
                    &mut io,
                    rec,
                    mapping,
                    token,
                    crate::posix_mode::CLASS_WRITE,
                )?;
            }
        } else if config.mapping.is_some() {
            let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
        }
        write::delete_named_stream(&self.image, path, stream_name).map_err(Error::from)
    }

    pub fn write_ea(&self, path: &str, name: &[u8], value: &[u8], flags: u8) -> Result<(), Error> {
        self.write_ea_with(path, name, value, flags, &AccessConfig::default())
    }

    /// Write or replace an extended attribute on `path` with an optional
    /// authenticated caller token; see [`AccessConfig`]. Without configuration
    /// this is [`write_ea`]. A token must satisfy the native DACL for
    /// `FILE_WRITE_EA`; with a mapping configured as well, an explicit `$LXMOD`
    /// must also grant its class the write bit.
    pub fn write_ea_with(
        &self,
        path: &str,
        name: &[u8],
        value: &[u8],
        flags: u8,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_EA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        write::write_ea(&self.image, path, name, value, flags).map_err(Error::from)
    }

    pub fn remove_ea(&self, path: &str, name: &[u8]) -> Result<(), Error> {
        self.remove_ea_with(path, name, &AccessConfig::default())
    }

    /// Remove an extended attribute from `path` with an optional authenticated
    /// caller token; see [`AccessConfig`]. Without configuration this is
    /// [`remove_ea`]. A token must satisfy the native DACL for `FILE_WRITE_EA`;
    /// with a mapping configured as well, an explicit `$LXMOD` must also grant
    /// its class the write bit.
    pub fn remove_ea_with(
        &self,
        path: &str,
        name: &[u8],
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_EA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        write::remove_ea(&self.image, path, name).map_err(Error::from)
    }

    /// Edit the stored security descriptor of `path` through `$Secure`; see
    /// [`crate::descriptor_edit`]. Without configuration this is
    /// [`edit_security_descriptor_with`] with the default [`AccessConfig`].
    pub fn edit_security_descriptor(
        &self,
        path: &str,
        edits: &[crate::descriptor_edit::Edit],
    ) -> Result<u32, Error> {
        self.edit_security_descriptor_with(path, edits, &AccessConfig::default())
    }

    /// Edit the stored security descriptor of `path` with an optional
    /// authenticated caller token; see [`AccessConfig`]. Without configuration
    /// this is [`edit_security_descriptor`]. A supplied token must be
    /// authorized by the file's native descriptor for the edits
    /// ([`crate::descriptor_edit::authorize`]): `WRITE_DAC` for a DACL or
    /// protection change and `WRITE_OWNER` for an owner or group change, with
    /// any new owner one the token may assign. With a mapping configured as
    /// well, an explicit `$LXMOD` must also grant its class the write bit. A
    /// file carrying an unevaluated Linux policy attribute is refused before
    /// the descriptor changes. A refusal leaves the descriptor, `$Secure` and
    /// the file unchanged.
    pub fn edit_security_descriptor_with(
        &self,
        path: &str,
        edits: &[crate::descriptor_edit::Edit],
        config: &AccessConfig,
    ) -> Result<u32, Error> {
        let mut io = PathIo::open_rw(&self.image).map_err(Error::from)?;
        if config.token.is_none() && config.mapping.is_some() {
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
        }
        if let Some(token) = &config.token {
            let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
            crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
            let current = crate::sds::file_descriptor_io(&mut io, path).map_err(Error::from)?;
            let sd =
                crate::security_descriptor::SecurityDescriptor::parse(&current).map_err(|e| {
                    Error::from(crate::error::Error::refused(format!(
                        "security descriptor does not parse: {e:?}"
                    )))
                })?;
            crate::descriptor_edit::authorize(&sd, edits, token).map_err(|e| {
                Error::from(crate::error::Error::refused(format!(
                    "security descriptor edit not authorized: {e:?}"
                )))
            })?;
            if let Some(mapping) = &config.mapping {
                crate::posix_mode::check_unix_permission_record_io(
                    &mut io,
                    rec,
                    mapping,
                    token,
                    crate::posix_mode::CLASS_WRITE,
                )?;
            }
        }
        let map_edit = |e: crate::descriptor_edit::VolumeEditError| match e {
            crate::descriptor_edit::VolumeEditError::Io(io) => Error::from(io),
            other => Error::from(crate::error::Error::refused(format!(
                "security descriptor edit refused: {other:?}"
            ))),
        };
        let planned = crate::descriptor_edit::plan_io(&mut io, path, edits).map_err(map_edit)?;
        crate::descriptor_edit::write_io(&mut io, path, &planned).map_err(map_edit)
    }

    /// The Linux owner, group and mode in the file's WSL attributes.
    pub fn unix_metadata(&self, path: &str) -> Result<UnixMetadata, Error> {
        write::read_unix_metadata(&self.image, path).map_err(Error::from)
    }

    /// Store the Linux owner, group and mode in the file's WSL attributes.
    pub fn set_unix_metadata(&self, path: &str, meta: &UnixMetadata) -> Result<(), Error> {
        self.set_unix_metadata_with(path, meta, &AccessConfig::default())
    }

    /// Store the Linux owner, group and mode in the file's WSL attributes
    /// with an optional authenticated caller token; see [`AccessConfig`].
    /// Without configuration this is [`set_unix_metadata`]. A token must
    /// satisfy the native DACL for `FILE_WRITE_EA`; with a mapping configured
    /// as well, an explicit `$LXMOD` must also grant its class the write bit.
    /// A refusal leaves the file's attributes and metadata unchanged.
    pub fn set_unix_metadata_with(
        &self,
        path: &str,
        meta: &UnixMetadata,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_data_write(
            path,
            config,
            crate::posix_mode::FILE_WRITE_EA,
            crate::posix_mode::CLASS_WRITE,
        )?;
        let before = write::read_unix_metadata(&self.image, path).map_err(Error::from)?;
        let ownership_changed = meta.uid.is_some_and(|uid| before.uid != Some(uid))
            || meta.gid.is_some_and(|gid| before.gid != Some(gid));
        write::set_unix_metadata(&self.image, path, meta).map_err(Error::from)?;
        if config.token.is_some() && ownership_changed {
            let current = write::read_unix_metadata(&self.image, path).map_err(Error::from)?;
            if let Some(mode) = current.mode {
                let stripped = crate::unix_metadata::strip_set_id(mode);
                if stripped != mode {
                    write::set_unix_metadata(
                        &self.image,
                        path,
                        &UnixMetadata {
                            uid: None,
                            gid: None,
                            mode: Some(stripped),
                        },
                    )
                    .map_err(Error::from)?;
                }
            }
        }
        Ok(())
    }

    pub fn write_reparse_point(&self, path: &str, tag: u32, data: &[u8]) -> Result<(), Error> {
        self.write_reparse_point_with(path, tag, data, &AccessConfig::default())
    }

    /// Write a reparse point on `path` with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is
    /// [`write_reparse_point`]. A token must satisfy the file's native DACL
    /// for `FILE_WRITE_DATA` or `FILE_WRITE_ATTRIBUTES`, either of which
    /// Windows' `FSCTL_SET_REPARSE_POINT` gate accepts; with a mapping
    /// configured as well, an explicit `$LXMOD` must also grant its class the
    /// write bit. A refusal leaves the file's previous reparse state
    /// unchanged.
    pub fn write_reparse_point_with(
        &self,
        path: &str,
        tag: u32,
        data: &[u8],
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_reparse_edit(path, config)?;
        write::write_reparse_point(&self.image, path, tag, data).map_err(Error::from)
    }

    pub fn remove_reparse_point(&self, path: &str) -> Result<(), Error> {
        self.remove_reparse_point_with(path, &AccessConfig::default())
    }

    /// Remove a reparse point from `path` with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is
    /// [`remove_reparse_point`]. A token must satisfy the file's native DACL
    /// for `FILE_WRITE_DATA` or `FILE_WRITE_ATTRIBUTES`, either of which
    /// Windows' `FSCTL_DELETE_REPARSE_POINT` gate accepts; with a mapping
    /// configured as well, an explicit `$LXMOD` must also grant its class the
    /// write bit. A refusal leaves the file's reparse point in place.
    pub fn remove_reparse_point_with(
        &self,
        path: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_reparse_edit(path, config)?;
        write::remove_reparse_point(&self.image, path).map_err(Error::from)
    }

    /// Enforce `config` on writing or removing `path`'s reparse point: a
    /// supplied token must be granted `FILE_WRITE_DATA` or
    /// `FILE_WRITE_ATTRIBUTES` by the file's native DACL, and with a mapping
    /// supplied as well the file's explicit `$LXMOD` must grant the caller's
    /// class the write bit. Without a token the default path enforces neither.
    fn authorize_reparse_edit(&self, path: &str, config: &AccessConfig) -> Result<(), Error> {
        if config.token.is_none() {
            if config.mapping.is_some() {
                let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
                let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
                crate::posix_mode::refuse_unsupported_policy_io(&mut io, rec)?;
            }
            return Ok(());
        }
        let token = config.token.as_ref().expect("token checked above");
        let mut io = PathIo::open_ro(&self.image).map_err(Error::from)?;
        let rec = read::resolve_path(&mut io, path).map_err(Error::from)?;
        if crate::posix_mode::check_access_record_io(
            &mut io,
            rec,
            token,
            crate::posix_mode::FILE_WRITE_DATA,
        )
        .is_err()
        {
            crate::posix_mode::check_access_record_io(
                &mut io,
                rec,
                token,
                crate::access_check::FILE_WRITE_ATTRIBUTES,
            )?;
        }
        if let Some(mapping) = &config.mapping {
            crate::posix_mode::check_unix_permission_record_io(
                &mut io,
                rec,
                mapping,
                token,
                crate::posix_mode::CLASS_WRITE,
            )?;
        }
        Ok(())
    }

    /// Read the file's 16-byte `$OBJECT_ID` (GUID). Returns `Ok(None)`
    /// if the file has no object ID.
    pub fn object_id(&self, path: &str) -> Result<Option<[u8; 16]>, Error> {
        write::read_object_id(&self.image, path).map_err(Error::from)
    }

    pub fn link(
        &self,
        existing_path: &str,
        new_parent: &str,
        new_basename: &str,
    ) -> Result<(), Error> {
        write::link(&self.image, existing_path, new_parent, new_basename).map_err(Error::from)
    }

    /// Add a hard link at `new_parent/new_basename` to `existing_path` with an
    /// optional authenticated caller token; see [`AccessConfig`]. Without
    /// configuration this is [`link`]. A token must satisfy the target parent
    /// directory's native DACL for `FILE_ADD_FILE`; with a mapping configured
    /// as well, an explicit `$LXMOD` on the target parent directory must also
    /// grant its class write and execute.
    pub fn link_with(
        &self,
        existing_path: &str,
        new_parent: &str,
        new_basename: &str,
        config: &AccessConfig,
    ) -> Result<(), Error> {
        self.authorize_create(new_parent, config, crate::posix_mode::FILE_ADD_FILE)?;
        write::link(&self.image, existing_path, new_parent, new_basename).map_err(Error::from)
    }

    pub fn create_symlink(
        &self,
        parent: &str,
        basename: &str,
        target: &str,
        relative: bool,
    ) -> Result<u64, Error> {
        write::create_symlink(&self.image, parent, basename, target, relative).map_err(Error::from)
    }

    /// Create a WSL special file (FIFO, socket, character or block device)
    /// in `parent`. Without configuration this is authoritative over nothing:
    /// the caller's supplied identity and mode are stored; see
    /// [`create_special_with`].
    pub fn create_special(
        &self,
        parent: &str,
        basename: &str,
        kind: crate::unix_metadata::SpecialKind,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<u64, Error> {
        write::create_special(&self.image, parent, basename, kind, major, minor, mode)
            .map_err(Error::from)
    }

    /// Create a WSL special file in `parent` with an optional authenticated
    /// caller token; see [`AccessConfig`]. Without configuration this is
    /// [`create_special`]. A token must satisfy the parent directory's native
    /// DACL for `FILE_ADD_FILE`; with a mapping configured as well, an
    /// explicit `$LXMOD` on the parent directory must also grant its class
    /// write and execute.
    pub fn create_special_with(
        &self,
        parent: &str,
        basename: &str,
        kind: crate::unix_metadata::SpecialKind,
        major: u32,
        minor: u32,
        mode: u32,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_create(parent, config, crate::posix_mode::FILE_ADD_FILE)?;
        let rec = write::create_special(&self.image, parent, basename, kind, major, minor, mode)
            .map_err(Error::from)?;
        self.inherit_setgid_after_configured_create(parent, basename, config, false)?;
        Ok(rec)
    }

    /// Create a symbolic link in `parent` with an optional authenticated caller
    /// token; see [`AccessConfig`]. Without configuration this is
    /// [`create_symlink`]. A token must satisfy the parent directory's native
    /// DACL for `FILE_ADD_FILE`; with a mapping configured as well, an
    /// explicit `$LXMOD` on the parent directory must also grant its class
    /// write and execute.
    pub fn create_symlink_with(
        &self,
        parent: &str,
        basename: &str,
        target: &str,
        relative: bool,
        config: &AccessConfig,
    ) -> Result<u64, Error> {
        self.authorize_create(parent, config, crate::posix_mode::FILE_ADD_FILE)?;
        let rec = write::create_symlink(&self.image, parent, basename, target, relative)
            .map_err(Error::from)?;
        self.inherit_setgid_after_configured_create(parent, basename, config, false)?;
        Ok(rec)
    }
}

/// Refuse an unevaluated Linux policy attribute on a record when an operation
/// was configured with only a UID/GID mapping, so a configured operation never
/// reports the default decision as effective. With a token the access check
/// already performs the same refusal, and the default path is unchanged.
fn refuse_mapping_only_policy_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    config: &AccessConfig,
) -> Result<(), Error> {
    if config.token.is_none() && config.mapping.is_some() {
        crate::posix_mode::refuse_unsupported_policy_io(io, record_number)?;
    }
    Ok(())
}

/// The parent directory of a POSIX path, as NTFS paths are spelled here.
fn parent_path_of(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

/// The path of `basename` inside `parent`, as NTFS paths are spelled here.
fn child_path_of(parent: &str, basename: &str) -> String {
    let p = parent.trim_end_matches('/');
    if p.is_empty() {
        format!("/{basename}")
    } else {
        format!("{p}/{basename}")
    }
}

/// Split an NTFS FILETIME (100-ns since 1601) into (Unix seconds, nanoseconds).
fn nt_parts(nt: u64) -> (i64, u32) {
    (read::nt_to_unix(nt), ((nt % 10_000_000) * 100) as u32)
}
