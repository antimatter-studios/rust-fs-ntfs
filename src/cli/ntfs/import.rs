//! Single-file import over core 0.3.14's bounded writer destination.
//!
//! The file is written into a staging name beside the destination, in the
//! shared pump's fixed chunks at increasing offsets, synced, optionally read
//! back through a fresh open, and only then renamed to its final name. The
//! driver's rename refuses a name already there, so `--replace` is refused
//! with exit 3 rather than deleting the old file first. The staging name is
//! one per destination, so what an import killed before its rename leaves
//! is removed by the next import of the same PATH (#1078).
//!
//! `--preserve=times` writes the source's modification and access times
//! into the staged file's `$STANDARD_INFORMATION` before the rename, so
//! PATH appears with them. `links`, `sparse` and `xattrs` are refused by
//! name before the image is opened for writing (#1461): a single-file
//! import has no tree to keep links in, writes every byte it reads, and
//! does not yet carry host extended attributes into EAs or named streams.
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core::cli::{transfer, CliError, Json, Outcome};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::error::Kind;
use fs_ntfs::read;
use sha2::{Digest, Sha256};

use super::device::{self, Device};
use super::fs::{ntfs_error, prepared, split_path};

fn error(e: impl std::fmt::Display) -> CliError {
    CliError::failed(e.to_string())
}

struct LocalSource {
    file: File,
    size: u64,
    temporary: Option<PathBuf>,
}

/// 100-ns intervals between 1601-01-01 and 1970-01-01.
const NT_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

/// A host time as an NTFS time. Times before 1970 are not representable
/// through `SystemTime` arithmetic here and are refused, not clamped.
fn nt_time(t: SystemTime) -> Result<u64, CliError> {
    let since = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("--preserve=times: the source has a time before 1970"))?;
    since
        .as_secs()
        .checked_mul(10_000_000)
        .and_then(|n| n.checked_add(u64::from(since.subsec_nanos()) / 100))
        .and_then(|n| n.checked_add(NT_EPOCH_OFFSET))
        .ok_or_else(|| error("--preserve=times: the source's time is past NTFS's range"))
}

/// The source's modification and access times, as the staged file gets
/// them. Creation and MFT-change times stay this import's own.
fn source_times(file: &File) -> Result<fs_ntfs::write::FileTimes, CliError> {
    let meta = file.metadata().map_err(error)?;
    Ok(fs_ntfs::write::FileTimes {
        creation: None,
        modification: Some(nt_time(meta.modified().map_err(error)?)?),
        mft_record_modification: None,
        access: Some(nt_time(meta.accessed().map_err(error)?)?),
    })
}

impl LocalSource {
    fn open(path: &OsStr) -> Result<Self, CliError> {
        if !std::fs::symlink_metadata(path).map_err(error)?.is_file() {
            return Err(error(
                "import source must be a regular file; symlinks are not followed",
            ));
        }
        let file = File::open(path).map_err(error)?;
        let size = file.metadata().map_err(error)?.len();
        Ok(Self {
            file,
            size,
            temporary: None,
        })
    }

    fn stdin(target: &OsStr) -> Result<Self, CliError> {
        // The released shared pump requires a known length. Spool to disk,
        // retaining bounded memory, and remove the private file on every return.
        // Beside the target, whose disk has room for an image, where a system
        // temporary directory may be a small tmpfs.
        let beside = match std::path::Path::new(target).parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => std::path::Path::new("."),
        };
        for n in 0..1000 {
            let path = beside.join(format!(".ntfs-import-{}-{n}.partial", std::process::id()));
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = match options.open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(error(e)),
            };
            let mut source = Self {
                file,
                size: 0,
                temporary: Some(path),
            };
            source.size =
                std::io::copy(&mut std::io::stdin().lock(), &mut source.file).map_err(error)?;
            source.file.seek(SeekFrom::Start(0)).map_err(error)?;
            return Ok(source);
        }
        Err(error("no free stdin spool name"))
    }
}

impl Drop for LocalSource {
    fn drop(&mut self) {
        if let Some(path) = &self.temporary {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl transfer::FileSource for LocalSource {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, CliError> {
        self.file.seek(SeekFrom::Start(offset)).map_err(error)?;
        self.file.read(buf).map_err(error)
    }
}

/// A staged file with a recognisable name in the destination's directory.
/// Persistence syncs and closes the writable open before verification or
/// publication.
struct Stage {
    target: OsString,
    offset: u64,
    staged: String,
    destination: String,
    dev: Option<Device>,
    written: u64,
    published: bool,
}

impl Stage {
    fn create(target: &OsStr, offset: u64, path: &str, replace: bool) -> Result<Self, CliError> {
        if path.ends_with('/') {
            return Err(error(
                "import PATH must name a file, without a trailing slash",
            ));
        }
        let (parent, destination) = split_path(path)?;
        let units = destination.encode_utf16().count();
        if units > 255 {
            return Err(error(format!(
                "{path}: the name is {units} UTF-16 units, too long: NTFS allows 255"
            )));
        }
        let target = target.to_os_string();
        let (mut dev, _) = device::mount(&target, offset, false)?;
        let dir = read::resolve_path(&mut dev, &parent).map_err(|e| ntfs_error(&parent, e))?;
        if !read::read_stat(&mut dev, dir)
            .map_err(|e| ntfs_error(&parent, e))?
            .is_dir
        {
            return Err(error(format!("{parent}: not a directory")));
        }
        match read::resolve_path(&mut dev, path) {
            Ok(_) if replace => {
                return Err(CliError::not_implemented(format!(
                    "{path}: --replace needs a rename that replaces the old name in one \
                     step; this driver's rename refuses a name already there"
                )))
            }
            Ok(_) => return Err(error(format!("{path}: destination exists"))),
            Err(e) if e.kind() == Kind::NotFound => {}
            Err(e) => return Err(ntfs_error(path, e)),
        }
        let join = |name: &str| {
            if parent == "/" {
                format!("/{name}")
            } else {
                format!("{parent}/{name}")
            }
        };
        // One staging name per destination name: an import killed after the
        // staged sync and before the rename leaves a file there, which the
        // next import of the same PATH finds and removes before staging
        // again (#1078). A name tied to a process id would never be found.
        let digest = Sha256::digest(destination.as_bytes());
        let name = format!(
            ".dj-import-{}.partial",
            digest[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let staged = join(&name);
        let leftover = match read::resolve_path(&mut dev, &staged) {
            Ok(record) => {
                if read::read_stat(&mut dev, record)
                    .map_err(|e| ntfs_error(&staged, e))?
                    .is_dir
                {
                    return Err(error(format!(
                        "{staged}: a directory holds this import's staging name"
                    )));
                }
                true
            }
            Err(e) if e.kind() == Kind::NotFound => false,
            Err(e) => return Err(ntfs_error(path, e)),
        };
        drop(dev);
        let (mut dev, _) = device::mount(&target, offset, true)?;
        if leftover {
            prepared(&mut dev, &staged, |dev| {
                fs_ntfs::write::unlink_io(dev, &staged)
            })?;
        }
        prepared(&mut dev, path, |dev| {
            fs_ntfs::write::create_file_io(dev, &parent, &name)
        })?;
        Ok(Self {
            target,
            offset,
            staged,
            destination: destination.to_string(),
            dev: Some(dev),
            written: 0,
            published: false,
        })
    }

    fn copy(
        &mut self,
        source: &mut dyn transfer::FileSource,
    ) -> Result<transfer::Copied, CliError> {
        let copied = transfer::export_file(source, transfer::Destination::Writer(self))?;
        self.persist()?;
        Ok(copied)
    }

    /// Sync the staged file and retire the writable open before any
    /// read-back or publication.
    fn persist(&mut self) -> Result<(), CliError> {
        let mut dev = self.dev.take().expect("live staging open");
        BlockIo::sync(&mut dev).map_err(|e| ntfs_error(&self.staged, e.into()))
    }

    fn verify(&self, copied: &transfer::Copied) -> Result<(), CliError> {
        let (mut dev, _) = device::mount(&self.target, self.offset, false)?;
        let record =
            read::resolve_path(&mut dev, &self.staged).map_err(|e| ntfs_error(&self.staged, e))?;
        let size = read::read_stat(&mut dev, record)
            .map_err(|e| ntfs_error(&self.staged, e))?
            .size;
        let mut source = StagedSource {
            dev: &mut dev,
            record,
            size,
            path: &self.staged,
        };
        let readback = transfer::export_file(
            &mut source,
            transfer::Destination::Writer(&mut std::io::sink()),
        )?;
        if readback.bytes != copied.bytes || readback.sha256 != copied.sha256 {
            return Err(error("staged import verification failed"));
        }
        Ok(())
    }

    fn set_times(&self, times: fs_ntfs::write::FileTimes) -> Result<(), CliError> {
        let (mut dev, _) = device::mount(&self.target, self.offset, true)?;
        prepared(&mut dev, &self.staged, |dev| {
            fs_ntfs::write::set_times_io(dev, &self.staged, times)
        })?;
        BlockIo::sync(&mut dev).map_err(|e| ntfs_error(&self.staged, e.into()))
    }

    fn publish(&mut self) -> Result<(), CliError> {
        let (mut dev, _) = device::mount(&self.target, self.offset, true)?;
        // Same-directory rename of a name that does not exist yet: the
        // staged file's $FILE_NAME and its directory index entry are
        // rewritten together, so the final name appears complete or not at all.
        prepared(&mut dev, &self.staged, |dev| {
            fs_ntfs::write::rename_io(dev, &self.staged, &self.destination)
        })?;
        self.published = true;
        BlockIo::sync(&mut dev)
            .map_err(|e| error(format!("import published, but syncing failed: {e}")))
    }

    fn abort(&mut self) -> Result<(), CliError> {
        self.dev.take(); // retire an open after any write failure
        let (mut dev, _) = device::mount(&self.target, self.offset, true)?;
        match prepared(
            &mut dev,
            &self.staged,
            |dev| match fs_ntfs::write::unlink_io(dev, &self.staged) {
                Err(e) if e.kind() == Kind::NotFound => Ok(()),
                other => other,
            },
        ) {
            Ok(()) => {}
            Err(e) => return Err(e),
        }
        BlockIo::sync(&mut dev).map_err(|e| ntfs_error(&self.staged, e.into()))?;
        self.published = true; // cleanup is complete
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.published {
            let _ = self.abort();
        }
    }
}

impl Write for Stage {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let dev = self.dev.as_mut().expect("live staging open");
        fs_ntfs::write::write_at_io(dev, &self.staged, self.written, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let dev = self.dev.as_mut().expect("live staging open");
        BlockIo::sync(dev).map_err(|e| std::io::Error::other(e.to_string()))
    }
}

struct StagedSource<'a> {
    dev: &'a mut Device,
    record: u64,
    size: u64,
    path: &'a str,
}

impl transfer::FileSource for StagedSource<'_> {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, CliError> {
        let bytes = read::read_attribute_range(
            self.dev,
            self.record,
            AttrType::Data,
            None,
            offset,
            buf.len(),
        )
        .map_err(|e| ntfs_error(self.path, e))?;
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

/// Refuse each requested preservation a single-file import cannot keep,
/// by name, and say whether times are to be kept.
fn preserve_times(preserve: &[String], stdin: bool) -> Result<bool, CliError> {
    let mut times = false;
    for what in preserve {
        match what.as_str() {
            "times" => times = true,
            "links" => {
                return Err(CliError::not_implemented(
                    "import --preserve=links: a single-file import has no tree to keep links in",
                ))
            }
            "sparse" => {
                return Err(CliError::not_implemented(
                    "import --preserve=sparse: import writes every byte, holes included",
                ))
            }
            "xattrs" => {
                return Err(CliError::not_implemented(
                    "import --preserve=xattrs: host extended attributes are not yet \
                     carried into EAs or named streams",
                ))
            }
            other => return Err(CliError::usage(format!("--preserve={other}: unknown"))),
        }
    }
    if times && stdin {
        return Err(CliError::usage(
            "--preserve=times needs a file SRC: stdin has no times to keep",
        ));
    }
    Ok(times)
}

/// What `import` was asked to do besides SRC and PATH.
pub(super) struct Options {
    pub(super) replace: bool,
    pub(super) verify: bool,
    pub(super) preserve: Vec<String>,
    /// `--recursive`, with its `--max-depth`.
    pub(super) recursive: Option<usize>,
}

pub(super) fn run(
    target: &OsString,
    offset: u64,
    path: &str,
    src: &OsString,
    options: Options,
) -> Result<Outcome, CliError> {
    let Options {
        replace,
        verify,
        preserve,
        recursive,
    } = options;
    let keep_times = preserve_times(&preserve, src == "-")?;
    if let Some(max_depth) = recursive {
        return run_tree(
            target, offset, path, src, replace, verify, max_depth, keep_times,
        );
    }
    let mut source = if src == "-" {
        None
    } else {
        Some(LocalSource::open(src)?)
    };
    if source.is_some() {
        // The shared check: the same inode, the same device node, or on
        // Windows the same file by handle, before anything is staged.
        transfer::refuse_image_alias(Path::new(target), Path::new(src))?;
    }
    let times = match &source {
        Some(source) if keep_times => Some(source_times(&source.file)?),
        _ => None,
    };
    let mut stage = Stage::create(target, offset, path, replace)?;
    let result: Result<Outcome, CliError> = (|| {
        if source.is_none() {
            source = Some(LocalSource::stdin(target)?);
        }
        let copied = stage.copy(source.as_mut().expect("opened source"))?;
        if verify {
            stage.verify(&copied)?;
        }
        if let Some(times) = times {
            stage.set_times(times)?;
        }
        // A test kills the import here, after the staged file's sync and
        // before its rename, with no destructor run, as a SIGKILL or a
        // power cut would (#1078).
        #[cfg(feature = "harness")]
        if std::env::var_os("FS_NTFS_IMPORT_KILL_BEFORE_PUBLISH").is_some() {
            std::process::abort();
        }
        stage.publish()?;
        let text = format!(
            "imported {} bytes to {path} (sha256 {})",
            copied.bytes,
            copied.sha256_hex()
        );
        Ok(Outcome::report(Json::object([
            ("path", Json::from(path)),
            ("bytes", Json::from(copied.bytes)),
            ("sha256", Json::from(copied.sha256_hex())),
            ("replaced", Json::from(false)),
            ("verified", Json::from(verify)),
            (
                "preserved",
                Json::Arr(if keep_times {
                    vec![Json::from("times")]
                } else {
                    Vec::new()
                }),
            ),
        ]))
        .with_text(text))
    })();
    if result.is_err() && !stage.published {
        if let Err(cleanup) = stage.abort() {
            return Err(error(format!(
                "{}; cleanup failed: {}; staging name {} remains",
                result.expect_err("failed import").message,
                cleanup.message,
                stage.staged
            )));
        }
    }
    result
}

/// The volume as rust-fs-core's import sink, for `import --recursive`
/// (#1460). Each file goes through the same [`Stage`] as a single-file
/// import: a staging name beside the destination, bounded writes, a sync,
/// and a same-directory rename that makes the name appear complete or not
/// at all. The tree walk, the per-item report and the depth bound are
/// core's; a failed item leaves its siblings running and no partial file
/// visible.
pub(super) struct Sink {
    image: PathBuf,
    target: OsString,
    offset: u64,
    stage: Option<Stage>,
}

impl Sink {
    pub(super) fn new(target: &OsStr, offset: u64) -> Self {
        Self {
            image: PathBuf::from(target),
            target: target.to_os_string(),
            offset,
            stage: None,
        }
    }

    fn utf8(path: &Path) -> Result<&str, CliError> {
        path.to_str().ok_or_else(|| {
            CliError::refused(format!(
                "{}: NTFS names are UTF-16; this path is not UTF-8",
                path.display()
            ))
        })
    }

    fn staged(&mut self) -> Result<&mut Stage, CliError> {
        self.stage
            .as_mut()
            .ok_or_else(|| error("no staged file: stage was not called"))
    }
}

/// Characters a Win32 name may not hold (#1460); NTFS's POSIX namespace
/// allows some of them, but Windows could neither open nor delete the file.
const RESERVED: &[char] = &['"', '*', '/', ':', '<', '>', '?', '\\', '|'];

impl transfer::FileSink for Sink {
    fn image_path(&self) -> Option<&Path> {
        Some(&self.image)
    }

    fn stage(&mut self, path: &Path, replace: bool) -> Result<(), CliError> {
        let name = Self::utf8(path)?.to_owned();
        self.stage = Some(Stage::create(&self.target, self.offset, &name, replace)?);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), CliError> {
        let stage = self.staged()?;
        if offset != stage.written {
            return Err(error(format!(
                "{}: a write at {offset} after {} bytes; this sink writes in order",
                stage.staged, stage.written
            )));
        }
        stage.write_all(bytes).map_err(error)
    }

    fn persist(&mut self) -> Result<(), CliError> {
        self.staged()?.persist()
    }

    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<usize, CliError> {
        let stage = self.staged()?;
        let (mut dev, _) = device::mount(&stage.target, stage.offset, false)?;
        let record = read::resolve_path(&mut dev, &stage.staged)
            .map_err(|e| ntfs_error(&stage.staged, e))?;
        let read =
            read::read_attribute_range(&mut dev, record, AttrType::Data, None, offset, bytes.len())
                .map_err(|e| ntfs_error(&stage.staged, e))?;
        bytes[..read.len()].copy_from_slice(&read);
        Ok(read.len())
    }

    fn publish(&mut self, _replace: bool) -> Result<bool, CliError> {
        let mut stage = self
            .stage
            .take()
            .ok_or_else(|| error("no staged file to publish"))?;
        stage.publish()?;
        Ok(false)
    }

    fn abort(&mut self) -> Result<(), CliError> {
        match self.stage.take() {
            Some(mut stage) if !stage.published => stage.abort(),
            _ => Ok(()),
        }
    }
}

impl transfer::TreeSink for Sink {
    fn format_name(&self) -> &str {
        "NTFS"
    }

    fn validate_name(&mut self, parent: &Path, name: &OsStr) -> Result<OsString, CliError> {
        let parent = Self::utf8(parent)?.to_owned();
        let name = name.to_str().ok_or_else(|| {
            CliError::refused(format!(
                "{}: NTFS names are UTF-16; this name is not UTF-8",
                name.to_string_lossy()
            ))
        })?;
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.is_empty() || units.len() > 255 {
            return Err(CliError::refused(format!(
                "{name}: the name is {} UTF-16 units; NTFS allows 1 to 255",
                units.len()
            )));
        }
        if let Some(c) = name
            .chars()
            .find(|c| RESERVED.contains(c) || (*c as u32) < 0x20)
        {
            return Err(CliError::refused(format!(
                "{name}: {c:?} is not allowed in a Windows name"
            )));
        }
        let (mut dev, _) = device::mount(&self.target, self.offset, false)?;
        let upcase =
            fs_ntfs::upcase::UpcaseTable::load_io(&mut dev).map_err(|e| ntfs_error(&parent, e))?;
        let key: Vec<u16> = units.iter().map(|&u| upcase.upcase(u)).collect();
        // A directory not created yet (its parent is being imported in this
        // run and was refused) has no entries to collide with.
        if let Ok(dir) = read::resolve_path(&mut dev, &parent) {
            let entries =
                read::read_dir_entries(&mut dev, dir).map_err(|e| ntfs_error(&parent, e))?;
            for entry in entries {
                let stored: Vec<u16> = entry.name.encode_utf16().collect();
                if entry.name != name
                    && upcase.cmp_names(&stored, &units) == std::cmp::Ordering::Equal
                {
                    return Err(CliError::refused(format!(
                        "{name}: {parent} already holds {} -- the same name to NTFS, spelled differently",
                        entry.name
                    )));
                }
            }
        }
        Ok(OsString::from(String::from_utf16_lossy(&key)))
    }

    fn create_dir(&mut self, path: &Path) -> Result<bool, CliError> {
        let path = Self::utf8(path)?.to_owned();
        let (mut dev, _) = device::mount(&self.target, self.offset, false)?;
        match read::resolve_path(&mut dev, &path) {
            Ok(record) => {
                let is_dir = read::read_stat(&mut dev, record)
                    .map_err(|e| ntfs_error(&path, e))?
                    .is_dir;
                let reparse = read::read_attribute_value_if_present(
                    &mut dev,
                    record,
                    AttrType::ReparsePoint,
                    None,
                )
                .map_err(|e| ntfs_error(&path, e))?
                .is_some();
                if !is_dir || reparse {
                    return Err(CliError::refused(format!(
                        "{path}: exists and is not a plain directory; nothing is replaced"
                    )));
                }
                return Ok(true);
            }
            Err(e) if e.kind() == Kind::NotFound => {}
            Err(e) => return Err(ntfs_error(&path, e)),
        }
        drop(dev);
        let (parent, base) = split_path(&path)?;
        let (mut dev, _) = device::mount(&self.target, self.offset, true)?;
        prepared(&mut dev, &path, |dev| {
            fs_ntfs::write::mkdir_io(dev, &parent, base)
        })?;
        BlockIo::sync(&mut dev).map_err(|e| ntfs_error(&path, e.into()))?;
        Ok(false)
    }

    fn set_times(
        &mut self,
        path: &Path,
        accessed: Option<SystemTime>,
        modified: Option<SystemTime>,
    ) -> Result<(), CliError> {
        let path = Self::utf8(path)?.to_owned();
        let times = fs_ntfs::write::FileTimes {
            creation: None,
            modification: modified.map(nt_time).transpose()?,
            mft_record_modification: None,
            access: accessed.map(nt_time).transpose()?,
        };
        let (mut dev, _) = device::mount(&self.target, self.offset, true)?;
        prepared(&mut dev, &path, |dev| {
            fs_ntfs::write::set_times_io(dev, &path, times)
        })?;
        BlockIo::sync(&mut dev).map_err(|e| ntfs_error(&path, e.into()))
    }
}

/// `import --recursive`: a local file or tree through the shared tree
/// import. Every requested preservation the sink cannot keep is refused
/// before this is reached; `--verify` is refused, because the shared tree
/// import offers read-back only with a manifest.
#[allow(clippy::too_many_arguments)] // run's options, unpacked once
fn run_tree(
    target: &OsString,
    offset: u64,
    path: &str,
    src: &OsString,
    replace: bool,
    verify: bool,
    max_depth: usize,
    keep_times: bool,
) -> Result<Outcome, CliError> {
    if verify {
        return Err(CliError::not_implemented(
            "import --recursive --verify: the shared tree import reads staged files back only with a manifest",
        ));
    }
    if src == "-" {
        return Err(CliError::usage(
            "import --recursive needs a local SRC, not stdin",
        ));
    }
    let request = transfer::ImportRequest {
        input: transfer::Input::File(PathBuf::from(src)),
        path: PathBuf::from(path),
        replace,
    };
    let options = transfer::ImportTreeOptions {
        recursive: true,
        max_depth,
        preserve_links: false,
        preserve_times: keep_times,
    };
    transfer::import_tree(&request, Some(&mut Sink::new(target, offset)), options)
}
