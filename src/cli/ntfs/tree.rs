//! `fs.ntfs export --recursive`: the volume as rust-fs-core's
//! [`transfer::TreeSource`], so a tree is copied out through the shared
//! bounded tree transfer (#1460, #1402 PLATFORM-01).
//!
//! The walk, the staging, the per-item report and the bounds are core's.
//! What is NTFS's is here: a path resolves to an MFT record, which is the
//! entry's identity (so hard links share it), a directory lists what a host
//! lists (no metafiles, no DOS 8.3 shadow names), a reparse point is
//! `Other` and is never followed, and file bytes are read a window at a time
//! -- a compressed stream one compression unit at a time. An encrypted
//! stream is refused by name before its first byte is read.
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs_core::cli::{transfer, CliError};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::read;

use super::device::Device;
use super::fs::{ntfs_error, read_error, refuse_encrypted};

/// 100-ns intervals between 1601-01-01 and 1970-01-01.
const NT_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

/// An NTFS time as a host time; zero and times before 1970 are not given.
fn system_time(nt: u64) -> Option<SystemTime> {
    let since = nt.checked_sub(NT_EPOCH_OFFSET)?;
    Some(UNIX_EPOCH + Duration::new(since / 10_000_000, (since % 10_000_000) as u32 * 100))
}

pub(super) struct TreeExport<'a> {
    pub(super) dev: &'a mut Device,
    pub(super) image: &'a Path,
    /// The file the last read resolved, and whose encryption check passed,
    /// so a file is resolved and checked once, not once per chunk.
    last: Option<(std::path::PathBuf, u64)>,
}

impl<'a> TreeExport<'a> {
    pub(super) fn new(dev: &'a mut Device, image: &'a Path) -> Self {
        Self {
            dev,
            image,
            last: None,
        }
    }

    fn name(path: &Path) -> Result<&str, CliError> {
        path.to_str()
            .ok_or_else(|| CliError::usage("PATH must be UTF-8 to name an NTFS file"))
    }

    fn resolve(&mut self, path: &Path) -> Result<u64, CliError> {
        let name = Self::name(path)?;
        read::resolve_path(self.dev, name).map_err(|e| read_error(name, e))
    }

    fn metadata_for(
        &mut self,
        record: u64,
        path: &str,
    ) -> Result<transfer::TreeMetadata, CliError> {
        let st = read::read_stat(self.dev, record).map_err(|e| ntfs_error(path, e))?;
        let reparse =
            read::read_attribute_value_if_present(self.dev, record, AttrType::ReparsePoint, None)
                .map_err(|e| ntfs_error(path, e))?
                .is_some();
        let kind = if reparse {
            // A symlink, a junction or another tag: never followed, and the
            // shared transfer reports it as an unsupported item.
            transfer::TreeKind::Other
        } else if st.is_dir {
            transfer::TreeKind::Directory
        } else {
            transfer::TreeKind::File
        };
        Ok(transfer::TreeMetadata {
            kind,
            size: if kind == transfer::TreeKind::File {
                st.size
            } else {
                0
            },
            inode: record,
            accessed: system_time(st.accessed_nt),
            modified: system_time(st.modified_nt),
        })
    }
}

impl transfer::TreeSource for TreeExport<'_> {
    fn image_path(&self) -> Option<&Path> {
        Some(self.image)
    }

    fn metadata(&mut self, path: &Path) -> Result<transfer::TreeMetadata, CliError> {
        let record = self.resolve(path)?;
        let name = Self::name(path)?.to_owned();
        self.metadata_for(record, &name)
    }

    fn read_dir(&mut self, path: &Path) -> Result<Vec<transfer::TreeEntry>, CliError> {
        let dir = self.resolve(path)?;
        let name = Self::name(path)?.to_owned();
        let mut children =
            read::read_dir_entries(self.dev, dir).map_err(|e| ntfs_error(&name, e))?;
        children.retain(|e| e.name != "." && e.name != ".." && read::listed_to_hosts(e));
        children.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        children
            .into_iter()
            .map(|child| {
                let child_path = format!("{}/{}", name.trim_end_matches('/'), child.name);
                Ok(transfer::TreeEntry {
                    metadata: self.metadata_for(child.record_number, &child_path)?,
                    name: child.name.into(),
                })
            })
            .collect()
    }

    fn read_file_at(
        &mut self,
        path: &Path,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, CliError> {
        let name = Self::name(path)?.to_owned();
        let record = match &self.last {
            Some((last, record)) if last == path => *record,
            _ => {
                let record = self.resolve(path)?;
                refuse_encrypted(self.dev, record, &name)?;
                self.last = Some((path.to_path_buf(), record));
                record
            }
        };
        let bytes =
            read::read_attribute_range(self.dev, record, AttrType::Data, None, offset, buf.len())
                .map_err(|e| ntfs_error(&name, e))?;
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}
