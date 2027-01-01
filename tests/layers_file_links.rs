//! Links through rust-fs-core's `FileAPI` (#1685).
//!
//! NTFS stores a symlink or a junction (a mount point) as a `$REPARSE_POINT`
//! record. The file layer reports those records as `NodeKind::Symlink`, reads
//! the target through `read_link`, keeps ordinary files and directories as
//! they are, and treats every other reparse tag as `NodeKind::Special` rather
//! than a symlink.

use crate::common::ScratchVolume;
use fs_core::layers::{ApiError, FileAPI, NodeKind, OpenVolume};
use fs_ntfs::layers::{LayerError, NtfsVolume};
use fs_ntfs::record_build::reparse_tag;
use fs_ntfs::write;

const SIZE: u64 = 16 * 1024 * 1024;
const RECORD: u32 = 1024;
const CLUSTER: u32 = 4096;

fn fresh(tag: &str) -> ScratchVolume {
    let mut volume = ScratchVolume::new(tag, SIZE);
    fs_ntfs::mkfs::format_filesystem(&mut volume, SIZE, CLUSTER, RECORD, Some("LINKS"), Some(7))
        .unwrap();
    volume
}

/// The tag-specific `MountPointReparseBuffer` payload (MS-FSCC 2.1.2.5):
/// a substitute name `\??\C:\Target` and no print name, so a junction reads
/// back through its substitute name as Windows' own `\??\`-stripped path.
fn mount_point_reparse_data(substitute: &str) -> Vec<u8> {
    let units: Vec<u16> = substitute.encode_utf16().collect();
    let length = (units.len() * 2) as u16;
    let mut data = vec![0u8; 8 + length as usize];
    data[0..2].copy_from_slice(&0u16.to_le_bytes());
    data[2..4].copy_from_slice(&length.to_le_bytes());
    data[4..6].copy_from_slice(&length.to_le_bytes());
    data[6..8].copy_from_slice(&0u16.to_le_bytes());
    for (index, unit) in units.iter().enumerate() {
        let at = 8 + index * 2;
        data[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
    data
}

fn entry_kind(volume: &NtfsVolume<ScratchVolume>, path: &str) -> NodeKind {
    let parent = match path.rfind('/') {
        Some(0) => "/",
        Some(at) => &path[..at],
        None => "/",
    };
    let name = path.rsplit('/').next().unwrap();
    let directory = volume.lookup(parent).unwrap();
    let entries = volume.read_dir(&directory).unwrap();
    let entry = entries
        .into_iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("{path} is not listed in {parent}"));
    assert_eq!(entry.bytes, name.as_bytes());
    entry.kind
}

#[test]
fn symlinks_are_classified_and_read_back_through_fileapi() {
    let mut image = fresh("layers_file_links_symlinks");
    {
        let io = &mut image;
        write::mkdir_io(io, "/", "docs").unwrap();
        write::create_file_io(io, "/docs", "plain.txt").unwrap();
        write::write_file_contents_io(io, "/docs/plain.txt", b"plain").unwrap();
        write::create_symlink_io(io, "/docs", "abs", r"C:\Windows\System32", false).unwrap();
        write::create_symlink_io(io, "/docs", "rel", r"..\plain.txt", true).unwrap();
    }
    let volume = NtfsVolume::open(image).unwrap();

    let docs = volume.lookup("/docs").unwrap();
    assert_eq!(volume.metadata(&docs).unwrap().kind, NodeKind::Directory);
    assert_eq!(entry_kind(&volume, "/docs"), NodeKind::Directory);

    let plain = volume.lookup("/docs/plain.txt").unwrap();
    assert_eq!(volume.metadata(&plain).unwrap().kind, NodeKind::File);
    assert_eq!(entry_kind(&volume, "/docs/plain.txt"), NodeKind::File);
    let refused = volume.read_link(&plain).unwrap_err();
    assert!(
        matches!(&refused, LayerError::Api(ApiError::Unsupported(_))),
        "an ordinary file is not a link: {refused}"
    );

    let absolute = volume.lookup("/docs/abs").unwrap();
    assert_eq!(volume.metadata(&absolute).unwrap().kind, NodeKind::Symlink);
    assert_eq!(entry_kind(&volume, "/docs/abs"), NodeKind::Symlink);
    assert_eq!(
        volume.read_link(&absolute).unwrap(),
        br"C:\Windows\System32"
    );

    let relative = volume.lookup("/docs/rel").unwrap();
    assert_eq!(volume.metadata(&relative).unwrap().kind, NodeKind::Symlink);
    assert_eq!(entry_kind(&volume, "/docs/rel"), NodeKind::Symlink);
    assert_eq!(volume.read_link(&relative).unwrap(), b"../plain.txt");
}

#[test]
fn a_mount_point_is_classified_and_reads_back_its_target() {
    let mut image = fresh("layers_file_links_mount_point");
    {
        let io = &mut image;
        write::mkdir_io(io, "/", "junc").unwrap();
        write::write_reparse_point_io(
            io,
            "/junc",
            reparse_tag::MOUNT_POINT,
            &mount_point_reparse_data(r"\??\C:\Target"),
        )
        .unwrap();
    }
    let volume = NtfsVolume::open(image).unwrap();
    let junction = volume.lookup("/junc").unwrap();
    assert_eq!(volume.metadata(&junction).unwrap().kind, NodeKind::Symlink);
    assert_eq!(entry_kind(&volume, "/junc"), NodeKind::Symlink);
    assert_eq!(volume.read_link(&junction).unwrap(), br"C:\Target");
}

#[test]
fn another_reparse_tag_is_special_and_not_a_symlink() {
    let mut image = fresh("layers_file_links_other");
    {
        let io = &mut image;
        write::create_file_io(io, "/", "other.txt").unwrap();
        write::write_reparse_point_io(
            io,
            "/other.txt",
            reparse_tag::LX_SYMLINK,
            b"\x08\x00\x00\x00dummy lxsymlink payload",
        )
        .unwrap();
    }
    let volume = NtfsVolume::open(image).unwrap();
    let other = volume.lookup("/other.txt").unwrap();
    assert_eq!(volume.metadata(&other).unwrap().kind, NodeKind::Special);
    assert_eq!(entry_kind(&volume, "/other.txt"), NodeKind::Special);
    let refused = volume.read_link(&other).unwrap_err();
    assert!(
        matches!(&refused, LayerError::Api(ApiError::Unsupported(_))),
        "a non-link reparse point is not a symlink: {refused}"
    );
}
