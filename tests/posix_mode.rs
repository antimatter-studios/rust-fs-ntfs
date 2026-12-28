//! POSIX `stat` mode is derived from the on-disk Windows security descriptor
//! (through `$STANDARD_INFORMATION.security_id` -> `$Secure:$SII` -> `$SDS`,
//! or the file's own `$SECURITY_DESCRIPTOR`) and from WSL's `$LXMOD`, not
//! hard-coded to 0644/0755.

use crate::common;

use std::path::Path;

use fs_ntfs::block_io::PathIo;
use fs_ntfs::facade::Filesystem;
use fs_ntfs::unix_metadata::UnixMetadata;
use fs_ntfs::write::file_attr;
use fs_ntfs::{mkfs, sds, write};

const VOLUME_BYTES: u64 = 16 << 20;

fn sid(sub: &[u32], authority: u8) -> Vec<u8> {
    let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
    for s in sub {
        b.extend_from_slice(&s.to_le_bytes());
    }
    b
}

fn owner_sid() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 1001], 5)
}

fn group_sid() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 513], 5)
}

fn everyone_sid() -> Vec<u8> {
    sid(&[0], 1)
}

fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
    let size = 8 + sid.len();
    let mut a = vec![ace_type, flags];
    a.extend_from_slice(&(size as u16).to_le_bytes());
    a.extend_from_slice(&mask.to_le_bytes());
    a.extend_from_slice(sid);
    a
}

/// A self-relative descriptor: owner, group and a DACL of `aces`.
fn descriptor(owner: &[u8], group: &[u8], aces: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0] = 1;
    let owner_at = b.len() as u32;
    b.extend_from_slice(owner);
    let group_at = b.len() as u32;
    b.extend_from_slice(group);
    let dacl_at = b.len() as u32;
    let size: usize = 8 + aces.iter().map(Vec::len).sum::<usize>();
    b.extend_from_slice(&[2, 0]);
    b.extend_from_slice(&(size as u16).to_le_bytes());
    b.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0, 0]);
    for a in aces {
        b.extend_from_slice(a);
    }
    b[2..4].copy_from_slice(&(0x8000u16 | 0x4).to_le_bytes());
    b[4..8].copy_from_slice(&owner_at.to_le_bytes());
    b[8..12].copy_from_slice(&group_at.to_le_bytes());
    b[16..20].copy_from_slice(&dacl_at.to_le_bytes());
    b
}

fn volume(name: &str) -> String {
    let img = common::temp_image_path(format!("posix_mode_{name}"));
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(VOLUME_BYTES))
        .expect("create image");
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
    mkfs::format_filesystem(&mut io, VOLUME_BYTES, 4096, 1024, None, Some(1)).expect("mkfs");
    write::create_file_io(&mut io, "/", "file").expect("create");
    write::mkdir_io(&mut io, "/", "dir").expect("mkdir");
    img
}

fn attach_descriptor(img: &str, path: &str, sd: &[u8]) -> u32 {
    let mut io = PathIo::open_rw(Path::new(img)).expect("open");
    let id = sds::add_io(&mut io, sd).expect("add descriptor to $Secure");
    write::set_security_id_io(&mut io, path, id).expect("set security id");
    id
}

const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00a0;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;

#[test]
fn an_owner_read_only_descriptor_is_reported_as_owner_read_only() {
    let img = volume("owner_read_only");
    let sd = descriptor(
        &owner_sid(),
        &group_sid(),
        &[ace(0, 0, FILE_GENERIC_READ, &owner_sid())],
    );
    attach_descriptor(&img, "/file", &sd);
    let fs = Filesystem::mount(&img).unwrap();
    let mode = fs.stat("/file").unwrap().mode;
    assert_eq!(
        mode, 0o100400,
        "an owner-read-only DACL must report 0400, not the hard-coded 0644"
    );
}

#[test]
fn an_owner_read_execute_directory_is_reported_as_0500() {
    let img = volume("dir_read_execute");
    let sd = descriptor(
        &owner_sid(),
        &group_sid(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            &owner_sid(),
        )],
    );
    attach_descriptor(&img, "/dir", &sd);
    let fs = Filesystem::mount(&img).unwrap();
    let mode = fs.stat("/dir").unwrap().mode;
    assert_eq!(
        mode, 0o040500,
        "an owner-read-execute directory DACL must report 0500, not the hard-coded 0755"
    );
}

#[test]
fn an_everyone_read_only_descriptor_is_reported_as_0444() {
    let img = volume("everyone_read_only");
    let sd = descriptor(
        &owner_sid(),
        &group_sid(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &sd);
    let fs = Filesystem::mount(&img).unwrap();
    let mode = fs.stat("/file").unwrap().mode;
    assert_eq!(
        mode, 0o100444,
        "a read-only Everyone DACL must report 0444, not 0644"
    );
}

#[test]
fn an_empty_dacl_is_reported_as_no_permissions() {
    let img = volume("empty_dacl");
    let sd = descriptor(&owner_sid(), &group_sid(), &[]);
    attach_descriptor(&img, "/file", &sd);
    let fs = Filesystem::mount(&img).unwrap();
    let mode = fs.stat("/file").unwrap().mode;
    assert_eq!(
        mode, 0o100000,
        "an empty DACL grants nothing and must not report 0644"
    );
}

#[test]
fn the_readonly_file_attribute_clears_the_write_bits() {
    let img = volume("readonly_attr");
    let sd = descriptor(
        &owner_sid(),
        &group_sid(),
        &[ace(0, 0, FILE_ALL_ACCESS, &owner_sid())],
    );
    attach_descriptor(&img, "/file", &sd);
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_file_attributes_io(
            &mut io,
            "/file",
            write::FileAttributesChange {
                add: file_attr::READONLY,
                remove: 0,
            },
        )
        .expect("set readonly");
    }
    let fs = Filesystem::mount(&img).unwrap();
    let attr = fs.stat("/file").unwrap();
    assert_eq!(
        attr.mode, 0o100500,
        "owner rwx minus READONLY write is 0500"
    );
}

#[test]
fn wsl_lxmod_is_reported_exactly() {
    let img = volume("lxmod");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o600),
            },
        )
        .expect("set unix metadata");
    }
    let fs = Filesystem::mount(&img).unwrap();
    let mode = fs.stat("/file").unwrap().mode;
    assert_eq!(mode, 0o100600, "WSL's $LXMOD is the exact POSIX mode");
}
