//! Configurable POSIX UID/GID-to-SID mapping and per-caller token enforcement
//! (#1695). The default path, with no mapping or token supplied, stays the
//! descriptor-SID policy from #1691.

use crate::common;

use std::path::Path;

use fs_ntfs::access_check::{Privileges, Token, SE_GROUP_ENABLED};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::block_io::PathIo;
use fs_ntfs::descriptor_edit::Edit;
use fs_ntfs::error::Kind;
use fs_ntfs::facade::Filesystem;
use fs_ntfs::posix_mode::AccessConfig;
use fs_ntfs::security_descriptor::SecurityDescriptor;
use fs_ntfs::unix_metadata::{SidMapping, UnixMetadata};
use fs_ntfs::{mkfs, read, sds, write};

const VOLUME_BYTES: u64 = 16 << 20;

fn sid(sub: &[u32], authority: u8) -> Vec<u8> {
    let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
    for s in sub {
        b.extend_from_slice(&s.to_le_bytes());
    }
    b
}

fn descriptor_owner() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 1001], 5)
}

fn descriptor_group() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 513], 5)
}

fn mapped_user() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 2001], 5)
}

fn mapped_group() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 2002], 5)
}

fn other_user() -> Vec<u8> {
    sid(&[21, 1, 2, 3, 3001], 5)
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
    let img = common::temp_image_path(format!("caller_access_{name}"));
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(VOLUME_BYTES))
        .expect("create image");
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
    mkfs::format_filesystem(&mut io, VOLUME_BYTES, 4096, 1024, None, Some(1)).expect("mkfs");
    write::create_file_io(&mut io, "/", "file").expect("create");
    write::write_resident_contents_io(&mut io, "/file", b"payload").expect("write");
    img
}

fn attach_descriptor(img: &str, path: &str, sd: &[u8]) -> u32 {
    let mut io = PathIo::open_rw(Path::new(img)).expect("open");
    let id = sds::add_io(&mut io, sd).expect("add descriptor to $Secure");
    write::set_security_id_io(&mut io, path, id).expect("set security id");
    id
}

fn token_for_user(user: Vec<u8>) -> Token {
    Token {
        user,
        groups: vec![(everyone_sid(), SE_GROUP_ENABLED)],
        mandatory_policy: fs_ntfs::access_check::TOKEN_MANDATORY_POLICY_OFF,
        privileges: Privileges::default(),
    }
}

const FILE_WRITE_DATA: u32 = 0x2;
const FILE_WRITE_EA: u32 = 0x10;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

#[test]
fn configured_uid_gid_mapping_derives_stat_mode_from_mapped_sids() {
    let img = volume("mapping");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: None,
            },
        )
        .expect("set unix metadata");
    }
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[
            ace(0, 0, FILE_GENERIC_READ, &mapped_user()),
            ace(0, 0, FILE_GENERIC_WRITE, &mapped_group()),
        ],
    );
    attach_descriptor(&img, "/file", &sd);

    let fs = Filesystem::mount(&img).unwrap();
    // Secure default before any mapping is configured: descriptor owner/group
    // have no ACE and Everyone has none, so the mode has no permission bits.
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100000,
        "the default path must still evaluate the descriptor's SIDs"
    );

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let config = AccessConfig::default().with_mapping(mapping);
    let mode = fs.stat_with("/file", &config).unwrap().mode;
    assert_eq!(
        mode, 0o100420,
        "owner read comes from the mapped UID SID and group write from the mapped GID SID"
    );
}

#[test]
fn supplied_token_allows_and_denies_per_caller_operations() {
    let img = volume("token");
    let denied_user = mapped_user();
    let allowed_user = other_user();
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[
            ace(1, 0, FILE_GENERIC_READ, &denied_user),
            ace(0, 0, 0x001f_01ff, &everyone_sid()),
            ace(0, 0, FILE_WRITE_DATA, &denied_user),
        ],
    );
    attach_descriptor(&img, "/file", &sd);

    let fs = Filesystem::mount(&img).unwrap();

    let denied = AccessConfig::default().with_token(token_for_user(denied_user));
    assert_eq!(
        fs.stat_with("/file", &denied).unwrap_err().kind(),
        Kind::Refused,
        "a deny ACE for the token's user must refuse stat"
    );
    let mut buf = [0u8; 7];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &denied)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "a deny ACE for the token's user must refuse read_file"
    );

    let allowed = AccessConfig::default().with_token(token_for_user(allowed_user.clone()));
    assert_eq!(fs.stat_with("/file", &allowed).unwrap().size, 7);
    let mut buf = [0u8; 7];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &allowed).unwrap(),
        7,
        "an allow ACE for Everyone grants read to another caller"
    );
    assert_eq!(&buf, b"payload");
}

#[test]
fn the_default_path_without_mapping_or_token_is_unchanged() {
    let img = volume("default");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: None,
            },
        )
        .expect("set unix metadata");
    }
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[
            ace(0, 0, FILE_GENERIC_READ, &descriptor_owner()),
            ace(1, 0, FILE_GENERIC_READ, &everyone_sid()),
        ],
    );
    attach_descriptor(&img, "/file", &sd);

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100400,
        "without configuration the descriptor owner SID is the owning class"
    );
    let mut buf = [0u8; 7];
    assert_eq!(
        fs.read_file("/file", 0, &mut buf).unwrap(),
        7,
        "without a supplied token no DACL decision is enforced on the default path"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &AccessConfig::default())
            .unwrap(),
        7,
        "an empty configuration is the default path"
    );
}

#[test]
fn configured_named_stream_writes_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("stream_write_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let write_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let stream = |name: &str| {
        let mut io = PathIo::open_ro(Path::new(&img)).expect("open");
        let rec = read::resolve_path(&mut io, "/file").expect("resolve");
        read::read_attribute_value_if_present(&mut io, rec, AttrType::Data, Some(name))
            .expect("read stream")
    };
    assert_eq!(stream("s"), None);

    fs.write_named_stream_with("/file", "s", b"denied", &other)
        .expect_err("the other class has no mode write bit");
    assert_eq!(
        stream("s"),
        None,
        "a refused named-stream write leaves no stream"
    );

    fs.write_named_stream_with("/file", "s", b"owner", &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the write");
    assert_eq!(stream("s").as_deref(), Some(&b"owner"[..]));

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    fs.write_named_stream_with("/file", "s", b"denied", &owner)
        .expect_err("the mode grants write to the owner, but the native DACL does not");
    assert_eq!(
        stream("s").as_deref(),
        Some(&b"owner"[..]),
        "a refused named-stream write leaves the stream unchanged"
    );

    fs.write_named_stream("/file", "s", b"default")
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(stream("s").as_deref(), Some(&b"default"[..]));
}

#[test]
fn an_explicit_unix_mode_is_enforced_with_the_native_dacl() {
    let img = volume("unix_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let group_member = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(Token {
            user: other_user(),
            groups: vec![
                (mapped_group(), SE_GROUP_ENABLED),
                (everyone_sid(), SE_GROUP_ENABLED),
            ],
            mandatory_policy: fs_ntfs::access_check::TOKEN_MANDATORY_POLICY_OFF,
            privileges: Privileges::default(),
        });
    let other = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let mut buf = [0u8; 7];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &owner).unwrap(),
        7,
        "the mapped owner's read bit allows the read"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &group_member)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the mapped group's mode bits are 0, so the native DACL's Everyone allow is not enough"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the other class's mode bits are 0, so the native DACL's Everyone allow is not enough"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o100_640),
        },
    )
    .expect("set group-readable mode");
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &owner).unwrap(),
        7,
        "the owner's read bit still allows the read"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &group_member)
            .unwrap(),
        7,
        "the mapped group's read bit allows the read"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the other class still has no read bit"
    );
    assert_eq!(
        fs.read_file("/file", 0, &mut buf).unwrap(),
        7,
        "without a mapping and token the default path enforces no POSIX mode"
    );
}

#[test]
fn configured_writes_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("write_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let write_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let contents = |fs: &Filesystem| {
        let mut buf = vec![0u8; 64];
        let n = fs.read_file("/file", 0, &mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    assert_eq!(contents(&fs), b"payload");

    fs.write_file_contents_with("/file", b"owner", &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the write");
    assert_eq!(contents(&fs), b"owner");

    assert_eq!(
        fs.write_file_contents_with("/file", b"denied", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the native DACL allows the other class to write, but its mode write bit is 0"
    );
    assert_eq!(contents(&fs), b"owner");
    assert_eq!(
        fs.truncate_with("/file", 0, &other).unwrap_err().kind(),
        Kind::Refused,
        "the other class's mode write bit refuses truncate as well"
    );
    assert_eq!(contents(&fs), b"owner");

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o100_666),
        },
    )
    .expect("set world-writable mode");
    fs.write_file_contents_with("/file", b"world", &other)
        .expect("when both the mode and the native DACL grant write, the other class may write");
    assert_eq!(contents(&fs), b"world");

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    assert_eq!(
        fs.write_file_contents_with("/file", b"denied", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the mode grants write to the owner, but the native DACL does not"
    );
    assert_eq!(contents(&fs), b"world");
    assert_eq!(
        fs.truncate_with("/file", 0, &owner).unwrap_err().kind(),
        Kind::Refused,
        "the native DACL deny applies to truncate too"
    );
    assert_eq!(contents(&fs), b"world");
    fs.write_file_contents("/file", b"default")
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(contents(&fs), b"default");
}

#[test]
fn configured_delete_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("delete_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let delete_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x0001_0000, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &delete_sd);
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/",
            &UnixMetadata {
                uid: Some(0),
                gid: Some(0),
                mode: Some(0o040_755),
            },
        )
        .expect("set root metadata");
    }

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.unlink_with("/file", &owner).unwrap_err().kind(),
        Kind::Refused,
        "POSIX delete needs write and execute on the parent directory, and the other class has no write bit"
    );
    assert_eq!(
        fs.read_file("/file", 0, &mut [0u8; 7]).unwrap(),
        7,
        "a refused delete leaves the file in place"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.unlink_with("/file", &owner)
        .expect("the parent's write and execute bits and the native DELETE right allow deletion");

    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::create_file_io(&mut io, "/", "file").expect("recreate");
        write::write_resident_contents_io(&mut io, "/file", b"payload").expect("write");
    }
    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    assert_eq!(
        fs.remove_with("/file", &owner).unwrap_err().kind(),
        Kind::Refused,
        "the parent's mode allows deletion, but the native DACL does not grant DELETE"
    );
    assert_eq!(
        fs.read_file("/file", 0, &mut [0u8; 7]).unwrap(),
        7,
        "a refused remove leaves the file in place"
    );
    fs.unlink("/file")
        .expect("without a mapping and token the default unlink path is unchanged");

    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::mkdir_io(&mut io, "/", "d").expect("mkdir /d");
    }
    attach_descriptor(&img, "/d", &delete_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_755),
        },
    )
    .expect("restrict root mode");
    assert_eq!(
        fs.rmdir_with("/d", &owner).unwrap_err().kind(),
        Kind::Refused,
        "directory delete also needs write and execute on the parent directory"
    );
    assert!(
        fs.stat("/d").is_ok(),
        "a refused rmdir leaves the directory in place"
    );
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("allow root writes");
    fs.rmdir_with("/d", &owner)
        .expect("the parent's mode and the directory's native DELETE right allow deletion");
}

#[test]
fn configured_delete_respects_a_sticky_parent_directory() {
    let img = volume("sticky_delete");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let mapping = SidMapping::new()
        .with_user(0, root_user)
        .with_group(0, root_group)
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group())
        .with_user(1001, other_user());
    let dir_owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let delete_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | DELETE, &everyone_sid())],
    );
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::mkdir_io(&mut io, "/", "sticky").expect("mkdir /sticky");
        write::create_file_io(&mut io, "/sticky", "victim").expect("create victim");
        write::set_unix_metadata_io(
            &mut io,
            "/sticky",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o041_777),
            },
        )
        .expect("sticky world-writable /sticky owned by uid 1000");
        write::set_unix_metadata_io(
            &mut io,
            "/sticky/victim",
            &UnixMetadata {
                uid: Some(1000),
                gid: None,
                mode: None,
            },
        )
        .expect("victim owned by uid 1000");
    }
    attach_descriptor(&img, "/sticky/victim", &delete_sd);
    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.unlink_with("/sticky/victim", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "in a sticky directory a caller who owns neither the directory nor the entry cannot unlink it"
    );
    assert!(
        fs.stat("/sticky/victim").is_ok(),
        "a refused sticky unlink leaves the entry in place"
    );
    assert_eq!(
        fs.rename_with("/sticky/victim", "renamed", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the sticky directory rule also refuses a rename by a caller who owns neither"
    );
    assert!(
        fs.stat("/sticky/victim").is_ok() && fs.stat("/sticky/renamed").is_err(),
        "a refused sticky rename leaves /sticky/victim under its old name"
    );
    fs.unlink_with("/sticky/victim", &dir_owner)
        .expect("the sticky directory's owner may unlink any entry in it");

    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::create_file_io(&mut io, "/sticky", "victim").expect("recreate victim");
        write::set_unix_metadata_io(
            &mut io,
            "/sticky/victim",
            &UnixMetadata {
                uid: Some(1001),
                gid: None,
                mode: None,
            },
        )
        .expect("victim owned by uid 1001");
    }
    attach_descriptor(&img, "/sticky/victim", &delete_sd);
    fs.unlink_with("/sticky/victim", &other)
        .expect("the sticky entry's own owner may unlink it");

    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::create_file_io(&mut io, "/sticky", "victim").expect("recreate victim");
        write::set_unix_metadata_io(
            &mut io,
            "/sticky/victim",
            &UnixMetadata {
                uid: Some(1000),
                gid: None,
                mode: None,
            },
        )
        .expect("victim owned by uid 1000");
        write::set_unix_metadata_io(
            &mut io,
            "/sticky",
            &UnixMetadata {
                uid: None,
                gid: None,
                mode: Some(0o040_777),
            },
        )
        .expect("clear the sticky bit");
    }
    attach_descriptor(&img, "/sticky/victim", &delete_sd);
    fs.unlink_with("/sticky/victim", &other)
        .expect("without the sticky bit the parent's write and execute bits suffice");
}

#[test]
fn configured_create_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("create_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_755),
        },
    )
    .expect("set root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.create_file_with("/", "new", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "POSIX create needs write and execute on the parent directory, and the other class has no write bit"
    );
    assert!(
        fs.stat("/new").is_err(),
        "a refused create leaves nothing behind"
    );
    assert_eq!(
        fs.mkdir_with("/", "newdir", &owner).unwrap_err().kind(),
        Kind::Refused,
        "POSIX mkdir also needs write and execute on the parent directory"
    );
    assert!(
        fs.stat("/newdir").is_err(),
        "a refused mkdir leaves nothing behind"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.create_file_with("/", "new", &owner).expect(
        "the parent's write and execute bits and the native FILE_ADD_FILE right allow creation",
    );
    assert!(fs.stat("/new").is_ok());
    fs.mkdir_with("/", "newdir", &owner)
        .expect("the parent's write and execute bits and the native FILE_ADD_SUBDIRECTORY right allow creation");
    assert!(fs.stat("/newdir").is_ok());

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &read_only);
    assert_eq!(
        fs.create_file_with("/", "denied", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows creation, but the native DACL does not grant FILE_ADD_FILE"
    );
    assert!(fs.stat("/denied").is_err());
    assert_eq!(
        fs.mkdir_with("/", "denieddir", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows creation, but the native DACL does not grant FILE_ADD_SUBDIRECTORY"
    );
    assert!(fs.stat("/denieddir").is_err());

    let add_dir_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &add_dir_only);
    fs.mkdir_with("/", "alloweddir", &owner)
        .expect("FILE_ADD_SUBDIRECTORY alone allows mkdir");
    assert_eq!(
        fs.create_file_with("/", "denied", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "FILE_ADD_SUBDIRECTORY does not grant file creation"
    );
    fs.create_file("/", "default")
        .expect("without a mapping and token the default create path is unchanged");
    assert!(fs.stat("/default").is_ok());
}

#[test]
fn configured_creation_in_a_setgid_directory_inherits_its_group() {
    let img = volume("create_setgid_group");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let inherited_group = sid(&[21, 1, 2, 3, 777], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(777, inherited_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(777),
            mode: Some(0o042_777),
        },
    )
    .expect("set setgid root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    let gid = |path: &str| {
        write::read_unix_metadata(Path::new(&img), path)
            .expect("read unix metadata")
            .gid
    };

    fs.create_file_with("/", "inherited", &owner)
        .expect("the world-writable setgid root allows creation");
    assert_eq!(
        gid("/inherited"),
        Some(777),
        "a file created in a set-group-ID directory takes the directory's group, not the caller's"
    );
    fs.mkdir_with("/", "inherited-dir", &owner)
        .expect("the setgid root allows directory creation");
    assert_eq!(
        gid("/inherited-dir"),
        Some(777),
        "a directory created in a set-group-ID directory takes the directory's group too"
    );

    fs.create_file("/", "default")
        .expect("the unconfigured create path is unchanged");
    assert_eq!(
        gid("/default"),
        None,
        "without a configured caller creation leaves the child's group alone"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("clear the root's setgid bit");
    fs.create_file_with("/", "not-inherited", &owner)
        .expect("the world-writable root still allows creation");
    assert_eq!(
        gid("/not-inherited"),
        None,
        "a directory without the set-group-ID bit passes no group to its child"
    );
}

#[test]
fn configured_directory_creation_in_a_setgid_directory_sets_the_setgid_bit() {
    let img = volume("create_setgid_mode");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let inherited_group = sid(&[21, 1, 2, 3, 777], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(777, inherited_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(777),
            mode: Some(0o042_777),
        },
    )
    .expect("set setgid root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    let meta =
        |path: &str| write::read_unix_metadata(Path::new(&img), path).expect("read unix metadata");
    let reference_mode = {
        fs.mkdir("/", "reference").expect("unconfigured mkdir");
        fs.stat("/reference").expect("stat reference").mode
    };
    assert_eq!(
        reference_mode & 0o2000,
        0,
        "precondition: a synthesized directory mode has no set-group-ID bit"
    );

    fs.mkdir_with("/", "inherited-dir", &owner)
        .expect("the setgid root allows directory creation");
    let dir = meta("/inherited-dir");
    assert_eq!(
        dir.mode,
        Some(u32::from(reference_mode) | 0o2000),
        "a directory created in a set-group-ID directory carries the bit with its permission bits unchanged"
    );
    assert_eq!(
        dir.gid,
        Some(777),
        "the new directory also takes the set-group-ID directory's group"
    );

    fs.create_file_with("/", "inherited-file", &owner)
        .expect("the setgid root allows file creation");
    let file = meta("/inherited-file");
    assert_eq!(
        file.mode, None,
        "a regular file created in a set-group-ID directory gets no explicit mode"
    );
    assert_eq!(
        file.gid,
        Some(777),
        "the file still takes the directory's group"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("clear the root's setgid bit");
    fs.mkdir_with("/", "plain-dir", &owner)
        .expect("the world-writable root still allows directory creation");
    let plain = meta("/plain-dir");
    assert_eq!(
        plain.mode, None,
        "a directory without the set-group-ID bit gains no explicit mode"
    );
    assert_eq!(
        plain.gid, None,
        "a directory without the set-group-ID bit passes no group"
    );
}

#[test]
fn configured_rename_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("rename_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let parent_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    let delete_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x0001_0000, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &parent_sd);
    attach_descriptor(&img, "/file", &delete_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_755),
        },
    )
    .expect("set root metadata");
    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: Some(0o100_600),
        },
    )
    .expect("set file metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.rename_with("/file", "renamed", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "POSIX rename needs write and execute on the source parent, and the other class has no write bit"
    );
    assert!(
        fs.stat("/file").is_ok(),
        "a refused rename leaves the file in place"
    );
    assert!(fs.stat("/renamed").is_err());

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.rename_with("/file", "renamed", &owner)
        .expect("the parent's write and execute bits and the native DELETE right allow rename");
    assert!(fs.stat("/renamed").is_ok());
    assert!(fs.stat("/file").is_err());

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/renamed", &read_only);
    assert_eq!(
        fs.rename_with("/renamed", "again", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows rename, but the native DACL does not grant DELETE"
    );
    assert!(
        fs.stat("/renamed").is_ok(),
        "a refused rename leaves the file in place"
    );
    assert!(fs.stat("/again").is_err());

    attach_descriptor(&img, "/renamed", &delete_sd);
    attach_descriptor(&img, "/", &read_only);
    assert_eq!(
        fs.rename_with("/renamed", "again", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the source DACL allows DELETE, but the target parent's native DACL does not grant FILE_ADD_FILE"
    );
    assert!(fs.stat("/renamed").is_ok());
    assert!(fs.stat("/again").is_err());

    attach_descriptor(&img, "/", &parent_sd);
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::mkdir_io(&mut io, "/", "dest").expect("mkdir /dest");
    }
    attach_descriptor(&img, "/dest", &parent_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/dest",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_555),
        },
    )
    .expect("set dest metadata");
    assert_eq!(
        fs.move_to_with("/renamed", "/dest", "moved", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "moving needs write and execute on the target parent directory"
    );
    assert!(
        fs.stat("/renamed").is_ok(),
        "a refused move leaves the file in place"
    );
    assert!(fs.stat("/dest/moved").is_err());

    write::set_unix_metadata(
        Path::new(&img),
        "/dest",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable dest mode");
    fs.move_to_with("/renamed", "/dest", "moved", &owner)
        .expect("the target parent's mode and native FILE_ADD_FILE right allow the move");
    assert!(fs.stat("/dest/moved").is_ok());
    assert!(fs.stat("/renamed").is_err());

    fs.rename("/dest/moved", "default")
        .expect("without a mapping and token the default rename path is unchanged");
    assert!(fs.stat("/dest/default").is_ok());
}

#[test]
fn configured_same_length_rename_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("same_length_rename_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let mapping = SidMapping::new()
        .with_user(0, root_user.clone())
        .with_group(0, root_group);
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let parent_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    let delete_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | DELETE, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &parent_sd);
    attach_descriptor(&img, "/file", &delete_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_755),
        },
    )
    .expect("set root metadata");
    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o100_600),
        },
    )
    .expect("set file metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.rename_same_length_with("/file", "fyle", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "a same-length rename needs write and execute on the parent, and the other class has no write bit"
    );
    assert!(fs.stat("/file").is_ok());
    assert!(fs.stat("/fyle").is_err());

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.rename_same_length_with("/file", "fyle", &other)
        .expect("the parent's write and execute bits and the native DELETE right allow the rename");
    assert!(fs.stat("/fyle").is_ok());
    assert!(fs.stat("/file").is_err());

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/fyle", &read_only);
    assert_eq!(
        fs.rename_same_length_with("/fyle", "fyli", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows the rename, but the native DACL does not grant DELETE"
    );
    assert!(fs.stat("/fyle").is_ok());
    assert!(fs.stat("/fyli").is_err());

    fs.rename_same_length("/fyle", "fyli")
        .expect("without a mapping and token the default same-length rename path is unchanged");
    assert!(fs.stat("/fyli").is_ok());
}

#[test]
fn configured_directory_listing_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("read_dir_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let list_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &list_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_700),
        },
    )
    .expect("set root metadata");
    let mapping = SidMapping::new()
        .with_user(0, root_user.clone())
        .with_group(0, root_group);
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(root_user));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let fs = Filesystem::mount(&img).unwrap();

    assert_eq!(
        fs.read_dir_with("/", &other).unwrap_err().kind(),
        Kind::Refused,
        "the explicit mode grants the other class no read bit"
    );
    assert!(fs
        .read_dir_with("/", &owner)
        .expect("the owner class has the read bit and the DACL grants list directory")
        .iter()
        .any(|entry| entry.name == "file"));

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_704),
        },
    )
    .expect("set world-readable root mode");
    assert!(fs
        .read_dir_with("/", &other)
        .expect("the other class's read bit and the native DACL allow listing")
        .iter()
        .any(|entry| entry.name == "file"));

    let attributes_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_READ_ATTRIBUTES, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &attributes_only);
    assert_eq!(
        fs.read_dir_with("/", &owner).unwrap_err().kind(),
        Kind::Refused,
        "the native DACL grants attributes read but not FILE_LIST_DIRECTORY"
    );
    assert!(fs
        .read_dir("/")
        .expect("without a mapping and token the default read_dir path is unchanged")
        .iter()
        .any(|entry| entry.name == "file"));
}

#[test]
fn configured_named_stream_deletes_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("stream_delete_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
        write::write_named_stream_io(&mut io, "/file", "s", b"present").expect("write stream");
    }
    let delete_ace = ace(0, 0, FILE_GENERIC_READ | DELETE, &everyone_sid());
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[delete_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let stream = |name: &str| {
        let mut io = PathIo::open_ro(Path::new(&img)).expect("open");
        let rec = read::resolve_path(&mut io, "/file").expect("resolve");
        read::read_attribute_value_if_present(&mut io, rec, AttrType::Data, Some(name))
            .expect("read stream")
    };
    assert_eq!(stream("s").as_deref(), Some(&b"present"[..]));

    fs.delete_named_stream_with("/file", "s", &other)
        .expect_err("the other class has no mode write bit");
    assert_eq!(
        stream("s").as_deref(),
        Some(&b"present"[..]),
        "a refused named-stream delete leaves the stream"
    );

    fs.delete_named_stream_with("/file", "s", &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the delete");
    assert_eq!(stream("s"), None);

    fs.write_named_stream("/file", "s", b"again")
        .expect("write stream");
    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    fs.delete_named_stream_with("/file", "s", &owner)
        .expect_err(
            "the mode grants write to the owner, but the native DACL does not grant DELETE",
        );
    assert_eq!(
        stream("s").as_deref(),
        Some(&b"again"[..]),
        "a refused named-stream delete leaves the stream unchanged"
    );

    fs.delete_named_stream("/file", "s")
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(stream("s"), None);
}

#[test]
fn configured_ea_edits_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("ea_edit_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let write_ea_ace = ace(0, 0, FILE_GENERIC_READ | FILE_WRITE_EA, &everyone_sid());
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ea_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let ea_value = |name: &[u8]| {
        write::list_eas(Path::new(&img), "/file")
            .expect("list eas")
            .into_iter()
            .find(|ea| ea.name == name.to_ascii_uppercase())
            .map(|ea| ea.value)
    };
    assert_eq!(ea_value(b"USER.TEST"), None);

    fs.write_ea_with("/file", b"USER.TEST", b"denied", 0, &other)
        .expect_err("the other class has no mode write bit");
    assert_eq!(
        ea_value(b"USER.TEST"),
        None,
        "a refused EA write leaves no EA"
    );

    fs.write_ea_with("/file", b"USER.TEST", b"owner", 0, &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the write");
    assert_eq!(ea_value(b"USER.TEST").as_deref(), Some(&b"owner"[..]));

    fs.remove_ea_with("/file", b"USER.TEST", &other)
        .expect_err("the other class has no mode write bit");
    assert_eq!(
        ea_value(b"USER.TEST").as_deref(),
        Some(&b"owner"[..]),
        "a refused EA remove leaves the EA"
    );

    fs.remove_ea_with("/file", b"USER.TEST", &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the remove");
    assert_eq!(ea_value(b"USER.TEST"), None);

    fs.write_ea_with("/file", b"USER.TEST", b"kept", 0, &owner)
        .expect("write an EA for the native-right refusal cases");
    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    fs.write_ea_with("/file", b"USER.TEST", b"denied", 0, &owner)
        .expect_err(
            "the mode grants write to the owner, but the native DACL does not grant FILE_WRITE_EA",
        );
    fs.remove_ea_with("/file", b"USER.TEST", &owner).expect_err(
        "the mode grants write to the owner, but the native DACL does not grant FILE_WRITE_EA",
    );
    assert_eq!(
        ea_value(b"USER.TEST").as_deref(),
        Some(&b"kept"[..]),
        "a refused native-DACL EA edit leaves the EA unchanged"
    );

    fs.write_ea("/file", b"USER.DEFAULT", b"default", 0)
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(ea_value(b"USER.DEFAULT").as_deref(), Some(&b"default"[..]));
    fs.remove_ea("/file", b"USER.DEFAULT")
        .expect("without a mapping and token the default remove path is unchanged");
    assert_eq!(ea_value(b"USER.DEFAULT"), None);
}

#[test]
fn configured_unix_metadata_edits_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("unix_metadata_edit_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let write_ea_ace = ace(0, 0, FILE_GENERIC_READ | FILE_WRITE_EA, &everyone_sid());
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ea_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let metadata =
        |img: &str| write::read_unix_metadata(Path::new(img), "/file").expect("read unix metadata");
    let before = metadata(&img);

    fs.set_unix_metadata_with(
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o100_644),
        },
        &other,
    )
    .expect_err("the other class has no explicit mode write bit");
    assert_eq!(
        metadata(&img),
        before,
        "a refused unix metadata edit changes nothing"
    );

    fs.set_unix_metadata_with(
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o100_640),
        },
        &owner,
    )
    .expect("the mapped owner's write bit and the native DACL both allow the edit");
    assert_eq!(
        metadata(&img).mode,
        Some(0o100_640),
        "an authorized edit stores the new mode"
    );

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    let kept = metadata(&img);
    fs.set_unix_metadata_with(
        "/file",
        &UnixMetadata {
            uid: Some(9),
            gid: None,
            mode: None,
        },
        &owner,
    )
    .expect_err(
        "the mode grants write to the owner, but the native DACL does not grant FILE_WRITE_EA",
    );
    assert_eq!(
        metadata(&img),
        kept,
        "a refused native-DACL unix metadata edit changes nothing"
    );

    fs.set_unix_metadata(
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o100_660),
        },
    )
    .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(metadata(&img).mode, Some(0o100_660));
}

#[test]
fn configured_security_descriptor_edits_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("security_edit_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let edit_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[edit_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let current = || sds::file_descriptor(Path::new(&img), "/file").expect("read descriptor");
    let before = current();
    let protect = [Edit::SetDaclProtected(true)];
    assert_eq!(
        fs.edit_security_descriptor_with("/file", &protect, &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the native DACL grants WRITE_DAC, but the other class has no explicit mode write bit"
    );
    assert_eq!(
        current(),
        before,
        "a refused ACL edit leaves the descriptor unchanged"
    );

    fs.edit_security_descriptor_with("/file", &protect, &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the ACL edit");
    let protected = current();
    assert_ne!(protected, before);
    let parsed = SecurityDescriptor::parse(&protected).expect("edited descriptor parses");
    assert_eq!(
        parsed.header.control & fs_ntfs::descriptor_edit::DACL_PROTECTED,
        fs_ntfs::descriptor_edit::DACL_PROTECTED,
        "the planned DACL protection was written"
    );

    let set_owner = [Edit::SetOwner(mapped_user())];
    fs.edit_security_descriptor_with("/file", &set_owner, &other)
        .expect_err("the other class has no explicit mode write bit for an owner edit");
    assert_eq!(
        current(),
        protected,
        "a refused owner edit leaves the descriptor unchanged"
    );
    fs.edit_security_descriptor_with("/file", &set_owner, &owner)
        .expect("the mapped owner's write bit and WRITE_OWNER allow assigning itself");
    let owned = current();
    let parsed = SecurityDescriptor::parse(&owned).expect("owned descriptor parses");
    assert_eq!(
        parsed.owner.map(|sid| sid.as_bytes().to_vec()),
        Some(mapped_user()),
        "the new owner SID was written"
    );

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    let locked = current();
    assert_eq!(
        fs.edit_security_descriptor_with("/file", &protect, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the explicit mode grants write to the owner, but the native DACL does not grant WRITE_DAC"
    );
    assert_eq!(
        current(),
        locked,
        "a refused native-DACL edit leaves the descriptor unchanged"
    );

    fs.edit_security_descriptor("/file", &protect)
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_ne!(current(), locked);
}

#[test]
fn configured_data_writes_strip_set_id_bits_from_the_explicit_mode() {
    let img = volume("write_strips_set_id");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o106_777),
            },
        )
        .expect("set set-ID mode");
    }
    let write_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let mode = |img: &str| {
        write::read_unix_metadata(Path::new(img), "/file")
            .expect("read unix metadata")
            .mode
    };

    fs.write_file_contents_with("/file", b"world", &other)
        .expect("the other class' write bit and the native DACL both allow the write");
    assert_eq!(
        mode(&img),
        Some(0o100_777),
        "a non-owner's data write clears set-user-ID and group-executable set-group-ID, as Linux does without CAP_FSETID"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_777),
        },
    )
    .expect("restore set-ID mode");
    fs.write_named_stream_with("/file", "s", b"data", &other)
        .expect("the named-stream write is allowed");
    assert_eq!(
        mode(&img),
        Some(0o100_777),
        "a non-owner's named-stream write strips the set-ID bits too"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_777),
        },
    )
    .expect("restore set-ID mode");
    fs.write_file_contents_with("/file", b"owner", &owner)
        .expect("the owner's data write is allowed");
    assert_eq!(
        mode(&img),
        Some(0o100_777),
        "an owner's write strips them too: Linux requires CAP_FSETID to keep them"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o107_646),
        },
    )
    .expect("set sticky, non-group-executable set-group-ID mode");
    fs.write_file_contents_with("/file", b"sticky", &other)
        .expect("the other class can still write");
    assert_eq!(
        mode(&img),
        Some(0o103_646),
        "the sticky bit and a non-group-executable set-group-ID stay; set-user-ID clears"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_777),
        },
    )
    .expect("restore set-ID mode");
    fs.write_file_contents("/file", b"default")
        .expect("the unconfigured write path is allowed");
    assert_eq!(
        mode(&img),
        Some(0o106_777),
        "without a configured caller the default path leaves the explicit mode alone"
    );

    write::create_file_io(
        &mut PathIo::open_rw(Path::new(&img)).expect("open"),
        "/",
        "plain",
    )
    .expect("create /plain");
    attach_descriptor(&img, "/plain", &sd);
    fs.write_file_contents_with("/plain", b"plain", &other)
        .expect("a file without $LXMOD can still be written");
    assert_eq!(
        write::read_unix_metadata(Path::new(&img), "/plain")
            .expect("read metadata")
            .mode,
        None,
        "a file without $LXMOD gains none"
    );
}

#[test]
fn configured_growth_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("grow_enforces");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o106_770),
            },
        )
        .expect("set explicit mode");
    }
    let read_write = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[read_write]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let fs = Filesystem::mount(&img).unwrap();

    assert_eq!(
        fs.grow_with("/file", 8192, &other).unwrap_err().kind(),
        Kind::Refused,
        "the other class has no write bit, so a configured grow must be refused even though the native DACL grants write"
    );
    assert_eq!(
        fs.stat("/file").unwrap().size,
        7,
        "a refused configured grow changed the file"
    );

    assert_eq!(
        fs.grow_with("/file", 8192, &owner).unwrap(),
        8192,
        "the owner class can grow an allowed file"
    );
    assert_eq!(fs.stat("/file").unwrap().size, 8192);
    assert_eq!(
        write::read_unix_metadata(Path::new(&img), "/file")
            .expect("read unix metadata")
            .mode,
        Some(0o100_770),
        "a configured grow strips set-user-ID and group-executable set-group-ID, as Linux does without CAP_FSETID"
    );
}

#[test]
fn configured_truncate_strips_set_id_bits_from_the_explicit_mode() {
    let img = volume("truncate_strips_set_id");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o106_777),
            },
        )
        .expect("set set-ID mode");
    }
    let write_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let mode = |img: &str| {
        write::read_unix_metadata(Path::new(img), "/file")
            .expect("read unix metadata")
            .mode
    };

    fs.truncate_with("/file", 4, &other)
        .expect("the other class' write bit and the native DACL both allow the truncate");
    assert_eq!(
        mode(&img),
        Some(0o100_777),
        "a non-owner's truncate clears set-user-ID and group-executable set-group-ID, as Linux does without CAP_FSETID"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o107_646),
        },
    )
    .expect("set sticky, non-group-executable set-group-ID mode");
    fs.truncate_with("/file", 2, &owner)
        .expect("the owner's truncate is allowed");
    assert_eq!(
        mode(&img),
        Some(0o103_646),
        "the sticky bit and a non-group-executable set-group-ID stay; set-user-ID clears"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_777),
        },
    )
    .expect("restore set-ID mode");
    fs.truncate("/file", 1)
        .expect("the unconfigured truncate path is allowed");
    assert_eq!(
        mode(&img),
        Some(0o106_777),
        "without a configured caller the default path leaves the explicit mode alone"
    );
}

#[test]
fn a_malformed_explicit_lxmod_fails_closed_instead_of_falling_back() {
    let img = volume("malformed_lxmod");
    let whole = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[whole]);
    attach_descriptor(&img, "/file", &sd);
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: None,
            },
        )
        .expect("set explicit uid and gid without a mode");
    }
    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100666,
        "without an explicit $LXMOD the descriptor's Everyone ACE synthesizes 0666"
    );

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(mapped_user()));
    let mut buf = [0u8; 1];

    fs.write_ea("/file", b"$LXMOD", &[0x77, 0x77, 0x77], 0)
        .expect("write a three-byte $LXMOD label");
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "an explicit $LXMOD that does not decode must refuse rather than bypass the POSIX-mode check"
    );
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100000,
        "a malformed explicit $LXMOD fails closed instead of reporting synthesized permissions"
    );

    fs.write_ea("/file", b"$LXMOD", &0o040_600u32.to_le_bytes(), 0)
        .expect("write a directory-typed $LXMOD on a regular file");
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "a $LXMOD naming another kind cannot be evaluated and must refuse"
    );
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100000,
        "a kind-mismatched $LXMOD fails closed too"
    );

    fs.write_ea("/file", b"$LXMOD", &0o100_640u32.to_le_bytes(), 0)
        .expect("restore a valid owner-read group-read label");
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100640,
        "a valid explicit $LXMOD is reported exactly"
    );
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &owner).unwrap(),
        1,
        "the mapped owner's read bit allows the read once the label is valid"
    );
}

#[test]
fn configured_resident_contents_writes_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("resident_write_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_640),
            },
        )
        .expect("set unix metadata");
    }
    let write_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ace]);
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let contents = |fs: &Filesystem| {
        let mut buf = vec![0u8; 64];
        let n = fs.read_file("/file", 0, &mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    assert_eq!(contents(&fs), b"payload");

    assert_eq!(
        fs.write_resident_contents_with("/file", b"denied", &other)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the native DACL allows the other class to write, but its mode write bit is 0"
    );
    assert_eq!(
        contents(&fs),
        b"payload",
        "a refused configured resident write leaves the file unchanged"
    );

    fs.write_resident_contents_with("/file", b"owner", &owner)
        .expect("the mapped owner's write bit and the native DACL both allow the write");
    assert_eq!(contents(&fs), b"owner");

    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_677),
        },
    )
    .expect("set world-writable set-ID mode");
    fs.write_resident_contents_with("/file", b"world", &other)
        .expect("when both the mode and the native DACL grant write, the other class may write");
    assert_eq!(contents(&fs), b"world");
    assert_eq!(
        write::read_unix_metadata(Path::new(&img), "/file")
            .expect("read unix metadata")
            .mode,
        Some(0o100_677),
        "a configured resident write strips set-user-ID and group-executable set-group-ID, as Linux does without CAP_FSETID"
    );

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    assert_eq!(
        fs.write_resident_contents_with("/file", b"denied", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the mode grants write to the owner, but the native DACL does not"
    );
    assert_eq!(contents(&fs), b"world");
    fs.write_resident_contents("/file", b"default")
        .expect("without a mapping and token the default path enforces no POSIX mode or DACL");
    assert_eq!(contents(&fs), b"default");
}

#[test]
fn configured_symlink_creation_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("symlink_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_755),
        },
    )
    .expect("set root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.create_symlink_with("/", "link", "/target", false, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "POSIX symlink creation needs write and execute on the parent directory, and the other class has no write bit"
    );
    assert!(
        fs.stat("/link").is_err(),
        "a refused symlink leaves nothing behind"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.create_symlink_with("/", "link", "/target", false, &owner)
        .expect(
            "the parent's write and execute bits and the native FILE_ADD_FILE right allow creation",
        );
    let rp = write::read_reparse_point(Path::new(&img), "/link")
        .expect("read reparse point")
        .expect("the new symlink carries a reparse point");
    assert_eq!(
        rp.reparse_tag,
        fs_ntfs::record_build::reparse_tag::SYMLINK,
        "the configured create makes a symbolic link"
    );

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &read_only);
    assert_eq!(
        fs.create_symlink_with("/", "denied", "/target", false, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows creation, but the native DACL does not grant FILE_ADD_FILE"
    );
    assert!(fs.stat("/denied").is_err());
    fs.create_symlink("/", "default", "/target", false)
        .expect("without a mapping and token the default symlink path is unchanged");
    assert!(fs.stat("/default").is_ok());
}

#[test]
fn configured_special_file_creation_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    use fs_ntfs::unix_metadata::{SpecialKind, LXDEV, LXMOD};

    let img = volume("special_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o042_755),
        },
    )
    .expect("set root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.create_special_with("/", "fifo", SpecialKind::Fifo, 0, 0, 0o644, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "POSIX special-file creation needs write and execute on the parent directory, and the other class has no write bit"
    );
    assert!(
        fs.stat("/fifo").is_err(),
        "a refused special file leaves nothing behind"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o042_777),
        },
    )
    .expect("set world-writable set-group-ID root mode");
    fs.create_special_with("/", "fifo", SpecialKind::Fifo, 0, 0, 0o644, &owner)
        .expect(
            "the parent's write and execute bits, its set-group-ID bit and the native FILE_ADD_FILE right allow creation",
        );
    let rp = write::read_reparse_point(Path::new(&img), "/fifo")
        .expect("read reparse point")
        .expect("the new FIFO carries a reparse point");
    assert_eq!(
        rp.reparse_tag,
        fs_ntfs::record_build::reparse_tag::LX_FIFO,
        "the configured create makes a WSL FIFO"
    );
    assert!(
        rp.data.is_empty(),
        "a WSL special file's reparse data is empty"
    );
    let eas = write::list_eas(Path::new(&img), "/fifo").expect("list EAs");
    let ea_value = |name: &[u8]| {
        eas.iter()
            .find(|ea| ea.name == name)
            .unwrap_or_else(|| panic!("{} missing", String::from_utf8_lossy(name)))
            .value
            .clone()
    };
    assert_eq!(
        u32::from_le_bytes(ea_value(LXMOD).try_into().unwrap()),
        0o010_644,
        "the FIFO's explicit mode names its type and permission bits"
    );
    assert!(
        eas.iter().all(|ea| ea.name != LXDEV),
        "a FIFO carries no $LXDEV"
    );
    let meta = write::read_unix_metadata(Path::new(&img), "/fifo").unwrap();
    assert_eq!(
        meta.gid,
        Some(0),
        "a configured create inherits the set-group-ID parent's group"
    );
    assert_eq!(
        meta.uid, None,
        "a configured special create does not invent an owner"
    );

    fs.create_special_with(
        "/",
        "whiteout",
        SpecialKind::CharacterDevice,
        0,
        0,
        0o000,
        &owner,
    )
    .expect("the privileged whiteout is a character device 0:0 created under the same contract");
    let rp = write::read_reparse_point(Path::new(&img), "/whiteout")
        .expect("read whiteout reparse point")
        .expect("the whiteout carries a reparse point");
    assert_eq!(
        rp.reparse_tag,
        fs_ntfs::record_build::reparse_tag::LX_CHR,
        "a WSL whiteout is a character-device reparse point"
    );
    assert_eq!(
        write::read_lxdev(Path::new(&img), "/whiteout").unwrap(),
        Some((0, 0)),
        "the whiteout is device 0:0"
    );
    let meta = write::read_unix_metadata(Path::new(&img), "/whiteout").unwrap();
    assert_eq!(
        meta.mode,
        Some(0o020_000),
        "the whiteout's mode is a character device with no permissions"
    );

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &read_only);
    assert_eq!(
        fs.create_special_with("/", "denied", SpecialKind::Fifo, 0, 0, 0o644, &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows creation, but the native DACL does not grant FILE_ADD_FILE"
    );
    assert!(fs.stat("/denied").is_err());
    fs.create_special("/", "default", SpecialKind::Fifo, 0, 0, 0o644)
        .expect("without a mapping and token the default special-file path is unchanged");
    assert!(fs.stat("/default").is_ok());
}

#[test]
fn configured_access_refuses_an_unsupported_linux_policy_attribute() {
    let img = volume("unsupported_linux_policy");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_640),
            },
        )
        .expect("set unix metadata");
    }
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let names: [&[u8]; 4] = [
        b"system.posix_acl_access",
        b"system.posix_acl_default",
        b"security.capability",
        b"security.selinux",
    ];
    for name in names {
        let label = String::from_utf8_lossy(name).into_owned();
        write::write_ea(Path::new(&img), "/file", name, b"policy", 0).unwrap();
        let mut buf = [0u8; 64];
        let n = fs
            .read_file("/file", 0, &mut buf)
            .expect("the default path leaves the native descriptor and $LXMOD alone");
        assert_eq!(&buf[..n], b"payload");
        let err = fs
            .read_file_with("/file", 0, &mut buf, &owner)
            .expect_err("configured access must not ignore an unevaluated Linux policy attribute");
        assert_eq!(err.kind(), Kind::Refused, "{label}: {}", err.message());
        assert!(
            err.message().contains(&label),
            "the refusal names the attribute: {label}: {}",
            err.message()
        );
        let err = fs
            .write_file_contents_with("/file", b"changed", &owner)
            .expect_err(
                "configured write refuses while an unevaluated Linux policy attribute is present",
            );
        assert_eq!(err.kind(), Kind::Refused, "{label}: {}", err.message());
        let n = fs.read_file("/file", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"payload", "{label}: a refusal changes nothing");
        write::remove_ea(Path::new(&img), "/file", name).unwrap();
        let n = fs
            .read_file_with("/file", 0, &mut buf, &owner)
            .expect("without an unsupported policy attribute the explicit mode and DACL decide");
        assert_eq!(&buf[..n], b"payload");
    }
}

#[test]
fn configured_access_refuses_unevaluated_inode_flags_attributes() {
    let img = volume("unsupported_inode_flags");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_640),
            },
        )
        .expect("set unix metadata");
    }
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    // The private inode-flags EA both ntfs3 names have carried: the older
    // `$LXFLAGS` and the agreed `$LINUXFLAGS`. Neither is evaluated here, so
    // a configured decision must refuse rather than ignore it.
    for name in [b"$LXFLAGS".as_slice(), b"$LINUXFLAGS".as_slice()] {
        let label = String::from_utf8_lossy(name).into_owned();
        write::write_ea(Path::new(&img), "/file", name, &0u32.to_le_bytes(), 0).unwrap();
        let mut buf = [0u8; 64];
        let n = fs
            .read_file("/file", 0, &mut buf)
            .expect("the default path leaves the native descriptor and $LXMOD alone");
        assert_eq!(&buf[..n], b"payload");
        let err = fs
            .read_file_with("/file", 0, &mut buf, &owner)
            .expect_err("configured access must not ignore unevaluated inode flags");
        assert_eq!(err.kind(), Kind::Refused, "{label}: {}", err.message());
        assert!(
            err.message().contains(&label),
            "the refusal names the attribute: {label}: {}",
            err.message()
        );
        let n = fs.read_file("/file", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"payload", "{label}: a refusal changes nothing");
        write::remove_ea(Path::new(&img), "/file", name).unwrap();
        let n = fs
            .read_file_with("/file", 0, &mut buf, &owner)
            .expect("without inode flags the explicit mode and DACL decide");
        assert_eq!(&buf[..n], b"payload");
    }
}

#[test]
fn a_token_only_configured_access_refuses_an_unsupported_linux_policy_attribute() {
    let img = volume("unsupported_linux_policy_token_only");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let mut buf = [0u8; 64];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &config).unwrap(),
        7,
        "without a Linux policy attribute the native DACL allows the token"
    );
    assert_eq!(fs.stat_with("/file", &config).unwrap().size, 7);

    write::write_ea(
        Path::new(&img),
        "/file",
        b"security.capability",
        b"policy",
        0,
    )
    .unwrap();
    for (operation, err) in [
        (
            "stat",
            fs.stat_with("/file", &config).expect_err(
                "configured stat must not ignore an unevaluated Linux policy attribute",
            ),
        ),
        (
            "read",
            fs.read_file_with("/file", 0, &mut buf, &config)
                .map(|_| ())
                .expect_err(
                    "configured read must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "truncate",
            fs.truncate_with("/file", 3, &config)
                .map(|_| ())
                .expect_err(
                    "configured truncate must not ignore an unevaluated Linux policy attribute",
                ),
        ),
    ] {
        assert_eq!(err.kind(), Kind::Refused, "{operation}: {}", err.message());
        assert!(
            err.message().contains("security.capability"),
            "{operation}: the refusal names the attribute: {}",
            err.message()
        );
    }
    assert_eq!(
        fs.stat("/file").unwrap().size,
        7,
        "a refusal leaves the file unchanged"
    );
    let n = fs
        .read_file("/file", 0, &mut buf)
        .expect("the default path leaves the native descriptor and $LXMOD alone");
    assert_eq!(&buf[..n], b"payload");
    write::remove_ea(Path::new(&img), "/file", b"security.capability").unwrap();
    assert_eq!(
        fs.stat_with("/file", &config).unwrap().size,
        7,
        "removing the policy attribute restores the native DACL decision"
    );
}

#[test]
fn a_mapping_only_configured_stat_refuses_an_unsupported_linux_policy_attribute() {
    let img = volume("unsupported_linux_policy_mapping_only");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_mapping(
        SidMapping::new()
            .with_user(1000, mapped_user())
            .with_group(100, mapped_group()),
    );
    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.stat_with("/file", &config).unwrap().size,
        7,
        "without a Linux policy attribute the descriptor-derived mode is reported"
    );
    write::write_ea(
        Path::new(&img),
        "/file",
        b"system.posix_acl_default",
        b"policy",
        0,
    )
    .unwrap();
    let err = fs
        .stat_with("/file", &config)
        .expect_err("a configured stat must not ignore an unevaluated Linux policy attribute");
    assert_eq!(err.kind(), Kind::Refused, "{}", err.message());
    assert!(
        err.message().contains("system.posix_acl_default"),
        "the refusal names the attribute: {}",
        err.message()
    );
    write::remove_ea(Path::new(&img), "/file", b"system.posix_acl_default").unwrap();
    assert_eq!(fs.stat_with("/file", &config).unwrap().size, 7);
}

#[test]
fn a_mapping_only_configured_operation_refuses_an_unsupported_linux_policy_attribute() {
    let img = volume("unsupported_linux_policy_mapping_only_operations");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_mapping(
        SidMapping::new()
            .with_user(1000, mapped_user())
            .with_group(100, mapped_group()),
    );
    let fs = Filesystem::mount(&img).unwrap();
    fs.mkdir("/", "dir").expect("mkdir /dir");
    let mut buf = [0u8; 64];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &config).unwrap(),
        7,
        "without a Linux policy attribute the mapping-only configuration reads the file"
    );
    assert!(
        fs.read_dir_with("/dir", &config).is_ok(),
        "without a Linux policy attribute the mapping-only configuration lists the directory"
    );
    write::write_ea(
        Path::new(&img),
        "/file",
        b"system.posix_acl_default",
        b"policy",
        0,
    )
    .unwrap();
    write::write_ea(
        Path::new(&img),
        "/dir",
        b"system.posix_acl_default",
        b"policy",
        0,
    )
    .unwrap();
    let before = sds::file_descriptor(Path::new(&img), "/file").expect("read descriptor");
    let protect = [Edit::SetDaclProtected(true)];
    for (operation, err) in [
        (
            "read",
            fs.read_file_with("/file", 0, &mut buf, &config)
                .map(|_| ())
                .expect_err(
                    "a configured read must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "write",
            fs.write_file_contents_with("/file", b"changed", &config)
                .map(|_| ())
                .expect_err(
                    "a configured write must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "truncate",
            fs.truncate_with("/file", 3, &config)
                .map(|_| ())
                .expect_err(
                    "a configured truncate must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "rename",
            fs.rename_with("/file", "other", &config)
                .expect_err("a configured rename must not ignore an unevaluated Linux policy attribute"),
        ),
        (
            "unlink",
            fs.unlink_with("/file", &config)
                .expect_err("a configured delete must not ignore an unevaluated Linux policy attribute"),
        ),
        (
            "descriptor edit",
            fs.edit_security_descriptor_with("/file", &protect, &config)
                .map(|_| ())
                .expect_err(
                    "a configured descriptor edit must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "listing",
            fs.read_dir_with("/dir", &config)
                .map(|_| ())
                .expect_err(
                    "a configured listing must not ignore an unevaluated Linux policy attribute",
                ),
        ),
        (
            "create",
            fs.create_file_with("/dir", "child", &config)
                .map(|_| ())
                .expect_err(
                    "a configured create must not ignore an unevaluated Linux policy attribute",
                ),
        ),
    ] {
        assert_eq!(err.kind(), Kind::Refused, "{operation}: {}", err.message());
        assert!(
            err.message().contains("system.posix_acl_default"),
            "{operation}: the refusal names the attribute: {}",
            err.message()
        );
    }
    assert_eq!(
        fs.stat("/file").unwrap().size,
        7,
        "a refusal leaves the file unchanged"
    );
    assert!(
        fs.stat("/other").is_err(),
        "a refused rename leaves the file in place"
    );
    assert_eq!(
        sds::file_descriptor(Path::new(&img), "/file").expect("read descriptor"),
        before,
        "a refused descriptor edit leaves the descriptor unchanged"
    );
    assert!(
        fs.stat("/dir/child").is_err(),
        "a refused create leaves no name behind"
    );
    let n = fs
        .read_file("/file", 0, &mut buf)
        .expect("the default path leaves the file's descriptor and metadata alone");
    assert_eq!(&buf[..n], b"payload");
    write::remove_ea(Path::new(&img), "/file", b"system.posix_acl_default").unwrap();
    write::remove_ea(Path::new(&img), "/dir", b"system.posix_acl_default").unwrap();
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &config).unwrap(),
        7,
        "removing the policy attribute restores the configured read"
    );
    assert!(
        fs.read_dir_with("/dir", &config).is_ok(),
        "removing the policy attribute restores the configured listing"
    );
}

#[test]
fn a_mapping_only_configured_delete_refuses_an_unsupported_parent_policy_attribute() {
    let img = volume("unsupported_linux_policy_mapping_only_delete_parent");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_mapping(
        SidMapping::new()
            .with_user(1000, mapped_user())
            .with_group(100, mapped_group()),
    );
    let fs = Filesystem::mount(&img).unwrap();
    fs.mkdir("/", "dir").expect("mkdir /dir");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::create_file_io(&mut io, "/dir", "child").expect("create /dir/child");
        write::write_resident_contents_io(&mut io, "/dir/child", b"payload").expect("write child");
        write::mkdir_io(&mut io, "/dir", "sub").expect("mkdir /dir/sub");
    }
    write::write_ea(
        Path::new(&img),
        "/dir",
        b"system.posix_acl_default",
        b"policy",
        0,
    )
    .unwrap();
    for (operation, err) in [
        (
            "unlink",
            fs.unlink_with("/dir/child", &config).expect_err(
                "a configured delete must not ignore an unevaluated policy attribute on the parent directory",
            ),
        ),
        (
            "rmdir",
            fs.rmdir_with("/dir/sub", &config).expect_err(
                "a configured directory delete must not ignore an unevaluated policy attribute on the parent directory",
            ),
        ),
    ] {
        assert_eq!(err.kind(), Kind::Refused, "{operation}: {}", err.message());
        assert!(
            err.message().contains("system.posix_acl_default"),
            "{operation}: the refusal names the attribute: {}",
            err.message()
        );
    }
    assert!(
        fs.stat("/dir/child").is_ok(),
        "a refused unlink leaves the file in place"
    );
    assert!(
        fs.stat("/dir/sub").is_ok(),
        "a refused rmdir leaves the directory in place"
    );
    write::remove_ea(Path::new(&img), "/dir", b"system.posix_acl_default").unwrap();
    fs.unlink_with("/dir/child", &config)
        .expect("removing the policy attribute restores the configured unlink");
    fs.rmdir_with("/dir/sub", &config)
        .expect("removing the policy attribute restores the configured rmdir");
    assert!(fs.stat("/dir/child").is_err());
    assert!(fs.stat("/dir/sub").is_err());
}

#[test]
fn a_token_only_configured_access_refuses_a_malformed_explicit_lxmod() {
    let img = volume("malformed_lxmod_token_only");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let mut buf = [0u8; 64];
    assert_eq!(
        fs.read_file_with("/file", 0, &mut buf, &config).unwrap(),
        7,
        "without a malformed $LXMOD the native DACL allows the token"
    );
    assert_eq!(fs.stat_with("/file", &config).unwrap().size, 7);

    fs.write_ea("/file", b"$LXMOD", &[0x77, 0x77, 0x77], 0)
        .expect("write a three-byte $LXMOD label");
    for (operation, err) in [
        (
            "stat",
            fs.stat_with("/file", &config)
                .map(|_| ())
                .expect_err("configured stat must not ignore a malformed explicit $LXMOD"),
        ),
        (
            "read",
            fs.read_file_with("/file", 0, &mut buf, &config)
                .map(|_| ())
                .expect_err("configured read must not ignore a malformed explicit $LXMOD"),
        ),
        (
            "truncate",
            fs.truncate_with("/file", 3, &config)
                .map(|_| ())
                .expect_err("configured truncate must not ignore a malformed explicit $LXMOD"),
        ),
    ] {
        assert_eq!(err.kind(), Kind::Refused, "{operation}: {}", err.message());
        assert!(
            err.message().contains("$LXMOD"),
            "{operation}: the refusal names $LXMOD: {}",
            err.message()
        );
    }
    assert_eq!(
        fs.stat("/file").unwrap().size,
        7,
        "a refusal leaves the file unchanged"
    );
    assert_eq!(
        fs.stat("/file").unwrap().mode,
        0o100000,
        "the default path still reports the malformed $LXMOD as type bits only"
    );
    assert_eq!(
        fs.read_file("/file", 0, &mut buf)
            .expect("the default path leaves the native descriptor and $LXMOD alone"),
        7
    );

    fs.write_ea("/file", b"$LXMOD", &0o040_600u32.to_le_bytes(), 0)
        .expect("write a directory-typed $LXMOD on a regular file");
    let err = fs
        .stat_with("/file", &config)
        .expect_err("configured stat must not ignore a kind-mismatched explicit $LXMOD");
    assert_eq!(err.kind(), Kind::Refused, "{}", err.message());
    assert!(err.message().contains("$LXMOD"), "{}", err.message());

    fs.write_ea("/file", b"$LXMOD", &0o100_640u32.to_le_bytes(), 0)
        .expect("restore a valid explicit mode");
    assert_eq!(
        fs.stat_with("/file", &config).unwrap().mode,
        0o100640,
        "a valid explicit mode is reported and the token-only access is allowed again"
    );
    assert_eq!(fs.read_file_with("/file", 0, &mut buf, &config).unwrap(), 7);
}

#[test]
fn a_malformed_wsl_attribute_is_refused_by_name_without_hiding_a_valid_explicit_mode() {
    let img = volume("malformed_wsl_attribute");
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(
            0,
            0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            &everyone_sid(),
        )],
    );
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let mut buf = [0u8; 64];
    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: Some(0o100_640),
        },
    )
    .expect("set unix metadata");
    assert_eq!(fs.stat("/file").unwrap().mode, 0o100640);
    assert_eq!(fs.read_file_with("/file", 0, &mut buf, &config).unwrap(), 7);

    let cases: [(&[u8], Vec<u8>); 3] = [
        (b"$LXUID", 1000u32.to_le_bytes().to_vec()),
        (b"$LXGID", 100u32.to_le_bytes().to_vec()),
        (b"$LXDEV", 0u32.to_le_bytes().to_vec()),
    ];
    for (name, valid) in cases {
        let label = String::from_utf8_lossy(name).into_owned();
        fs.write_ea("/file", name, &[0xaa, 0xbb, 0xcc], 0)
            .expect("write a malformed WSL attribute");
        assert_eq!(
            fs.stat("/file").unwrap().mode,
            0o100640,
            "{label}: a malformed other WSL attribute must not discard the valid explicit $LXMOD"
        );
        let err = fs
            .stat_with("/file", &config)
            .expect_err("configured stat must refuse a malformed WSL attribute explicitly");
        assert_eq!(err.kind(), Kind::Refused, "{label}: {}", err.message());
        assert!(
            err.message().contains(&label),
            "{label}: the refusal names the malformed attribute: {}",
            err.message()
        );
        let err = fs
            .read_file_with("/file", 0, &mut buf, &config)
            .expect_err("configured access must refuse a malformed WSL attribute explicitly");
        assert_eq!(err.kind(), Kind::Refused, "{label}: {}", err.message());
        assert!(
            err.message().contains(&label),
            "{label}: the refusal names the malformed attribute: {}",
            err.message()
        );
        fs.write_ea("/file", name, &valid, 0)
            .expect("restore the valid WSL attribute");
    }
    assert_eq!(
        fs.stat_with("/file", &config).unwrap().mode,
        0o100640,
        "valid WSL attributes leave the configured access and explicit mode in force"
    );
    assert_eq!(fs.read_file_with("/file", 0, &mut buf, &config).unwrap(), 7);
}

#[test]
fn a_token_only_configured_security_descriptor_edit_refuses_an_unsupported_linux_policy_attribute()
{
    let img = volume("security_edit_policy_token_only");
    let edit_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[edit_ace]);
    attach_descriptor(&img, "/file", &sd);
    let config = AccessConfig::default().with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();
    let current = || sds::file_descriptor(Path::new(&img), "/file").expect("read descriptor");
    let protect = [Edit::SetDaclProtected(true)];
    let unprotect = [Edit::SetDaclProtected(false)];

    fs.edit_security_descriptor_with("/file", &protect, &config)
        .expect("without a Linux policy attribute the native DACL allows the token's edit");
    let protected = current();
    fs.edit_security_descriptor_with("/file", &unprotect, &config)
        .expect("the native DACL allows the token's reverse edit");
    assert_eq!(
        current(),
        sd,
        "the descriptor is back to its original bytes"
    );

    write::write_ea(
        Path::new(&img),
        "/file",
        b"security.capability",
        b"policy",
        0,
    )
    .unwrap();
    let err = fs
        .edit_security_descriptor_with("/file", &protect, &config)
        .expect_err("a configured token-only descriptor edit must not ignore an unevaluated Linux policy attribute");
    assert_eq!(err.kind(), Kind::Refused, "{}", err.message());
    assert!(
        err.message().contains("security.capability"),
        "the refusal names the attribute: {}",
        err.message()
    );
    assert_eq!(
        current(),
        sd,
        "a refused descriptor edit with an unevaluated policy attribute leaves $Secure and the file unchanged"
    );

    fs.edit_security_descriptor("/file", &protect)
        .expect("the default path leaves the native descriptor and the policy attribute alone");
    assert_eq!(
        current(),
        protected,
        "the default edit is still applied with the policy attribute present"
    );
    assert!(
        write::list_ea_keys(Path::new(&img), "/file")
            .unwrap()
            .iter()
            .any(|name| name.eq_ignore_ascii_case(b"security.capability")),
        "the default edit leaves the attribute alone"
    );

    write::remove_ea(Path::new(&img), "/file", b"security.capability").unwrap();
    fs.edit_security_descriptor_with("/file", &unprotect, &config)
        .expect("removing the policy attribute restores the native DACL decision");
    assert_eq!(
        current(),
        sd,
        "the configured edit is applied again and restores the original descriptor bytes"
    );
    assert!(!write::list_ea_keys(Path::new(&img), "/file")
        .unwrap()
        .iter()
        .any(|name| name.eq_ignore_ascii_case(b"security.capability")));
}

#[test]
fn configured_hard_link_enforces_the_explicit_unix_mode_with_the_native_dacl() {
    let img = volume("hard_link_mode_together");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let owner = AccessConfig::default()
        .with_mapping(
            SidMapping::new()
                .with_user(0, root_user)
                .with_group(0, root_group)
                .with_user(1000, mapped_user())
                .with_group(100, mapped_group()),
        )
        .with_token(token_for_user(mapped_user()));
    let create_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &create_sd);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_755),
        },
    )
    .expect("set root metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.link_with("/file", "/", "hard", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "POSIX hard-link creation needs write and execute on the target parent directory, and the other class has no write bit"
    );
    assert!(
        fs.stat("/hard").is_err(),
        "a refused hard link leaves no name behind"
    );

    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o040_777),
        },
    )
    .expect("set world-writable root mode");
    fs.link_with("/file", "/", "hard", &owner).expect(
        "the parent's write and execute bits and the native FILE_ADD_FILE right allow linking",
    );
    assert_eq!(
        fs.stat("/hard").unwrap().link_count,
        2,
        "the hard link shares the source file record"
    );
    let mut buf = [0u8; 16];
    let n = fs.read_file("/hard", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"payload");

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/", &read_only);
    assert_eq!(
        fs.link_with("/file", "/", "denied", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "the parent's mode allows linking, but the native DACL does not grant FILE_ADD_FILE"
    );
    assert!(fs.stat("/denied").is_err());
    fs.link("/file", "/", "default")
        .expect("without a mapping and token the default hard-link path is unchanged");
    assert!(fs.stat("/default").is_ok());
}

#[test]
fn configured_reparse_point_edits_enforce_the_explicit_unix_mode_with_the_native_dacl() {
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const REPARSE_TAG: u32 = 0xA000_000C;

    let img = volume("reparse_point_edit_mode_together");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o100_600),
            },
        )
        .expect("set unix metadata");
    }
    let write_attributes_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_WRITE_ATTRIBUTES,
        &everyone_sid(),
    );
    let sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[write_attributes_ace],
    );
    attach_descriptor(&img, "/file", &sd);

    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping.clone())
        .with_token(token_for_user(mapped_user()));
    let other = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(other_user()));

    let fs = Filesystem::mount(&img).unwrap();
    let reparse = |img: &str| {
        write::read_reparse_point(Path::new(img), "/file")
            .expect("read reparse point")
            .map(|rp| (rp.reparse_tag, rp.data))
    };
    assert_eq!(reparse(&img), None);

    fs.write_reparse_point_with("/file", REPARSE_TAG, b"owner", &other)
        .expect_err("the other class has no mode write bit");
    assert_eq!(
        reparse(&img),
        None,
        "a refused reparse-point write leaves no reparse point"
    );

    fs.write_reparse_point_with("/file", REPARSE_TAG, b"owner", &owner)
        .expect("the mapped owner's write bit and the native FILE_WRITE_ATTRIBUTES right both allow writing the reparse point");
    assert_eq!(reparse(&img), Some((REPARSE_TAG, b"owner".to_vec())));

    fs.remove_reparse_point_with("/file", &other)
        .expect_err("the other class has no mode write bit");
    assert!(
        reparse(&img).is_some(),
        "a refused reparse-point removal leaves the reparse point in place"
    );

    let write_data_ace = ace(0, 0, FILE_GENERIC_READ | FILE_WRITE_DATA, &everyone_sid());
    let write_data_sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_data_ace]);
    attach_descriptor(&img, "/file", &write_data_sd);
    fs.remove_reparse_point_with("/file", &owner)
        .expect("the native FILE_WRITE_DATA right also allows removing a reparse point, as Windows' FSCTL gate accepts either right");
    assert_eq!(reparse(&img), None);

    fs.write_reparse_point_with("/file", REPARSE_TAG, b"again", &owner)
        .expect("the native FILE_WRITE_DATA right also allows writing a reparse point");
    assert_eq!(reparse(&img), Some((REPARSE_TAG, b"again".to_vec())));

    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    attach_descriptor(&img, "/file", &read_only);
    fs.write_reparse_point_with("/file", REPARSE_TAG, b"denied", &owner)
        .expect_err(
            "the mode grants write to the owner, but the native DACL grants neither FILE_WRITE_DATA nor FILE_WRITE_ATTRIBUTES",
        );
    assert_eq!(
        reparse(&img),
        Some((REPARSE_TAG, b"again".to_vec())),
        "a refused native-DACL reparse-point write leaves the reparse point unchanged"
    );
    fs.remove_reparse_point_with("/file", &owner)
        .expect_err(
            "the mode grants write to the owner, but the native DACL grants neither FILE_WRITE_DATA nor FILE_WRITE_ATTRIBUTES",
        );
    assert_eq!(
        reparse(&img),
        Some((REPARSE_TAG, b"again".to_vec())),
        "a refused native-DACL reparse-point removal leaves the reparse point unchanged"
    );

    fs.remove_reparse_point("/file").expect(
        "without a mapping and token the default removal path enforces no POSIX mode or DACL",
    );
    assert_eq!(reparse(&img), None);
    fs.write_reparse_point("/file", REPARSE_TAG, b"default")
        .expect(
            "without a mapping and token the default write path enforces no POSIX mode or DACL",
        );
    assert_eq!(reparse(&img), Some((REPARSE_TAG, b"default".to_vec())));
}

#[test]
fn configured_unix_metadata_ownership_edits_strip_set_id_bits() {
    let img = volume("unix_metadata_ownership_strips");
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::set_unix_metadata_io(
            &mut io,
            "/file",
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o106_755),
            },
        )
        .expect("set unix metadata");
    }
    let p = Path::new(&img);
    write::write_ea(p, "/file", b"USER.KEEP", b"kept", 0).expect("unrelated ea");
    let write_ea_ace = ace(
        0,
        0,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_WRITE_EA,
        &everyone_sid(),
    );
    let sd = descriptor(&descriptor_owner(), &descriptor_group(), &[write_ea_ace]);
    attach_descriptor(&img, "/file", &sd);
    let mapping = SidMapping::new()
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group())
        .with_user(1001, other_user());
    let owner = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(mapped_user()));
    let fs = Filesystem::mount(&img).unwrap();

    fs.set_unix_metadata_with(
        "/file",
        &UnixMetadata {
            uid: None,
            gid: None,
            mode: Some(0o106_750),
        },
        &owner,
    )
    .expect("a mode-only edit is allowed");
    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap().mode,
        Some(0o106_750),
        "a mode-only edit keeps the explicit set-ID bits"
    );

    fs.set_unix_metadata_with(
        "/file",
        &UnixMetadata {
            uid: Some(1001),
            gid: None,
            mode: None,
        },
        &owner,
    )
    .expect("an ownership edit is allowed");
    let meta = write::read_unix_metadata(p, "/file").unwrap();
    assert_eq!(meta.uid, Some(1001));
    assert_eq!(
        meta.mode,
        Some(0o100_750),
        "an ownership change strips set-user-ID and group-executable set-group-ID from $LXMOD, as Linux chown does"
    );
    let eas = write::list_eas(p, "/file").unwrap();
    assert!(
        eas.iter()
            .any(|ea| ea.name == b"USER.KEEP" && ea.value == b"kept"),
        "unrelated EAs survive the ownership edit"
    );
}

#[test]
fn configured_rename_replace_requires_delete_on_the_replaced_entry() {
    let img = volume("rename_replace_delete");
    let root_user = sid(&[21, 1, 2, 3, 1], 5);
    let root_group = sid(&[21, 1, 2, 3, 2], 5);
    let mapping = SidMapping::new()
        .with_user(0, root_user)
        .with_group(0, root_group)
        .with_user(1000, mapped_user())
        .with_group(100, mapped_group());
    let owner = AccessConfig::default()
        .with_mapping(mapping)
        .with_token(token_for_user(mapped_user()));
    let parent_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | 0x2 | 0x4, &everyone_sid())],
    );
    let delete_sd = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ | DELETE, &everyone_sid())],
    );
    let read_only = descriptor(
        &descriptor_owner(),
        &descriptor_group(),
        &[ace(0, 0, FILE_GENERIC_READ, &everyone_sid())],
    );
    {
        let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
        write::create_file_io(&mut io, "/", "dest").expect("create destination");
        write::write_resident_contents_io(&mut io, "/dest", b"old").expect("write destination");
    }
    attach_descriptor(&img, "/", &parent_sd);
    attach_descriptor(&img, "/file", &delete_sd);
    attach_descriptor(&img, "/dest", &read_only);
    write::set_unix_metadata(
        Path::new(&img),
        "/",
        &UnixMetadata {
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o040_777),
        },
    )
    .expect("world-writable root");
    write::set_unix_metadata(
        Path::new(&img),
        "/file",
        &UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: Some(0o100_600),
        },
    )
    .expect("set source metadata");

    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.rename_replace_with("/file", "dest", &owner)
            .unwrap_err()
            .kind(),
        Kind::Refused,
        "replacing an entry needs DELETE on the entry being replaced, and that entry's DACL does not grant it"
    );
    assert!(
        fs.stat("/file").is_ok(),
        "a refused replacing rename leaves the source in place"
    );
    let mut kept = [0u8; 3];
    assert_eq!(fs.read_file("/dest", 0, &mut kept).unwrap(), 3);
    assert_eq!(&kept, b"old");

    attach_descriptor(&img, "/dest", &delete_sd);
    fs.rename_replace_with("/file", "dest", &owner)
        .expect("both entries grant DELETE and the parent grants create");
    assert!(fs.stat("/file").is_err());
    let mut data = [0u8; 7];
    assert_eq!(fs.read_file("/dest", 0, &mut data).unwrap(), 7);
    assert_eq!(&data, b"payload");

    fs.rename_replace("/dest", "default")
        .expect("the unconfigured replacing rename path is unchanged");
    assert!(fs.stat("/default").is_ok());
}
