//! Linux owner, group and mode in WSL's `$LXUID`, `$LXGID` and `$LXMOD`
//! (#1195, part of #599), through the write API on a fresh volume.
//!
//! These prove the API keeps what it is given and refuses what it cannot
//! store. Whether the bytes are WSL's is graded by Linux's ntfs3 in
//! `tests/kernel_ntfs3.rs`.

use crate::common;

use std::path::Path;

use fs_ntfs::block_io::PathIo;
use fs_ntfs::error::Kind;
use fs_ntfs::facade::Filesystem;
use fs_ntfs::unix_metadata::UnixMetadata;
use fs_ntfs::{mkfs, write};

const VOLUME_BYTES: u64 = 16 << 20;

/// A fresh volume holding `/file`, with another EA, and `/dir`.
fn volume(name: &str) -> String {
    let img = common::temp_image_path(format!("unix_metadata_{name}"));
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(VOLUME_BYTES))
        .expect("create image");
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
    mkfs::format_filesystem(&mut io, VOLUME_BYTES, 4096, 1024, None, Some(1)).expect("mkfs");
    write::create_file_io(&mut io, "/", "file").expect("create");
    write::write_ea_io(&mut io, "/file", b"USER.KEEP", b"kept", 0).expect("ea");
    write::mkdir_io(&mut io, "/", "dir").expect("mkdir");
    img
}

fn meta(uid: Option<u32>, gid: Option<u32>, mode: Option<u32>) -> UnixMetadata {
    UnixMetadata { uid, gid, mode }
}

#[test]
fn owner_group_and_mode_read_back_as_written() {
    let img = volume("round_trip");
    let p = Path::new(&img);
    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap(),
        meta(None, None, None)
    );

    write::set_unix_metadata(p, "/file", &meta(Some(1000), Some(100), Some(0o640))).unwrap();
    write::set_unix_metadata(p, "/dir", &meta(Some(0), Some(0), Some(0o1777))).unwrap();

    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap(),
        meta(Some(1000), Some(100), Some(0o100_640))
    );
    assert_eq!(
        write::read_unix_metadata(p, "/dir").unwrap(),
        meta(Some(0), Some(0), Some(0o041_777))
    );
    let fs = Filesystem::mount(&img).unwrap();
    assert_eq!(
        fs.unix_metadata("/file").unwrap(),
        meta(Some(1000), Some(100), Some(0o100_640))
    );
}

#[test]
fn the_values_are_stored_as_wsl_names_them() {
    let img = volume("names");
    let p = Path::new(&img);
    write::set_unix_metadata(
        p,
        "/file",
        &meta(Some(0x0102_0304), Some(7), Some(0o100_600)),
    )
    .unwrap();
    let eas = write::list_eas(p, "/file").unwrap();
    let value = |name: &[u8]| {
        eas.iter()
            .find(|ea| ea.name == name)
            .unwrap_or_else(|| panic!("{} missing", String::from_utf8_lossy(name)))
            .clone()
    };
    assert_eq!(value(b"$LXUID").value, [4, 3, 2, 1]);
    assert_eq!(value(b"$LXGID").value, 7u32.to_le_bytes());
    assert_eq!(value(b"$LXMOD").value, 0o100_600u32.to_le_bytes());
    assert!(eas
        .iter()
        .filter(|ea| ea.name.starts_with(b"$LX"))
        .all(|ea| ea.flags == 0));
    assert_eq!(value(b"USER.KEEP").value, b"kept", "another EA is kept");
}

#[test]
fn an_unset_field_keeps_its_value() {
    let img = volume("partial");
    let p = Path::new(&img);
    write::set_unix_metadata(p, "/file", &meta(Some(1), Some(2), Some(0o600))).unwrap();
    write::set_unix_metadata(p, "/file", &meta(None, Some(20), None)).unwrap();
    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap(),
        meta(Some(1), Some(20), Some(0o100_600))
    );
}

#[test]
fn the_native_security_descriptor_is_untouched() {
    let img = volume("descriptor");
    let p = Path::new(&img);
    let before = write::read_security_id(p, "/file").unwrap();
    write::set_unix_metadata(p, "/file", &meta(Some(1000), Some(1000), Some(0o600))).unwrap();
    assert_eq!(write::read_security_id(p, "/file").unwrap(), before);
}

#[test]
fn a_mode_that_cannot_be_stored_is_refused_and_nothing_is_written() {
    let img = volume("refused");
    let p = Path::new(&img);
    let cases: [(&str, u32, Kind); 5] = [
        ("/file", 0o040_755, Kind::Invalid),
        ("/dir", 0o100_644, Kind::Invalid),
        ("/file", 0o020_644, Kind::Refused),
        ("/file", 0o010_644, Kind::Refused),
        ("/file", 0o1_000_644, Kind::Invalid),
    ];
    for (path, mode, kind) in cases {
        let err = write::set_unix_metadata(p, path, &meta(Some(5), None, Some(mode))).unwrap_err();
        assert_eq!(err.kind(), kind, "{path} mode {mode:#o}: {}", err.message());
        assert_eq!(
            write::read_unix_metadata(p, path).unwrap(),
            meta(None, None, None),
            "{path} mode {mode:#o}: nothing is written when the mode is refused"
        );
    }
    assert_eq!(
        write::set_unix_metadata(p, "/file", &meta(None, None, None))
            .unwrap_err()
            .kind(),
        Kind::Invalid
    );
}

#[test]
fn a_mode_on_a_reparse_point_is_refused() {
    let img = volume("reparse");
    let p = Path::new(&img);
    write::create_symlink(p, "/", "link", "file", true).unwrap();
    let err = write::set_unix_metadata(p, "/link", &meta(None, None, Some(0o777))).unwrap_err();
    assert_eq!(err.kind(), Kind::Refused, "{}", err.message());
    write::set_unix_metadata(p, "/link", &meta(Some(9), Some(9), None)).unwrap();
}

#[test]
fn a_value_of_the_wrong_length_is_refused_by_name() {
    let img = volume("short");
    let p = Path::new(&img);
    write::write_ea(p, "/file", b"$LXGID", &[1, 0], 0).unwrap();
    let err = write::read_unix_metadata(p, "/file").unwrap_err();
    assert!(err.message().contains("$LXGID"), "{}", err.message());
}

#[test]
fn a_wsl_special_files_stat_and_mode_update_agree_with_its_reparse_tag() {
    use fs_ntfs::facade::FileType;
    use fs_ntfs::unix_metadata::SpecialKind;

    let img = volume("special_stat");
    let p = Path::new(&img);
    let cases: [(&str, SpecialKind, u32, u32, u32); 5] = [
        ("fifo", SpecialKind::Fifo, 0, 0, 0o640),
        ("socket", SpecialKind::Socket, 0, 0, 0o644),
        ("chr", SpecialKind::CharacterDevice, 1, 3, 0o600),
        ("blk", SpecialKind::BlockDevice, 8, 1, 0o660),
        ("whiteout", SpecialKind::CharacterDevice, 0, 0, 0o000),
    ];
    for (name, kind, major, minor, mode) in cases {
        write::create_special(p, "/", name, kind, major, minor, mode).unwrap();
    }
    let fs = Filesystem::mount(&img).unwrap();
    for (name, kind, _, _, mode) in cases {
        let path = format!("/{name}");
        let st = fs.stat(&path).unwrap();
        assert_eq!(
            st.file_type,
            FileType::Other,
            "{path} is a WSL special file, not a regular file"
        );
        assert_eq!(
            st.mode,
            (kind.type_bits() | mode) as u16,
            "{path} reports its WSL kind and permission bits"
        );
    }

    // Updating a special file's mode is allowed only when it agrees with the
    // reparse tag; a mismatched kind is refused and changes nothing.
    write::set_unix_metadata(p, "/fifo", &meta(None, None, Some(0o010_600)))
        .expect("the FIFO's explicit mode names its own kind");
    assert_eq!(
        write::read_unix_metadata(p, "/fifo").unwrap().mode,
        Some(0o010_600)
    );
    let err = write::set_unix_metadata(p, "/fifo", &meta(None, None, Some(0o060_600)))
        .expect_err("a block-device mode on a FIFO is refused");
    assert_eq!(err.kind(), Kind::Invalid, "{}", err.message());
    assert_eq!(
        write::read_unix_metadata(p, "/fifo").unwrap().mode,
        Some(0o010_600)
    );
}

#[test]
fn inode_flags_are_stored_in_the_documented_attribute_and_unknown_bits_refused() {
    use fs_ntfs::unix_metadata::InodeFlags;

    let img = volume("inode_flags");
    let p = Path::new(&img);
    let before = write::read_security_id(p, "/file").unwrap();
    assert_eq!(write::read_inode_flags(p, "/file").unwrap(), None);

    let both = InodeFlags {
        immutable: true,
        append_only: true,
    };
    write::set_inode_flags(p, "/file", both).unwrap();
    assert_eq!(write::read_inode_flags(p, "/file").unwrap(), Some(both));
    let eas = write::list_eas(p, "/file").unwrap();
    let stored = eas
        .iter()
        .find(|ea| ea.name == b"$LINUXFLAGS")
        .expect("the inode flags are stored in $LINUXFLAGS");
    assert_eq!(stored.value, 3u32.to_le_bytes());
    assert!(eas
        .iter()
        .all(|ea| !ea.name.eq_ignore_ascii_case(b"$LXFLAGS")));
    assert_eq!(
        eas.iter()
            .find(|ea| ea.name == b"USER.KEEP")
            .map(|ea| ea.value.as_slice()),
        Some(b"kept".as_slice()),
        "an unrelated EA is kept"
    );
    assert_eq!(
        write::read_security_id(p, "/file").unwrap(),
        before,
        "the native security descriptor is untouched"
    );

    // Setting flags replaces an older $LXFLAGS store instead of leaving two
    // stores that could disagree.
    write::write_ea(p, "/file", b"$LXFLAGS", &1u32.to_le_bytes(), 0).unwrap();
    let only_append = InodeFlags {
        immutable: false,
        append_only: true,
    };
    write::set_inode_flags(p, "/file", only_append).unwrap();
    assert_eq!(
        write::read_inode_flags(p, "/file").unwrap(),
        Some(only_append)
    );
    assert!(write::list_eas(p, "/file")
        .unwrap()
        .iter()
        .all(|ea| !ea.name.eq_ignore_ascii_case(b"$LXFLAGS")));

    // A wrong length is refused by name.
    write::write_ea(p, "/file", b"$LINUXFLAGS", &[1, 0], 0).unwrap();
    let err = write::read_inode_flags(p, "/file").unwrap_err();
    assert!(err.message().contains("$LINUXFLAGS"), "{}", err.message());

    // A bit this crate does not store is refused rather than silently kept.
    write::write_ea(p, "/file", b"$LINUXFLAGS", &4u32.to_le_bytes(), 0).unwrap();
    assert_eq!(
        write::read_inode_flags(p, "/file").unwrap_err().kind(),
        Kind::Refused
    );
    assert_eq!(InodeFlags::from_bits(4).unwrap_err().kind(), Kind::Refused);

    // Two stores that disagree are refused rather than one silently winning.
    write::write_ea(p, "/file", b"$LXFLAGS", &1u32.to_le_bytes(), 0).unwrap();
    write::write_ea(p, "/file", b"$LINUXFLAGS", &2u32.to_le_bytes(), 0).unwrap();
    assert_eq!(
        write::read_inode_flags(p, "/file").unwrap_err().kind(),
        Kind::Invalid
    );
}

#[test]
fn security_capability_and_selinux_labels_round_trip_byte_for_byte() {
    let img = volume("security_eas");
    let p = Path::new(&img);
    let before = write::read_security_id(p, "/file").unwrap();

    assert_eq!(write::read_security_capability(p, "/file").unwrap(), None);
    assert_eq!(write::read_security_selinux(p, "/file").unwrap(), None);

    // A revision 2 capability with the effective flag and one permitted bit.
    let mut capability = vec![0u8; 20];
    capability[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    capability[4..8].copy_from_slice(&1u32.to_le_bytes());
    write::set_security_capability(p, "/file", &capability).unwrap();
    assert_eq!(
        write::read_security_capability(p, "/file").unwrap(),
        Some(capability.clone())
    );

    let label = b"unconfined_u:object_r:user_home_t:s0\0";
    write::set_security_selinux(p, "/file", label).unwrap();
    assert_eq!(
        write::read_security_selinux(p, "/file").unwrap(),
        Some(label.to_vec())
    );

    // Both are stored under their documented EA names, keeping unrelated EAs
    // and the native security descriptor.
    let eas = write::list_eas(p, "/file").unwrap();
    assert_eq!(
        eas.iter()
            .find(|ea| ea.name == b"security.capability")
            .map(|ea| ea.value.as_slice()),
        Some(capability.as_slice())
    );
    assert_eq!(
        eas.iter()
            .find(|ea| ea.name == b"security.selinux")
            .map(|ea| ea.value.as_slice()),
        Some(label.as_slice())
    );
    assert_eq!(
        eas.iter()
            .find(|ea| ea.name == b"USER.KEEP")
            .map(|ea| ea.value.as_slice()),
        Some(b"kept".as_slice())
    );
    assert_eq!(write::read_security_id(p, "/file").unwrap(), before);

    // A revision 3 capability (with its root id) round-trips too.
    let mut capability_v3 = vec![0u8; 24];
    capability_v3[..4].copy_from_slice(&0x0300_0000u32.to_le_bytes());
    capability_v3[4..8].copy_from_slice(&1000u32.to_le_bytes());
    capability_v3[8..16].copy_from_slice(&0x10u64.to_le_bytes());
    write::set_security_capability(p, "/file", &capability_v3).unwrap();
    assert_eq!(
        write::read_security_capability(p, "/file").unwrap(),
        Some(capability_v3.clone())
    );

    // Malformed capabilities are refused before writing and leave the stored
    // one unchanged.
    let mut bad_flag = capability_v3.clone();
    bad_flag[..4].copy_from_slice(&0x0200_0002u32.to_le_bytes());
    for bad in [
        Vec::new(),
        vec![0u8; 19],
        vec![0u8; 20],
        vec![0u8; 24],
        bad_flag,
    ] {
        let err = write::set_security_capability(p, "/file", &bad).unwrap_err();
        assert_eq!(err.kind(), Kind::Invalid, "{}", err.message());
    }
    let err = write::set_security_capability(p, "/file", &[0u8; 24]).unwrap_err();
    assert!(
        err.message().contains("security.capability"),
        "{}",
        err.message()
    );
    assert_eq!(
        write::read_security_capability(p, "/file").unwrap(),
        Some(capability_v3)
    );

    // An empty label or one with an embedded NUL is refused unchanged.
    for bad in [&b""[..], &b"a\0b"[..], &b"a\0b\0"[..]] {
        let err = write::set_security_selinux(p, "/file", bad).unwrap_err();
        assert_eq!(err.kind(), Kind::Invalid, "{}", err.message());
    }
    assert_eq!(
        write::read_security_selinux(p, "/file").unwrap(),
        Some(label.to_vec())
    );

    // A malformed stored value is refused by name on read.
    write::write_ea(p, "/file", b"security.capability", &[0u8; 20], 0).unwrap();
    let err = write::read_security_capability(p, "/file").unwrap_err();
    assert_eq!(err.kind(), Kind::Invalid);
    assert!(
        err.message().contains("security.capability"),
        "{}",
        err.message()
    );

    write::write_ea(p, "/file", b"security.selinux", b"a\0b", 0).unwrap();
    let err = write::read_security_selinux(p, "/file").unwrap_err();
    assert_eq!(err.kind(), Kind::Invalid);
    assert!(
        err.message().contains("security.selinux"),
        "{}",
        err.message()
    );
}
