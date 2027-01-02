//! Versioned, checksummed WSL metadata manifests: snapshot, prune and
//! restore bound to volume serial, sequence-bearing file reference and
//! creation identity (#603, ACCESS-11).

use crate::common;

use std::path::Path;

use fs_ntfs::block_io::PathIo;
use fs_ntfs::facade::Filesystem;
use fs_ntfs::metadata_manifest as manifest;
use fs_ntfs::unix_metadata::{SpecialKind, UnixMetadata};
use fs_ntfs::{mkfs, write};

const VOLUME_BYTES: u64 = 16 << 20;

fn volume(name: &str) -> String {
    let img = common::temp_image_path(format!("metadata_manifest_{name}"));
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(VOLUME_BYTES))
        .expect("create image");
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open");
    mkfs::format_filesystem(&mut io, VOLUME_BYTES, 4096, 1024, None, Some(1)).expect("mkfs");
    write::create_file_io(&mut io, "/", "file").expect("create file");
    write::write_ea_io(&mut io, "/file", b"USER.KEEP", b"kept", 0).expect("unrelated ea");
    write::mkdir_io(&mut io, "/", "dir").expect("mkdir");
    write::create_file_io(&mut io, "/dir", "child").expect("create child");
    img
}

fn meta(uid: Option<u32>, gid: Option<u32>, mode: Option<u32>) -> UnixMetadata {
    UnixMetadata { uid, gid, mode }
}

fn seed_metadata(p: &Path) {
    write::set_unix_metadata(p, "/file", &meta(Some(1000), Some(100), Some(0o640))).unwrap();
    write::set_unix_metadata(p, "/dir", &meta(Some(0), Some(0), Some(0o1777))).unwrap();
    write::set_unix_metadata(p, "/dir/child", &meta(Some(501), Some(20), Some(0o600))).unwrap();
}

fn strip_metadata(p: &Path, path: &str) {
    for name in [b"$LXUID".as_slice(), b"$LXGID", b"$LXMOD"] {
        if write::list_eas(p, path)
            .unwrap()
            .iter()
            .any(|ea| ea.name == name)
        {
            write::remove_ea(p, path, name).unwrap();
        }
    }
}

fn image_bytes(img: &str) -> common::ImageBytes {
    common::ImageBytes::snapshot(img).unwrap()
}

#[test]
fn a_manifest_round_trips_and_restores_only_missing_metadata() {
    let img = volume("restore");
    let p = Path::new(&img);
    seed_metadata(p);
    let before = manifest::snapshot(p, "/").unwrap();
    assert_eq!(
        before.entries.len(),
        3,
        "file, dir and child are snapshotted"
    );
    let encoded = manifest::encode(&before).unwrap();
    assert_eq!(manifest::decode(&encoded).unwrap(), before);

    // A Windows visit strips the supported EAs; unrelated EAs stay.
    strip_metadata(p, "/file");
    strip_metadata(p, "/dir/child");
    // A deliberate update on /dir keeps its explicit mode while losing its ids.
    write::remove_ea(p, "/dir", b"$LXUID").unwrap();
    write::remove_ea(p, "/dir", b"$LXGID").unwrap();
    write::set_unix_metadata(p, "/dir", &meta(None, None, Some(0o700))).unwrap();

    let report = manifest::restore_bytes(p, &encoded).unwrap();
    assert_eq!(report.restored.len(), 3);
    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap(),
        meta(Some(1000), Some(100), Some(0o100_640))
    );
    assert_eq!(
        write::read_unix_metadata(p, "/dir/child").unwrap(),
        meta(Some(501), Some(20), Some(0o100_600))
    );
    assert_eq!(
        write::read_unix_metadata(p, "/dir").unwrap(),
        meta(Some(0), Some(0), Some(0o040_700)),
        "a present mode is a deliberate update and is not replaced"
    );
    let eas = write::list_eas(p, "/file").unwrap();
    assert!(eas
        .iter()
        .any(|ea| ea.name == b"USER.KEEP" && ea.value == b"kept"));

    // A second restore finds every field present and writes nothing.
    let again = manifest::restore(p, &before).unwrap();
    assert!(again.restored.is_empty());
    assert_eq!(again.already_present.len(), 3);
}

#[test]
fn a_damaged_manifest_is_refused_without_writing() {
    let img = volume("damaged");
    let p = Path::new(&img);
    seed_metadata(p);
    let m = manifest::snapshot(p, "/").unwrap();
    let encoded = manifest::encode(&m).unwrap();
    strip_metadata(p, "/file");
    let unchanged = image_bytes(&img);

    // Checksum, version, truncation, trailing bytes and a missing format.
    let mut bad = encoded.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    assert!(manifest::decode(&bad).is_err());
    assert!(manifest::restore_bytes(p, &bad).is_err());

    let mut version = encoded.clone();
    version[8..12].copy_from_slice(&(manifest::MANIFEST_VERSION + 1).to_le_bytes());
    assert!(manifest::decode(&version).is_err());

    assert!(manifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(manifest::decode(&trailing).is_err());
    assert!(manifest::decode(b"not a metadata manifest").is_err());

    assert_eq!(
        image_bytes(&img),
        unchanged,
        "a refused manifest writes nothing"
    );
}

#[test]
fn tampered_volume_serial_sequence_or_creation_identity_is_refused() {
    let img = volume("identity");
    let p = Path::new(&img);
    seed_metadata(p);
    let m = manifest::snapshot(p, "/").unwrap();
    strip_metadata(p, "/file");
    let unchanged = image_bytes(&img);

    let mut serial = m.clone();
    serial.volume_serial ^= 1;
    assert!(manifest::restore(p, &serial).is_err());

    let mut sequence = m.clone();
    let e = &mut sequence.entries[0];
    let record = e.file_reference & 0xFFFF_FFFF_FFFF;
    let seq = (e.file_reference >> 48) as u16;
    e.file_reference = record | (u64::from(seq.wrapping_add(1)) << 48);
    assert!(manifest::restore(p, &sequence).is_err());

    let mut creation = m.clone();
    creation.entries[0].creation_time ^= 1;
    assert!(manifest::restore(p, &creation).is_err());

    assert_eq!(
        image_bytes(&img),
        unchanged,
        "identity refusals write nothing"
    );
}

#[test]
fn a_deleted_or_reused_record_is_refused_and_pruned() {
    let img = volume("prune");
    let p = Path::new(&img);
    seed_metadata(p);
    let m = manifest::snapshot(p, "/").unwrap();
    let file_record = write::resolve_path_to_record_number(p, "/file").unwrap();
    let stale_entry = m
        .entries
        .iter()
        .find(|e| e.file_reference & 0xFFFF_FFFF_FFFF == file_record)
        .unwrap()
        .clone();
    strip_metadata(p, "/dir/child");

    // Deleted: restore refuses unchanged; prune drops the entry and keeps the rest.
    write::unlink(p, "/file").unwrap();
    let before = image_bytes(&img);
    assert!(manifest::restore(p, &m).is_err());
    assert_eq!(image_bytes(&img), before);
    let (pruned, report) = manifest::prune(p, &m).unwrap();
    assert!(!pruned.entries.iter().any(|e| e == &stale_entry));
    assert_eq!(report.pruned_deleted, vec![stale_entry.file_reference]);
    assert_eq!(pruned.entries.len(), 2);
    manifest::restore(p, &pruned).unwrap();
    assert_eq!(
        write::read_unix_metadata(p, "/dir/child").unwrap(),
        meta(Some(501), Some(20), Some(0o100_600))
    );

    // Reused: a new file takes the freed slot with a bumped sequence, so the old
    // manifest entry must be refused and pruned rather than applied to it.
    write::create_file_io(&mut PathIo::open_rw(p).unwrap(), "/", "file").unwrap();
    let new_record = write::resolve_path_to_record_number(p, "/file").unwrap();
    assert_eq!(new_record, file_record, "the freed record slot is reused");
    let before = image_bytes(&img);
    assert!(manifest::restore(p, &m).is_err());
    assert_eq!(image_bytes(&img), before);
    let (pruned, report) = manifest::prune(p, &m).unwrap();
    assert_eq!(report.pruned_reused, vec![stale_entry.file_reference]);
    assert!(!pruned.entries.iter().any(|e| e == &stale_entry));
    assert!(write::read_unix_metadata(p, "/file").unwrap().is_empty());
}

#[test]
fn a_reparse_point_and_special_file_manifest_restores_kind_and_device_metadata() {
    let img = volume("special");
    let p = Path::new(&img);
    // A FIFO, a whiteout (character device 0:0), a block device and a symlink
    // carry WSL metadata behind reparse tags the manifest must bind to.
    write::create_special(p, "/", "fifo", SpecialKind::Fifo, 0, 0, 0o640).unwrap();
    write::create_special(
        p,
        "/",
        "whiteout",
        SpecialKind::CharacterDevice,
        0,
        0,
        0o020000,
    )
    .unwrap();
    write::create_special(p, "/", "device", SpecialKind::BlockDevice, 8, 1, 0o060600).unwrap();
    write::create_symlink(p, "/", "link", "/file", true).unwrap();
    write::set_unix_metadata(p, "/fifo", &meta(Some(1000), Some(100), None)).unwrap();
    write::set_unix_metadata(p, "/whiteout", &meta(Some(0), Some(0), None)).unwrap();
    write::set_unix_metadata(p, "/device", &meta(Some(0), Some(6), None)).unwrap();
    write::set_unix_metadata(p, "/link", &meta(Some(7), Some(7), None)).unwrap();

    let before = manifest::snapshot(p, "/").unwrap();
    assert_eq!(
        before.entries.len(),
        4,
        "the FIFO, whiteout, device and symlink are snapshotted"
    );
    let encoded = manifest::encode(&before).unwrap();
    assert_eq!(manifest::decode(&encoded).unwrap(), before);

    // A Windows visit strips the supported EAs from every object. The device
    // number is deliberately updated on /device and stays; the whiteout's
    // missing 0:0 device number is restored.
    for path in ["/fifo", "/whiteout", "/device", "/link"] {
        strip_metadata(p, path);
    }
    write::remove_ea(p, "/device", b"$LXDEV").unwrap();
    write::write_ea(
        p,
        "/device",
        b"$LXDEV",
        &fs_ntfs::unix_metadata::encode_lxdev(9, 2).unwrap(),
        0,
    )
    .unwrap();
    write::remove_ea(p, "/whiteout", b"$LXDEV").unwrap();

    let report = manifest::restore_bytes(p, &encoded).unwrap();
    assert_eq!(report.restored.len(), 4);
    assert_eq!(
        write::read_unix_metadata(p, "/fifo").unwrap(),
        meta(Some(1000), Some(100), Some(0o010_640)),
        "the FIFO's mode agrees with its WSL reparse tag"
    );
    assert_eq!(
        write::read_unix_metadata(p, "/whiteout").unwrap(),
        meta(Some(0), Some(0), Some(0o020_000)),
        "the whiteout is a character device with no permissions"
    );
    assert_eq!(
        write::read_lxdev(p, "/whiteout").unwrap(),
        Some((0, 0)),
        "the whiteout's missing device number is restored as 0:0"
    );
    assert_eq!(
        write::read_unix_metadata(p, "/device").unwrap(),
        meta(Some(0), Some(6), Some(0o060_600))
    );
    assert_eq!(
        write::read_lxdev(p, "/device").unwrap(),
        Some((9, 2)),
        "a present device number is a deliberate update and is not replaced"
    );
    assert_eq!(
        write::read_unix_metadata(p, "/link").unwrap(),
        meta(Some(7), Some(7), None),
        "a symlink's owner and group are restored without inventing a mode"
    );
    let again = manifest::restore(p, &before).unwrap();
    assert!(again.restored.is_empty());
    assert_eq!(again.already_present.len(), 4);
}

#[test]
fn a_manifest_restore_refuses_a_reparse_tag_that_no_longer_matches_the_kind() {
    let img = volume("special_kind");
    let p = Path::new(&img);
    write::create_special(p, "/", "fifo", SpecialKind::Fifo, 0, 0, 0o640).unwrap();
    let m = manifest::snapshot(p, "/").unwrap();
    assert_eq!(m.entries.len(), 1, "the FIFO is snapshotted");
    strip_metadata(p, "/fifo");
    write::write_reparse_point(p, "/fifo", fs_ntfs::record_build::reparse_tag::LX_CHR, &[])
        .unwrap();
    let before = image_bytes(&img);
    assert!(
        manifest::restore(p, &m).is_err(),
        "a record that became another special-file kind is refused"
    );
    assert_eq!(
        image_bytes(&img),
        before,
        "a mismatched reparse tag writes nothing"
    );
}

#[test]
fn mounting_does_not_restore_metadata_automatically() {
    let img = volume("mount");
    let p = Path::new(&img);
    seed_metadata(p);
    let m = manifest::snapshot(p, "/").unwrap();
    strip_metadata(p, "/file");

    // The manifest exists as an ordinary file beside the volume; mounting
    // reads the volume and leaves the missing metadata missing.
    let manifest_path = common::temp_image_path("metadata_manifest_mount.json");
    std::fs::write(&manifest_path, manifest::encode(&m).unwrap()).unwrap();
    let fs = Filesystem::mount(&img).unwrap();
    assert!(fs.unix_metadata("/file").unwrap().is_empty());
    assert_eq!(
        manifest::decode(&common::read_small_file(&manifest_path).unwrap()).unwrap(),
        m
    );
    // Only an explicit restore applies it.
    manifest::restore_bytes(p, &common::read_small_file(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        write::read_unix_metadata(p, "/file").unwrap(),
        meta(Some(1000), Some(100), Some(0o100_640))
    );
}
