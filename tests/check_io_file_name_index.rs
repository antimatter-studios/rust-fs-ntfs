//! Compare both sides of directory linkage, including hard links with the
//! same basename in different directories (#1506).

use fs_ntfs::attr_io::AttrType;
use fs_ntfs::attr_io::{iter_attributes, resident_value_start};
use fs_ntfs::block_io::PathIo;
use fs_ntfs::fsck::check_io;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{mft_io, write};
use std::fs::File;
use std::path::Path;

const VOL_SIZE: u64 = 16 * 1024 * 1024;

#[test]
fn a_rewritten_file_name_disagrees_with_its_directory_in_both_directions() {
    let path = crate::common::temp_image_path("name_index_drift");
    let file = File::create(&path).unwrap();
    file.set_len(VOL_SIZE).unwrap();
    drop(file);
    let mut io = PathIo::open_rw(Path::new(&path)).unwrap();
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).unwrap();
    let dir = write::mkdir_io(&mut io, "/", "d").unwrap();
    let record = write::create_file_io(&mut io, "/", "same").unwrap();
    write::link_io(&mut io, "/same", "/d", "same").unwrap();

    let clean = check_io(&mut io).unwrap();
    assert!(clean.findings.is_empty(), "{:?}", clean.findings);

    // Rewrite only the FILE_NAME under /d. The index still says "same".
    mft_io::update_mft_record_io(&mut io, record, |rec| {
        let start = iter_attributes(rec)
            .filter(|loc| loc.type_code == AttrType::FileName as u32)
            .filter_map(|loc| resident_value_start(&loc))
            .find(|&at| {
                let parent = u64::from_le_bytes(rec[at..at + 8].try_into().unwrap());
                parent & 0x0000_ffff_ffff_ffff == dir
            })
            .unwrap();
        rec[start + 0x42..start + 0x44].copy_from_slice(&u16::from(b'S').to_le_bytes());
        Ok(())
    })
    .unwrap();

    let report = check_io(&mut io).unwrap();
    drop(io);
    std::fs::remove_file(path).unwrap();
    let findings = format!("{:?}", report.findings);
    assert_eq!(
        findings,
        format!("[IndexEntryMissingFileName {{ record: {record}, parent: {dir}, name: \"same\" }}, FileNameMissingIndexEntry {{ record: {record}, parent: {dir}, name: \"Same\" }}]")
    );
}

fn check_repointed_index_entry(stale_sequence: bool) {
    use fs_ntfs::fsck::CheckFinding;

    let path = crate::common::temp_image_path(format!("name_index_repointed_{stale_sequence}"));
    let file = File::create(&path).unwrap();
    file.set_len(VOL_SIZE).unwrap();
    drop(file);
    let mut io = PathIo::open_rw(Path::new(&path)).unwrap();
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).unwrap();
    let parent = write::mkdir_io(&mut io, "/", "d").unwrap();
    let name = "LinkProbe.txt";
    let record = write::create_file_io(&mut io, "/d", name).unwrap();
    assert!(check_io(&mut io).unwrap().findings.is_empty());

    let target = if stale_sequence { record } else { record + 1 };
    if !stale_sequence {
        let bitmap = fs_ntfs::mft_bitmap::locate_io(&mut io).unwrap();
        assert!(!fs_ntfs::mft_bitmap::is_allocated_io(&mut io, &bitmap, target).unwrap());
    }
    mft_io::update_mft_record_io(&mut io, parent, |rec| {
        let entry = fs_ntfs::index_io::find_index_entry(rec, name, None)?.unwrap();
        let sequence = entry.sequence + u16::from(stale_sequence);
        let reference = target | (u64::from(sequence) << 48);
        rec[entry.record_offset..entry.record_offset + 8].copy_from_slice(&reference.to_le_bytes());
        Ok(())
    })
    .unwrap();

    let report = check_io(&mut io).unwrap();
    drop(io);
    std::fs::remove_file(path).unwrap();
    assert_eq!(
        report.findings,
        vec![
            CheckFinding::IndexEntryMissingFileName {
                record: target,
                parent,
                name: name.into(),
            },
            CheckFinding::FileNameMissingIndexEntry {
                record,
                parent,
                name: name.into(),
            },
        ],
    );
}

#[test]
fn an_index_entry_with_a_stale_sequence_does_not_match_the_file_name() {
    check_repointed_index_entry(true);
}

#[test]
fn an_index_entry_pointing_at_a_free_record_is_reported() {
    check_repointed_index_entry(false);
}
