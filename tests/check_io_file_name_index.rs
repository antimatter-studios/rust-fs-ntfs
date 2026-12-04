//! Compare both sides of directory linkage, including hard links with the
//! same basename in different directories (#1506).

mod common;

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
    let path = common::temp_image_path("name_index_drift");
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
