//! Directory linkage across base and extension records and independently written volumes.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::fsck::{self, CheckFinding};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{mft_io, read, write};
use std::fs::File;
use std::path::Path;
use std::process::{Command, Stdio};

const VOL_SIZE: u64 = 16 * 1024 * 1024;
/// More names than a 1 KiB base record holds.
const LINKS: usize = 14;
/// More entries than a folder's `$INDEX_ROOT` holds.
const FILES: usize = 60;

fn open(img: &str) -> PathIo {
    PathIo::open_rw(Path::new(img)).expect("open_rw")
}

fn findings(img: &str) -> Vec<CheckFinding> {
    fsck::check_io(&mut open(img)).expect("check").findings
}

/// `/same`, also `/d/same`; `/d` holds [`FILES`] more files when `indexed`,
/// and the file [`LINKS`] more names when `listed`.
fn volume(tag: &str, indexed: bool, listed: bool) -> (String, u64, u64) {
    let img = crate::common::temp_image_path(format!("checknames_{tag}_{indexed}_{listed}"));
    let f = File::create(&img).expect("create image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = open(&img);
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).expect("format");
    let d = write::mkdir_io(&mut io, "/", "d").expect("mkdir /d");
    let rec = write::create_file_io(&mut io, "/", "same").expect("create /same");
    if listed {
        for i in 0..LINKS {
            write::link_io(&mut io, "/same", "/", &format!("link{i:04}")).expect("link");
        }
    }
    write::link_io(&mut io, "/same", "/d", "same").expect("link /d/same");
    if indexed {
        for i in 0..FILES {
            write::create_file_io(&mut io, "/d", &format!("file{i:04}")).expect("create");
        }
    }
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    drop(io);
    assert_eq!(findings(&img), [], "the untouched volume is not clean");
    (img, rec, d)
}

/// The record that holds `rec`'s `$FILE_NAME` for `name` in the folder at
/// record `parent`, and the offset of its value.
fn held(img: &str, rec: u64, parent: u64, name: &str) -> (u64, usize) {
    let mut io = open(img);
    let mut numbers = vec![rec];
    if let Ok(list) = read::read_attribute_value(&mut io, rec, AttrType::AttributeList, None) {
        let entries = read::parse_attribute_list(&list).expect("parse the list");
        numbers.extend(entries.iter().map(|e| e.record_number));
    }
    let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for n in numbers {
        let (_, record) = mft_io::read_mft_record_io(&mut io, n).expect("read a record");
        let found = attr_io::iter_attributes(&record)
            .filter(|l| l.type_code == AttrType::FileName as u32)
            .map(|l| l.attr_offset + l.resident_value_offset.expect("resident") as usize)
            .find(|&value| {
                let count = record[value + 0x40] as usize;
                let reference = u64::from_le_bytes(record[value..value + 8].try_into().unwrap());
                reference & 0x0000_FFFF_FFFF_FFFF == parent
                    && record[value + 0x42..value + 0x42 + count * 2] == units[..]
            });
        if let Some(value) = found {
            return (n, value);
        }
    }
    panic!("no record holds the name {name} in {parent}");
}

/// Change the value of `rec`'s `$FILE_NAME` for `/d/same`.
fn change(img: &str, rec: u64, d: u64, edit: impl Fn(&mut [u8])) {
    let (holder, value) = held(img, rec, d, "same");
    let mut io = open(img);
    mft_io::update_mft_record_io(&mut io, holder, |record| {
        edit(&mut record[value..]);
        Ok(())
    })
    .expect("change the name");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
}

fn is_link_finding(finding: &CheckFinding) -> bool {
    matches!(
        finding,
        CheckFinding::IndexEntryMissingFileName { .. }
            | CheckFinding::FileNameMissingIndexEntry { .. }
            | CheckFinding::DirectoryIndexUnreadable { .. }
    )
}

fn each_volume(tag: &str, case: impl Fn(&str, u64, u64)) {
    for indexed in [false, true] {
        for listed in [false, true] {
            let (img, rec, d) = volume(tag, indexed, listed);
            case(&img, rec, d);
            std::fs::remove_file(&img).ok();
        }
    }
}

#[test]
fn a_name_whose_parent_reference_is_stale_is_reported() {
    each_volume("sequence", |img, rec, d| {
        change(img, rec, d, |value| value[6] = value[6].wrapping_add(1));
        assert_eq!(
            findings(img),
            [
                CheckFinding::IndexEntryMissingFileName {
                    record: rec,
                    parent: d,
                    name: "same".into(),
                },
                CheckFinding::FileNameMissingIndexEntry {
                    record: rec,
                    parent: d,
                    name: "same".into(),
                },
            ]
        );
    });
}

fn every_name_is_in_its_folder(img: &str, what: &str) {
    let mut io = PathIo::open_ro(Path::new(img)).expect("open_ro");
    let report = fsck::check_io(&mut io).expect("check");
    assert_ne!(
        report.clusters_scanned, 0,
        "{what}: its log holds work, so its names were not compared"
    );
    let found: Vec<_> = report
        .findings
        .into_iter()
        .filter(is_link_finding)
        .collect();
    assert_eq!(found, [], "{what}");
}

/// Graded by Windows: the volumes its chkdsk left after recovering an
/// interrupted log, and ones it or ntfs-3g wrote, spilled folders, an
/// `$ATTRIBUTE_LIST` and names outside ASCII among them.
#[test]
fn volumes_others_wrote_hold_every_name_in_its_folder() {
    let mut recovered: Vec<String> = std::fs::read_dir("test-disks")
        .expect("list test-disks")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".recovered.img.gz"))
        .collect();
    recovered.sort();
    assert!(
        !recovered.is_empty(),
        "no test-disks/*.recovered.img.gz; they are committed with the repository"
    );
    for name in &recovered {
        let img = crate::common::temp_image_path(format!("checknames_{}", name.replace('.', "_")));
        let out = File::create(&img).expect("create image copy");
        let status = Command::new("gzip")
            .args(["-dc", &format!("test-disks/{name}")])
            .stdout(Stdio::from(out))
            .status()
            .expect("run gzip");
        assert!(status.success(), "decompress test-disks/{name}");
        every_name_is_in_its_folder(&img, name);
        std::fs::remove_file(&img).ok();
    }
    for fixture in [
        "ntfs-basic.img",
        "ntfs-manyfiles.img",
        "ntfs-deep.img",
        "ntfs-unicode.img",
        "ntfs-attrlist.img",
        "ntfs-compressed.img",
        "ntfs-symlink.img",
    ] {
        let path = format!("test-disks/{fixture}");
        assert!(
            Path::new(&path).exists(),
            "missing {path}; run test-disks/build-ntfs-feature-images.sh, and \
             test-disks/build-windows-native-read-fixtures.ps1 on Windows"
        );
        every_name_is_in_its_folder(&path, fixture);
    }
}

#[test]
fn unreadable_files_and_directories_do_not_create_follow_on_link_findings() {
    for directory in [false, true] {
        let (img, file, parent) = volume("unreadable", false, false);
        let record = if directory { parent } else { file };
        let mut io = open(&img);
        let params = mft_io::read_boot_params_io(&mut io).unwrap();
        let offset = mft_io::mft_record_offset_io(&mut io, &params, record).unwrap();
        io.write_all_at(offset, b"FAIL").unwrap();
        let mut found = fsck::check_io(&mut io).unwrap().findings;
        drop(io);
        std::fs::remove_file(img).unwrap();

        assert!(found.iter().any(|f| matches!(f, CheckFinding::BadRecord {
            record: n, ..
        } if *n == record)));
        found.retain(is_link_finding);
        assert!(found.is_empty(), "unreadable record {record}: {found:?}");
    }
}

#[test]
fn an_unreadable_name_extension_does_not_create_follow_on_link_findings() {
    let (img, file, _) = volume("unreadable_extension", false, true);
    let mut io = open(&img);
    let value = read::read_attribute_value(&mut io, file, AttrType::AttributeList, None).unwrap();
    let extension = read::parse_attribute_list(&value)
        .unwrap()
        .into_iter()
        .find(|entry| entry.type_code == AttrType::FileName as u32 && entry.record_number != file)
        .unwrap()
        .record_number;
    let params = mft_io::read_boot_params_io(&mut io).unwrap();
    let offset = mft_io::mft_record_offset_io(&mut io, &params, extension).unwrap();
    io.write_all_at(offset, b"FAIL").unwrap();
    let mut found = fsck::check_io(&mut io).unwrap().findings;
    drop(io);
    std::fs::remove_file(img).unwrap();

    assert!(found.iter().any(|f| matches!(f, CheckFinding::BadRecord {
        record, ..
    } if *record == extension)));
    found.retain(is_link_finding);
    assert!(
        found.is_empty(),
        "unreadable extension {extension}: {found:?}"
    );
}
