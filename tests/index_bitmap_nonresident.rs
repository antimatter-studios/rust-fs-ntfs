//! A directory whose `$Bitmap:$I30` is non-resident, as a full base record
//! leaves it on Windows, still grows and collapses (#1585, STRUCT-02).
//!
//! The writer keeps the bitmap resident itself, so the fixture makes the
//! bitmap non-resident with the same bytes, then inserts names that need new
//! index blocks and removes names so blocks are freed. The upstream `ntfs`
//! parser, which shares none of the writer's code, lists every name before
//! and after.

use crate::common;

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{fsck, mft_io, read, write};
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::Ntfs;
use std::io::BufReader;
use std::path::Path;

const VOL_SIZE: u64 = 64 * 1024 * 1024;
const CLUSTER: u32 = 4096;
/// Enough sorted names for several 4 KiB index blocks.
const BEFORE: usize = 400;
/// Names added once the bitmap is non-resident: enough for new blocks.
const AFTER: usize = 400;

fn name(i: usize) -> String {
    format!("n_{i:04}.txt")
}

/// Every name in `/d`, in index order, as the upstream parser reads it.
fn list_directory(img: &str) -> Vec<String> {
    let file = std::fs::File::open(img).expect("open");
    let mut reader = BufReader::new(file);
    let mut ntfs = Ntfs::new(&mut reader).expect("ntfs");
    ntfs.read_upcase_table(&mut reader).expect("upcase");
    let root = ntfs.root_directory(&mut reader).expect("root");
    let root_index = root.directory_index(&mut reader).expect("root index");
    let mut finder = root_index.finder();
    let directory = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut reader, "d")
        .expect("d present")
        .expect("d found")
        .to_file(&ntfs, &mut reader)
        .expect("d record");
    let index = directory.directory_index(&mut reader).expect("d index");
    let mut names = Vec::new();
    let mut entries = index.entries();
    while let Some(entry) = entries.next(&mut reader) {
        let entry = entry.expect("entry");
        let key = entry.key().expect("key").expect("key reads");
        names.push(key.name().to_string_lossy());
    }
    names
}

fn index_bitmap(img: &Path, directory: u64) -> (bool, Vec<u8>) {
    let (_, record) = mft_io::read_mft_record(img, directory).expect("directory record");
    let bitmap = attr_io::find_attribute(&record, AttrType::Bitmap, Some("$I30"))
        .expect("directory index bitmap");
    if bitmap.is_resident {
        let at = bitmap.attr_offset + bitmap.resident_value_offset.expect("value offset") as usize;
        let length = bitmap.resident_value_length.expect("value length") as usize;
        (true, record[at..at + length].to_vec())
    } else {
        (false, Vec::new())
    }
}

/// Blocks in use in the directory's bitmap, read wherever it is stored.
fn blocks_in_use(img: &Path, directory: u64) -> u32 {
    let mut io = PathIo::open_ro(img).expect("open_ro");
    read::read_attribute_value(&mut io, directory, AttrType::Bitmap, Some("$I30"))
        .expect("read $Bitmap:$I30")
        .iter()
        .map(|b| b.count_ones())
        .sum()
}

fn assert_clean(img: &Path, when: &str) {
    let mut io = PathIo::open_rw(img).expect("open_rw");
    let report = fsck::check_io(&mut io).expect("check the volume");
    assert!(
        report.findings.is_empty(),
        "volume unclean {when}: {:?}",
        report.findings
    );
}

#[test]
fn directory_with_nonresident_index_bitmap_grows_and_collapses() {
    let img = common::temp_image_path("index_bitmap_nonresident");
    std::fs::File::create(&img)
        .expect("create")
        .set_len(VOL_SIZE)
        .expect("set_len");
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
    format_filesystem(
        &mut io,
        VOL_SIZE,
        CLUSTER,
        CLUSTER,
        Some("NRBITMAP"),
        Some(1585),
    )
    .expect("format");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    drop(io);
    let path = Path::new(&img);

    let directory = write::mkdir(path, "/", "d").expect("mkdir");
    for i in 0..BEFORE {
        write::create_file(path, "/d", &name(i))
            .unwrap_or_else(|e| panic!("create {}: {e}", name(i)));
    }
    let (resident, bytes) = index_bitmap(path, directory);
    assert!(
        resident,
        "the writer keeps a new directory's bitmap resident"
    );
    assert!(
        bytes.iter().map(|b| b.count_ones()).sum::<u32>() > 1,
        "the fixture needs more than one index block"
    );

    write::promote_attribute_to_nonresident(path, "/d", AttrType::Bitmap, Some("$I30"), &bytes)
        .expect("make $Bitmap:$I30 non-resident");
    assert!(
        !index_bitmap(path, directory).0,
        "bitmap is now non-resident"
    );
    let expected: Vec<String> = (0..BEFORE).map(name).collect();
    assert_eq!(
        list_directory(&img),
        expected,
        "names after the bitmap moved"
    );
    let before = blocks_in_use(path, directory);

    // Growth: new names need index blocks the bitmap has not described yet.
    for i in BEFORE..BEFORE + AFTER {
        write::create_file(path, "/d", &name(i))
            .unwrap_or_else(|e| panic!("create {} with a non-resident $Bitmap:$I30: {e}", name(i)));
    }
    let expected: Vec<String> = (0..BEFORE + AFTER).map(name).collect();
    assert_eq!(list_directory(&img), expected, "names after growth");
    assert!(
        !index_bitmap(path, directory).0,
        "growth keeps the bitmap non-resident"
    );
    let grown = blocks_in_use(path, directory);
    assert!(
        grown > before,
        "growth marks new blocks: {before} then {grown}"
    );
    assert_clean(path, "after growth");

    // Collapse: removing the later names frees their blocks.
    for i in BEFORE..BEFORE + AFTER {
        write::unlink(path, &format!("/d/{}", name(i)))
            .unwrap_or_else(|e| panic!("unlink {}: {e}", name(i)));
    }
    let expected: Vec<String> = (0..BEFORE).map(name).collect();
    assert_eq!(list_directory(&img), expected, "names after collapse");
    let collapsed = blocks_in_use(path, directory);
    assert!(
        collapsed < grown,
        "collapse frees blocks in the non-resident bitmap: {grown} then {collapsed}"
    );
    assert_clean(path, "after collapse");
}
