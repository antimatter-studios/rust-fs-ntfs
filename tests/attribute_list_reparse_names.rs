//! A reparse change reaches the directory entry of every name of a file,
//! also a name held in an extension record (#1491).
//!
//! Each directory entry copies the file's reparse bit and, in the word
//! after the file attributes, its reparse tag, or its packed EA size when
//! it has none. The refresh of that copy, and the one of the file's size,
//! found the names in the base record alone, so the entry of a name the
//! `$ATTRIBUTE_LIST` puts in an extension record kept the old value and
//! the change reported success. The entries are read through the `ntfs`
//! crate, a parser that is not this one, and the tag, which it does not
//! decode, straight from the entry's bytes.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::record_build::reparse_tag;
use fs_ntfs::{fsck, idx_block, index_io, mft_io, read, upcase, write};
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::NtfsFileAttributeFlags;
use std::fs::File;
use std::path::Path;

const VOL_SIZE: u64 = 16 * 1024 * 1024;
const ROOT: u64 = 5;
/// More names than a 1 KiB base record holds.
const LINKS: usize = 14;

fn open(img: &str) -> PathIo {
    PathIo::open_rw(Path::new(img)).expect("open_rw")
}

fn names() -> Vec<String> {
    let mut names = vec!["f".to_string()];
    names.extend((0..LINKS).map(|i| format!("link{i:04}")));
    names
}

/// The records other than `rec` that the file's list puts `ty` in.
fn records_outside_the_base(io: &mut PathIo, rec: u64, ty: AttrType) -> Vec<u64> {
    let list = read::read_attribute_value(io, rec, AttrType::AttributeList, None)
        .expect("/f has an $ATTRIBUTE_LIST");
    read::parse_attribute_list(&list)
        .expect("parse the list")
        .iter()
        .filter(|e| e.type_code == ty as u32 && e.record_number != rec)
        .map(|e| e.record_number)
        .collect()
}

/// A volume holding `/f` with [`LINKS`] more names in the root, some of
/// them in extension records. Returns the image and `/f`'s record.
fn volume(tag: &str) -> (String, u64) {
    let img = crate::common::temp_image_path(format!("alrpn_{tag}"));
    let f = File::create(&img).expect("create image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = open(&img);
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).expect("format_filesystem");
    let rec = write::create_file_io(&mut io, "/", "f").expect("create /f");
    write::write_file_contents_io(&mut io, "/f", b"contents").expect("write /f");
    for name in &names()[1..] {
        write::link_io(&mut io, "/f", "/", name).unwrap_or_else(|e| panic!("link /{name}: {e}"));
    }
    assert!(
        !records_outside_the_base(&mut io, rec, AttrType::FileName).is_empty(),
        "every name is in the base record; the test no longer reaches an extension"
    );
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    (img, rec)
}

/// The reparse bit and the word after the file attributes in the root's
/// entry for `name`.
fn entry_reparse(img: &str, name: &str) -> (bool, u32) {
    let word_of = |node: &[u8], entry: &index_io::IndexEntryLocation| {
        let at = entry.record_offset + 0x10 + 0x3C;
        u32::from_le_bytes(node[at..at + 4].try_into().unwrap())
    };
    let mut io = open(img);
    let table = upcase::UpcaseTable::load_io(&mut io).expect("$UpCase");
    let (_, root) = mft_io::read_mft_record_io(&mut io, ROOT).expect("read the root");
    let mut word = index_io::find_index_entry(&root, name, Some(&table))
        .expect("search the root")
        .map(|entry| word_of(&root, &entry));
    if word.is_none() {
        let ia = idx_block::load_for_directory_io(&mut io, ROOT).expect("the root's blocks");
        for vcn in ia.allocated_block_vcns() {
            let block = idx_block::read_indx_block_io(&mut io, &ia, vcn).expect("read a block");
            if let Some(entry) = index_io::find_entry_in_indx_block(&block, name, Some(&table))
                .expect("search a block")
            {
                word = Some(word_of(&block, &entry));
            }
        }
    }
    let word = word.unwrap_or_else(|| panic!("/{name} has no directory entry"));
    (with_key(img, name).0, word)
}

/// What the `ntfs` crate reads in the root's entry for `name`: whether it
/// has the reparse bit, and its data size.
fn with_key(img: &str, name: &str) -> (bool, u64) {
    let (ntfs, mut reader) = crate::common::open(img);
    let root = crate::common::navigate(&ntfs, &mut reader, "/");
    let index = root.directory_index(&mut reader).expect("directory index");
    let mut finder = index.finder();
    let entry = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut reader, name)
        .unwrap_or_else(|| panic!("/{name} has no index entry"))
        .expect("read the index entry");
    let key = entry.key().expect("a key").expect("decode the key");
    (
        key.file_attributes()
            .contains(NtfsFileAttributeFlags::REPARSE_POINT),
        key.data_size(),
    )
}

fn every_entry(img: &str, want: (bool, u32), after: &str) {
    let stale: Vec<_> = names()
        .into_iter()
        .map(|name| (entry_reparse(img, &name), name))
        .filter(|(got, _)| *got != want)
        .collect();
    assert!(
        stale.is_empty(),
        "after {after}, these entries do not hold {want:x?}: {stale:x?}"
    );
}

fn set(img: &str, tag: u32, data: &[u8]) {
    let mut io = open(img);
    write::write_reparse_point_io(&mut io, "/f", tag, data)
        .unwrap_or_else(|e| panic!("set reparse tag {tag:#x} on /f: {e}"));
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
}

fn remove(img: &str) {
    let mut io = open(img);
    write::remove_reparse_point_io(&mut io, "/f")
        .unwrap_or_else(|e| panic!("remove the reparse point of /f: {e}"));
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
}

/// Put every entry in the state the operation under test starts from, in
/// the entry's own bytes, so that the test does not rest on the operation
/// before it.
fn put_every_entry(img: &str, reparse: bool, word: u32) {
    let patch = |node: &mut [u8], entry: &index_io::IndexEntryLocation| {
        let at = entry.record_offset + 0x10 + 0x38;
        let old = u32::from_le_bytes(node[at..at + 4].try_into().unwrap());
        let new = if reparse { old | 0x400 } else { old & !0x400 };
        node[at..at + 4].copy_from_slice(&new.to_le_bytes());
        node[at + 4..at + 8].copy_from_slice(&word.to_le_bytes());
    };
    let mut io = open(img);
    let table = upcase::UpcaseTable::load_io(&mut io).expect("$UpCase");
    for name in names() {
        let (_, root) = mft_io::read_mft_record_io(&mut io, ROOT).expect("read the root");
        if index_io::find_index_entry(&root, &name, Some(&table))
            .expect("search the root")
            .is_some()
        {
            mft_io::update_mft_record_io(&mut io, ROOT, |record| {
                let entry = index_io::find_index_entry(record, &name, Some(&table))?.unwrap();
                patch(record, &entry);
                Ok(())
            })
            .expect("patch the root");
            continue;
        }
        let ia = idx_block::load_for_directory_io(&mut io, ROOT).expect("the root's blocks");
        for vcn in ia.allocated_block_vcns() {
            idx_block::update_indx_block_io(&mut io, &ia, vcn, |block| {
                if let Some(entry) = index_io::find_entry_in_indx_block(block, &name, Some(&table))?
                {
                    patch(block, &entry);
                }
                Ok(())
            })
            .expect("patch a block");
        }
    }
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
}

fn clean(img: &str) {
    let report = fsck::check_io(&mut open(img)).expect("check the volume");
    assert!(
        report.findings.is_empty(),
        "check_io finds the volume unclean: {:?}",
        report.findings
    );
}

#[test]
fn setting_a_reparse_point_refreshes_a_name_in_an_extension_record() {
    let (img, _) = volume("set");
    every_entry(&img, (false, 0), "linking");
    set(&img, reparse_tag::SYMLINK, &[0x11; 24]);
    every_entry(&img, (true, reparse_tag::SYMLINK), "setting a tag");
    clean(&img);
}

#[test]
fn changing_a_reparse_tag_refreshes_a_name_in_an_extension_record() {
    let (img, _) = volume("change");
    set(&img, reparse_tag::SYMLINK, &[0x11; 24]);
    put_every_entry(&img, true, reparse_tag::SYMLINK);
    set(&img, reparse_tag::MOUNT_POINT, &[0x22; 24]);
    every_entry(&img, (true, reparse_tag::MOUNT_POINT), "changing the tag");
    clean(&img);
}

#[test]
fn removing_a_reparse_point_refreshes_a_name_in_an_extension_record() {
    let (img, _) = volume("remove");
    set(&img, reparse_tag::SYMLINK, &[0x11; 24]);
    put_every_entry(&img, true, reparse_tag::SYMLINK);
    remove(&img);
    every_entry(&img, (false, 0), "removing the reparse point");
    clean(&img);
}

/// The word a removed reparse point leaves is the packed EA size, also when
/// `$EA_INFORMATION` is in an extension record.
#[test]
fn removing_a_reparse_point_restores_an_ea_size_from_an_extension_record() {
    let (img, rec) = volume("ea");
    let mut io = open(&img);
    // `$EA_INFORMATION` takes 32 bytes. Empty streams, as small, fill the
    // base record until it has no room for one.
    for i in 0..40 {
        let (_, record) = mft_io::read_mft_record_io(&mut io, rec).expect("read /f");
        let field = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap());
        if field(0x1C) - field(0x18) < 32 {
            break;
        }
        let stream = char::from(b'A' + i).to_string();
        write::write_named_stream_io(&mut io, "/f", &stream, b"")
            .unwrap_or_else(|e| panic!("write /f:{stream}: {e}"));
    }
    write::write_ea_io(&mut io, "/f", b"USER.NOTE", &[0x5A; 100], 0).expect("set an EA");
    let holders = records_outside_the_base(&mut io, rec, AttrType::ExtendedAttributeInformation);
    assert_eq!(
        holders.len(),
        1,
        "$EA_INFORMATION is in the base record; the test no longer reads an extension"
    );
    let (_, record) = mft_io::read_mft_record_io(&mut io, holders[0]).expect("read the holder");
    let loc = attr_io::find_attribute(&record, AttrType::ExtendedAttributeInformation, None)
        .expect("$EA_INFORMATION");
    let at = attr_io::resident_value_start(&loc).expect("a resident value");
    let packed = u16::from_le_bytes([record[at], record[at + 1]]) as u32;
    assert_ne!(packed, 0);
    drop(io);
    set(&img, reparse_tag::SYMLINK, &[0x11; 24]);
    remove(&img);
    every_entry(&img, (false, packed), "removing the reparse point");
    clean(&img);
}

/// A size change reaches the same entries, which also took the names from
/// the base record alone.
#[test]
fn a_size_change_refreshes_a_name_in_an_extension_record() {
    let (img, _) = volume("size");
    let mut io = open(&img);
    write::write_file_contents_io(&mut io, "/f", &[7; 20_000]).expect("grow /f");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    drop(io);
    let stale: Vec<_> = names()
        .into_iter()
        .filter(|name| with_key(&img, name).1 != 20_000)
        .collect();
    assert!(
        stale.is_empty(),
        "these entries keep the old size: {stale:?}"
    );
    clean(&img);
}

/// The names a caller is given are all of the file's.
#[test]
fn read_file_names_gives_a_name_in_an_extension_record() {
    let (img, _) = volume("read");
    let mut got: Vec<String> = write::read_file_names_io(&mut open(&img), "/f")
        .expect("read the names")
        .into_iter()
        .map(|n| n.name)
        .collect();
    got.sort();
    assert_eq!(got, names());
}
