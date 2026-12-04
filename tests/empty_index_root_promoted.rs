//! A folder with no names, whose record has no room for one, gets an index block.
//!
//! An empty `$INDEX_ROOT` is eight bytes shorter than one that points to a
//! block. The pointer was written before the root was lengthened, over the
//! first eight bytes of whatever follows it in the record: the end marker,
//! usually, which a folder with an `$ATTRIBUTE_LIST` was then saved without.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{fsck, mft_io, read, write};

const CLUSTER: u32 = 4096;
const LAST: u32 = 0xFFFF_FFFF;

struct MemDev {
    buf: Vec<u8>,
}

impl MemDev {
    fn range(&self, offset: u64, len: usize) -> Result<std::ops::Range<usize>, String> {
        let start = usize::try_from(offset).map_err(|e| e.to_string())?;
        let end = start.checked_add(len).ok_or("range overflows")?;
        if end > self.buf.len() {
            return Err(format!("{start}..{end} is past the end of the device"));
        }
        Ok(start..end)
    }
}

impl BlockIo for MemDev {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let range = self.range(offset, buf.len())?;
        buf.copy_from_slice(&self.buf[range]);
        Ok(())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        let range = self.range(offset, buf.len())?;
        self.buf[range].copy_from_slice(buf);
        Ok(())
    }

    fn size(&self) -> u64 {
        self.buf.len() as u64
    }
}

/// A new volume with `record_size`-byte records and an empty folder in its root.
fn volume(mib: u64, record_size: u32, folder: &str) -> MemDev {
    let size = mib * 1024 * 1024;
    let mut io = MemDev {
        buf: vec![0; usize::try_from(size).expect("size")],
    };
    format_filesystem(&mut io, size, CLUSTER, record_size, None, Some(1)).expect("format");
    write::mkdir_io(&mut io, "/", folder).expect("mkdir");
    io
}

/// `count` streams of `len` bytes on `/folder`.
fn add_streams(io: &mut MemDev, folder: &str, count: usize, len: usize) {
    for n in 0..count {
        write::write_named_stream_io(
            io,
            &format!("/{folder}"),
            &format!("s{n}"),
            &vec![b'x'; len],
        )
        .expect("write the folder's stream");
    }
}

fn record(io: &mut MemDev, folder: &str) -> Vec<u8> {
    let number = read::resolve_path(io, &format!("/{folder}")).expect("the folder");
    mft_io::read_mft_record_io(io, number)
        .expect("its record")
        .1
}

fn is_listed(record: &[u8]) -> bool {
    attr_io::find_attribute(record, AttrType::AttributeList, None).is_some()
}

/// Every attribute of `record` after its index root, whole, up to the end marker.
fn after_index_root(record: &[u8]) -> Vec<(u32, Vec<u8>)> {
    attr_io::iter_attributes(record)
        .skip_while(|a| a.type_code != AttrType::IndexRoot as u32)
        .skip(1)
        .map(|a| {
            let bytes = record[a.attr_offset..a.attr_offset + a.attr_length].to_vec();
            (a.type_code, bytes)
        })
        .collect()
}

/// The record's attributes end at the end marker, in the last eight bytes used.
fn assert_ends_at_marker(record: &[u8]) {
    let used = u32::from_le_bytes(record[0x18..0x1C].try_into().unwrap()) as usize;
    let end = attr_io::iter_attributes(record)
        .last()
        .map(|a| a.attr_offset + a.attr_length)
        .expect("attributes");
    let marker = u32::from_le_bytes(record[end..end + 4].try_into().unwrap());
    assert_eq!(marker, LAST, "the end marker at {end}");
    assert_eq!(end + 8, used, "bytes used");
}

/// Add `name` to the empty `/folder`, which must move its index to a block and
/// leave everything else in the record alone. `file` tells a create from a mkdir.
fn add_name(io: &mut MemDev, folder: &str, name: &str, file: bool) {
    let before = record(io, folder);
    let root = attr_io::find_attribute(&before, AttrType::IndexRoot, Some("$I30")).expect("root");
    assert_eq!(root.resident_value_length, Some(48), "the folder is empty");
    let known = fsck::check_io(io).expect("check").findings;

    let path = format!("/{folder}");
    let added = if file {
        write::create_file_io(io, &path, name).expect("create in the folder")
    } else {
        write::mkdir_io(io, &path, name).expect("mkdir in the folder")
    };

    let after = record(io, folder);
    let root = attr_io::find_attribute(&after, AttrType::IndexRoot, Some("$I30")).expect("root");
    assert_eq!(
        root.resident_value_length,
        Some(56),
        "the root points to a block"
    );
    assert_ends_at_marker(&after);
    let left = after_index_root(&after);
    for kept in after_index_root(&before) {
        assert!(left.contains(&kept), "{:#x} after the root", kept.0);
    }

    let found = read::resolve_path(io, &format!("{path}/{name}")).expect("find it");
    assert_eq!(found, added);
    let number = read::resolve_path(io, &path).expect("the folder");
    let names: Vec<String> = read::read_dir_entries(io, number)
        .expect("list the folder")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, [name]);
    let findings = fsck::check_io(io).expect("check").findings;
    assert_eq!(findings.len(), known.len(), "{findings:?}");
}

#[test]
fn an_empty_folder_with_a_full_record_takes_a_name() {
    let mut io = volume(16, 1024, "d");
    add_streams(&mut io, "d", 12, 80);
    add_name(&mut io, "d", &"n".repeat(63), true);
}

#[test]
fn a_listed_empty_folder_keeps_its_end_marker() {
    let mut io = volume(8, 1024, "d");
    add_streams(&mut io, "d", 14, 40);
    assert!(is_listed(&record(&mut io, "d")));
    add_name(&mut io, "d", &"n".repeat(30), true);
}

#[test]
fn a_new_folder_with_a_long_name_takes_a_long_name() {
    let folder = "d".repeat(200);
    let mut io = volume(8, 1024, &folder);
    assert!(!is_listed(&record(&mut io, &folder)));
    add_name(&mut io, &folder, &"n".repeat(200), true);
}

#[test]
fn a_new_folder_with_a_long_name_takes_a_folder_with_a_long_name() {
    let folder = "d".repeat(200);
    let mut io = volume(8, 1024, &folder);
    add_name(&mut io, &folder, &"n".repeat(200), false);
}

/// Two names added to `/d` and taken away again.
fn add_and_remove_names(io: &mut MemDev) {
    for name in ["one", "two"] {
        write::create_file_io(io, "/d", name).expect("create");
    }
    for name in ["one", "two"] {
        write::unlink_io(io, &format!("/d/{name}")).expect("unlink");
    }
}

#[test]
fn an_emptied_folder_with_a_full_record_takes_a_name() {
    let mut io = volume(8, 1024, "d");
    add_and_remove_names(&mut io);
    add_streams(&mut io, "d", 12, 80);
    add_name(&mut io, "d", &"n".repeat(63), true);
}

#[test]
fn a_listed_emptied_folder_keeps_its_end_marker() {
    let mut io = volume(8, 1024, "d");
    add_and_remove_names(&mut io);
    add_streams(&mut io, "d", 14, 40);
    assert!(is_listed(&record(&mut io, "d")));
    add_name(&mut io, "d", &"n".repeat(30), true);
}

#[test]
fn a_4k_record_takes_a_long_name() {
    let mut io = volume(8, 4096, "d");
    add_streams(&mut io, "d", 14, 200);
    assert!(!is_listed(&record(&mut io, "d")));
    add_name(&mut io, "d", &"n".repeat(255), true);
}

#[test]
fn a_listed_4k_record_takes_a_long_name() {
    let mut io = volume(8, 4096, "d");
    add_streams(&mut io, "d", 96, 8);
    assert!(is_listed(&record(&mut io, "d")));
    add_name(&mut io, "d", &"n".repeat(255), true);
}
