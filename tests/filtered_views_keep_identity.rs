//! A filtered view keeps each entry's identity and never grants or deletes
//! (#1463, PLATFORM-04, source #1319 AC06).
//!
//! The host listing (`facade::Filesystem::read_dir` and the C ABI's
//! `fs_ntfs_dir_open`) leaves the metafiles out (#499). These tests show the
//! filter is by identity alone: every entry a host sees carries the record
//! number the raw index gives it, a user file marked hidden or system is
//! still listed under the same record, listing writes nothing, and what the
//! filter drops is exactly the metafiles, which stay on the volume. The raw
//! listing is the negative control: it does show the metafiles.

#![allow(unused_unsafe)]

use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::facade::Filesystem;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::read;
use fs_ntfs::write::{self, file_attr, FileAttributesChange};
use fs_ntfs::{
    fs_ntfs_dir_close, fs_ntfs_dir_next, fs_ntfs_dir_open, fs_ntfs_mount, fs_ntfs_umount,
};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

const VOL_SIZE: u64 = 16 * 1024 * 1024;
const FIRST_USER_RECORD: u64 = 24;

#[repr(C)]
struct DirentMirror {
    file_record_number: u64,
    file_type: u8,
    name_len: u16,
    name: [u8; 256],
}

/// A volume with a plain file, a hidden file, a system file and a
/// hidden+system directory.
fn volume(tag: &str) -> String {
    let img = crate::common::temp_image_path(tag);
    let f = std::fs::File::create(&img).expect("create image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).expect("format");
    write::create_file_io(&mut io, "/", "plain.txt").expect("plain");
    write::create_file_io(&mut io, "/", "hidden.txt").expect("hidden");
    write::create_file_io(&mut io, "/", "system.txt").expect("system");
    write::mkdir_io(&mut io, "/", "hs_dir").expect("hs_dir");
    let mark = |io: &mut PathIo, p: &str, add: u32| {
        write::set_file_attributes_io(io, p, FileAttributesChange { add, remove: 0 })
            .unwrap_or_else(|e| panic!("mark {p}: {e}"))
    };
    mark(&mut io, "/hidden.txt", file_attr::HIDDEN);
    mark(&mut io, "/system.txt", file_attr::SYSTEM);
    mark(&mut io, "/hs_dir", file_attr::HIDDEN | file_attr::SYSTEM);
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    img
}

fn raw_root(img: &str) -> BTreeMap<String, u64> {
    let mut io = PathIo::open_ro(Path::new(img)).expect("open_ro");
    read::read_dir_entries(&mut io, read::ROOT_RECORD_NUMBER)
        .expect("raw root")
        .into_iter()
        .map(|e| (e.name, e.record_number))
        .collect()
}

fn facade_root(img: &str) -> BTreeMap<String, u64> {
    Filesystem::mount(img)
        .expect("mount")
        .read_dir("/")
        .expect("read_dir /")
        .into_iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| (e.name, e.file_record_number))
        .collect()
}

fn c_abi_root(img: &str) -> BTreeMap<String, u64> {
    let img_c = CString::new(img).unwrap();
    let fs = unsafe { fs_ntfs_mount(img_c.as_ptr()) };
    assert!(!fs.is_null(), "mount {img}");
    let root = CString::new("/").unwrap();
    let it = unsafe { fs_ntfs_dir_open(fs, root.as_ptr() as *const c_char) };
    assert!(!it.is_null(), "dir_open /");
    let mut out = BTreeMap::new();
    loop {
        let de = unsafe { fs_ntfs_dir_next(it) };
        if de.is_null() {
            break;
        }
        let m = unsafe { &*(de as *const DirentMirror) };
        let name = unsafe { CStr::from_ptr(m.name.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        if name != "." && name != ".." {
            out.insert(name, m.file_record_number);
        }
    }
    unsafe { fs_ntfs_dir_close(it) };
    unsafe { fs_ntfs_umount(fs) };
    out
}

/// Every entry a host sees carries the raw index's record number, and the
/// filter drops exactly the records below the first user record.
#[test]
fn the_host_views_keep_the_raw_identity_and_drop_only_metafiles() {
    let img = volume("views_identity");
    let raw = raw_root(&img);
    // Negative control: the raw view does list the metafiles.
    assert!(
        raw.contains_key("$MFT") && raw.contains_key("$Extend"),
        "{raw:?}"
    );

    let expected: BTreeMap<String, u64> = raw
        .iter()
        .filter(|(_, rn)| **rn >= FIRST_USER_RECORD)
        .map(|(n, rn)| (n.clone(), *rn))
        .collect();
    assert_eq!(facade_root(&img), expected, "facade view");
    assert_eq!(c_abi_root(&img), expected, "C ABI view");
}

/// Hidden and system user entries are not filtered: hiding is the host's
/// choice, made from the attribute, not this crate's.
#[test]
fn hidden_and_system_user_entries_are_listed_under_their_record() {
    let img = volume("views_hidden_system");
    let raw = raw_root(&img);
    let facade = facade_root(&img);
    for name in ["plain.txt", "hidden.txt", "system.txt", "hs_dir"] {
        let rn = raw
            .get(name)
            .unwrap_or_else(|| panic!("raw lists no {name}"));
        assert_eq!(facade.get(name), Some(rn), "{name} in the facade view");
    }
    let fs = Filesystem::mount(&img).expect("mount");
    for name in ["hidden.txt", "system.txt"] {
        fs.stat(&format!("/{name}")).expect("stat");
    }
    assert!(fs.read_dir("/hs_dir").is_ok(), "hidden+system dir opens");
}

/// Marking an entry hidden or system changes its attributes, not its
/// identity: the record number before and after is the same.
#[test]
fn marking_hidden_keeps_the_record_number() {
    let img = crate::common::temp_image_path("views_mark_identity");
    let f = std::fs::File::create(&img).expect("create");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).expect("format");
    let before = write::create_file_io(&mut io, "/", "f.txt").expect("create");
    write::set_file_attributes_io(
        &mut io,
        "/f.txt",
        FileAttributesChange {
            add: file_attr::HIDDEN | file_attr::SYSTEM,
            remove: 0,
        },
    )
    .expect("mark");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    drop(io);
    assert_eq!(facade_root(&img).get("f.txt"), Some(&before));
}

/// Listing through any view writes nothing, and the metafiles a view hides
/// are still on the volume.
#[test]
fn listing_writes_nothing_and_hides_without_deleting() {
    let img = volume("views_no_write");
    let before = crate::common::image_digest(&img).expect("digest image");
    let _ = facade_root(&img);
    let _ = c_abi_root(&img);
    let fs = Filesystem::mount(&img).expect("mount");
    let _ = fs.read_dir("/hs_dir").expect("read_dir");
    let _ = fs.read_dir("/$Extend").expect("read_dir $Extend");
    assert!(
        crate::common::image_digest(&img).expect("redigest image") == before,
        "a listing changed the image"
    );
    for m in ["$MFT", "$Volume", "$Bitmap", "$UpCase", "$Extend"] {
        fs.stat(&format!("/{m}"))
            .unwrap_or_else(|e| panic!("{m} gone: {e}"));
    }
}
