//! A directory this crate grew past its resident-bitmap boundary, read by
//! ntfs-3g rather than by this crate or by the `ntfs` crate (#1585,
//! STRUCT-02).
//!
//! The growth tests in `index_bitmap_growth.rs` check the grown directory
//! with the `ntfs` crate's parser, which shares this crate's reading of the
//! index layout. ntfs-3g is the independent directory reader the criterion
//! names: it walks `$INDEX_ROOT` and each `$INDEX_ALLOCATION` block with its
//! own collation and its own bounds checks, so a block, bitmap bit or routing
//! entry this crate published wrongly is a name it cannot list.
//!
//! Linux-only: ntfs-3g reads it.
#![cfg(target_os = "linux")]

use crate::common;

use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{fsck, mft_io, write};
use std::path::Path;
use std::process::{Command, Output};

const VOL_SIZE: u64 = 64 * 1024 * 1024;
const CLUSTER: u32 = 4096;
/// Sorted names leave leaves about half full, so this many need well over
/// 64 blocks of 4 KiB.
const NAMES: usize = 3000;
/// Every this-many-th name holds content.
const CONTENT_EVERY: usize = 250;

fn name(i: usize) -> String {
    format!("f_{i:04}.txt")
}

fn ntfs_3g(tool: &str, arguments: &[&str]) -> Output {
    // `ntfscat` and `ntfsfix` install into /usr/sbin.
    let path = format!(
        "/usr/sbin:/sbin:{}",
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(tool)
        .args(arguments)
        .env("PATH", path)
        .output()
        .unwrap_or_else(|error| panic!("{tool}: install ntfs-3g: {error}"));
    assert!(
        output.status.success(),
        "{tool} {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// The names ntfs-3g lists for `directory`, in the order it lists them.
///
/// ntfs-3g prints the listed directory itself as `.` and its parent as
/// `..`; they are not index entries and no name this test created.
fn ntfsls(img: &str, directory: &str) -> Vec<String> {
    let result = ntfs_3g("ntfsls", &["-p", directory, img]);
    String::from_utf8(result.stdout)
        .expect("ntfsls lists UTF-8 names")
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && line != "." && line != "..")
        .collect()
}

// The mutators' preflight, as `index_bitmap_growth.rs` runs it.
fn prepare_write(io: &mut PathIo) {
    let boot = mft_io::read_boot_params_io(io).expect("read fixture geometry");
    assert_eq!(boot.bytes_per_sector, 512);
    assert_eq!(boot.cluster_size, u64::from(CLUSTER));
    fsck::prepare_rw_mount_io(io).expect("check that the fixture can be opened for writes");
    fsck::retire_usn_journal_io(io).expect("retire the change journal");
}

#[test]
fn ntfs_3g_lists_a_directory_grown_past_sixty_four_index_blocks() {
    let img = common::temp_image_path("directory_growth_ntfs_3g");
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
        Some("NTFS3G"),
        Some(1585),
    )
    .expect("format");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");

    prepare_write(&mut io);
    write::mkdir_io(&mut io, "/", "d").expect("mkdir");

    let with_content: Vec<usize> = (0..NAMES).step_by(CONTENT_EVERY).collect();
    for i in 0..NAMES {
        prepare_write(&mut io);
        write::create_file_io(&mut io, "/d", &name(i))
            .unwrap_or_else(|e| panic!("create {} after {i} names: {e}", name(i)));
        if i % CONTENT_EVERY == 0 {
            prepare_write(&mut io);
            write::write_file_contents_io(
                &mut io,
                &format!("/d/{}", name(i)),
                format!("content of file {i}").as_bytes(),
            )
            .expect("write content");
        }
    }
    <PathIo as BlockIo>::sync(&mut io).expect("sync the grown directory");
    drop(io);

    // The independent reader lists every name the directory was given and
    // reads back every file this test wrote content to. A lost leaf, a
    // routing entry that points at the wrong block or a bitmap bit left
    // clear for a published block leaves a name out.
    //
    // The comparison is a set, not a sequence. Over a directory this size
    // ntfs-3g's `ntfsls` prints the tree in its own enumeration order:
    // measured on 1200 names, it opened with f_0379, f_0759, f_1180, while
    // the `$INDEX_ROOT` held routing keys f_0379, f_0759 and the sentinel,
    // and each child block held an ascending key range (f_0019.., f_0399..,
    // f_0779..) that the sentinel chain covers end to end. The tree is in
    // key order; `ntfsls`'s sequence is not that order, and asserting a
    // sequence against it would fail on a correct tree. The order is
    // checked below through a reader that walks the tree's keys.
    let listed = ntfsls(&img, "/d");
    let expected: Vec<String> = (0..NAMES).map(name).collect();
    let extra: Vec<&String> = listed.iter().filter(|n| !expected.contains(n)).collect();
    let missing: Vec<&String> = expected.iter().filter(|n| !listed.contains(n)).collect();
    assert!(
        listed.len() == expected.len() && extra.is_empty() && missing.is_empty(),
        "ntfs-3g lists {} of {} names; extra {:?}, missing {:?}",
        listed.len(),
        expected.len(),
        &extra[..extra.len().min(5)],
        &missing[..missing.len().min(5)]
    );

    for &i in &with_content {
        let file = format!("/d/{}", name(i));
        let output = ntfs_3g("ntfscat", &[&img, &file]);
        assert_eq!(
            output.stdout,
            format!("content of file {i}").as_bytes(),
            "ntfs-3g reads the wrong content for {file}"
        );
    }

    // The same tree, in key order, through a reader that walks it: every
    // leaf's entries ascend and the routing keys between them ascend, so a
    // leaf split that put an entry on the wrong side of its neighbours is
    // a sequence that is not sorted.
    let (ntfs, mut reader) = common::open(&img);
    let ours = common::list_names(&ntfs, &mut reader, "/d");
    assert_eq!(ours, expected, "the grown tree's key order disagrees");
    drop(reader);

    // Removal from blocks past the first eight bytes leaves the remaining
    // names readable, with no stale entry behind.
    for i in (NAMES - 200)..NAMES {
        write::unlink(Path::new(&img), &format!("/d/{}", name(i))).expect("unlink");
    }
    let listed = ntfsls(&img, "/d");
    let expected: Vec<String> = (0..NAMES - 200).map(name).collect();
    let extra: Vec<&String> = listed.iter().filter(|n| !expected.contains(n)).collect();
    let missing: Vec<&String> = expected.iter().filter(|n| !listed.contains(n)).collect();
    assert!(
        listed.len() == expected.len() && extra.is_empty() && missing.is_empty(),
        "after removal ntfs-3g lists {} of {} names; extra {:?}, missing {:?}",
        listed.len(),
        expected.len(),
        &extra[..extra.len().min(5)],
        &missing[..missing.len().min(5)]
    );

    std::fs::remove_file(&img).unwrap();
}
