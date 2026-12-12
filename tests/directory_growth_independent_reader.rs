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

    // The independent reader lists every name the directory was given, in
    // NTFS upcase order, and reads back every file this test wrote content
    // to. A lost leaf, a routing entry that points at the wrong block or a
    // bitmap bit left clear for a published block leaves names out.
    let listed = ntfsls(&img, "/d");
    let expected: Vec<String> = (0..NAMES).map(name).collect();
    // Name the entries that disagree rather than only the counts: a name the
    // reader lists twice, or one it lists and this test never created, is
    // the difference between a duplicated key and a stale block.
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
    assert_eq!(
        listed.len(),
        expected.len(),
        "ntfs-3g lost names past the count check"
    );
    // Name the first position that disagrees: a leaf split that put an entry
    // on the wrong side of its neighbours, and a reader that prints in an
    // order other than the collation, both look like a reordered list.
    if let Some(at) = (0..expected.len()).find(|&i| listed[i] != expected[i]) {
        let from = at.saturating_sub(2);
        let to = (at + 3).min(expected.len());
        panic!(
            "the first name out of place is at {at}: ntfs-3g {:?}, wanted {:?}",
            &listed[from..to],
            &expected[from..to]
        );
    }

    for &i in &with_content {
        let file = format!("/d/{}", name(i));
        let output = ntfs_3g("ntfscat", &[&img, &file]);
        assert_eq!(
            output.stdout,
            format!("content of file {i}").as_bytes(),
            "ntfs-3g reads the wrong content for {file}"
        );
    }

    // Removal from blocks past the first eight bytes leaves the remaining
    // names readable, with no stale entry behind.
    for i in (NAMES - 200)..NAMES {
        write::unlink(Path::new(&img), &format!("/d/{}", name(i))).expect("unlink");
    }
    let listed = ntfsls(&img, "/d");
    let expected: Vec<String> = (0..NAMES - 200).map(name).collect();
    assert_eq!(listed, expected, "ntfs-3g disagrees after removal");

    std::fs::remove_file(&img).unwrap();
}
