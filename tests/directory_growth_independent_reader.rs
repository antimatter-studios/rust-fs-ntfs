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

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::{fsck, idx_block, mft_io, write};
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
fn prepare_write(io: &mut impl BlockIo) {
    let boot = mft_io::read_boot_params_io(io).expect("read fixture geometry");
    assert_eq!(boot.bytes_per_sector, 512);
    assert_eq!(boot.cluster_size, u64::from(CLUSTER));
    fsck::prepare_rw_mount_io(io).expect("check that the fixture can be opened for writes");
    fsck::retire_usn_journal_io(io).expect("retire the change journal");
}

// Keep the exact images ntfs-3g graded for the Windows leg of CI. Expected
// names and hashes come from the inputs, independently of both readers.
fn capture_for_windows(
    out: &Path,
    image: &Path,
    stage: &str,
    names: &[String],
    payloads: &[Vec<u8>],
) {
    use sha2::{Digest, Sha256};
    use std::io::{BufWriter, Write};

    std::fs::create_dir_all(out).expect("create Windows evidence directory");
    common::copy_sparse(image, out.join(format!("{stage}.img")))
        .expect("copy the volume for Windows");
    std::fs::write(
        out.join(format!("{stage}.sha256")),
        common::sha256_file(image).expect("hash the volume ntfs-3g read"),
    )
    .expect("write the volume digest");

    let manifest = std::fs::File::create(out.join(format!("{stage}.tsv")))
        .expect("create the expected Windows listing");
    let mut manifest = BufWriter::new(manifest);
    for (i, name) in names.iter().enumerate() {
        let payload = payloads.get(i).map_or(&[][..], Vec::as_slice);
        writeln!(
            manifest,
            "{name}\t{}\t{:x}",
            payload.len(),
            Sha256::digest(payload)
        )
        .expect("write the expected file");
    }
    manifest
        .flush()
        .expect("finish the expected Windows listing");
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

#[test]
fn ntfs_3g_reads_fragmented_index_growth_and_collapse_with_a_nonresident_bitmap() {
    use common::{counted_saves::UnsyncedIo, ScratchVolume};

    const EARLIER: usize = 72;
    const TOTAL: usize = 480;
    // Long keys drive splits and root push-down with fewer file creations.
    let suffix = "x".repeat(200);
    let names: Vec<_> = (0..TOTAL).map(|i| format!("f_{i:04}_{suffix}")).collect();
    let payloads: Vec<_> = (0..EARLIER)
        .map(|i| {
            // Interleave reservations for nonresident file data with index growth.
            let size = if i % 8 == 0 { 8192 } else { 23 };
            vec![i as u8; size]
        })
        .collect();

    let image = ScratchVolume::new("fragmented-index-ntfs-3g", VOL_SIZE);
    let mut io = UnsyncedIo::open_scratch(image.path()).expect("open scratch volume");
    format_filesystem(
        &mut io,
        VOL_SIZE,
        CLUSTER,
        CLUSTER,
        Some("FRAGI30"),
        Some(1585),
    )
    .expect("format");
    prepare_write(&mut io);
    let directory = write::mkdir_io(&mut io, "/", "d").expect("mkdir");
    io.assert_saved();

    for (name, payload) in names.iter().zip(&payloads) {
        prepare_write(&mut io);
        write::create_file_io(&mut io, "/d", name).expect("create earlier file");
        io.assert_saved();
        prepare_write(&mut io);
        write::write_file_contents_io(&mut io, &format!("/d/{name}"), payload)
            .expect("write earlier file");
        io.assert_saved();
    }

    let initial = idx_block::load_for_directory_io(&mut io, directory).expect("initial index");
    assert_eq!(
        initial.bitmap.len(),
        8,
        "the fixture begins below 64 blocks"
    );
    // Model a bitmap moved out of a full base record, as in #1600.
    prepare_write(&mut io);
    write::promote_attribute_to_nonresident_io(
        &mut io,
        "/d",
        AttrType::Bitmap,
        Some("$I30"),
        &initial.bitmap,
    )
    .expect("move the bitmap out of the directory record");
    io.assert_saved();

    for name in &names[EARLIER..] {
        prepare_write(&mut io);
        write::create_file_io(&mut io, "/d", name)
            .unwrap_or_else(|error| panic!("create {name} with a nonresident bitmap: {error}"));
        io.assert_saved();
    }

    let verify = |io: &mut UnsyncedIo, expected: &[String], stage: &str| {
        io.persist().expect("persist before ntfs-3g readback");
        let (_, record) = mft_io::read_mft_record_io(io, directory).expect("directory record");
        let bitmap = attr_io::find_attribute(&record, AttrType::Bitmap, Some("$I30"))
            .expect("directory bitmap");
        assert!(!bitmap.is_resident, "bitmap became resident {stage}");
        let index = idx_block::load_for_directory_io(io, directory).expect("load index");
        let allocated = index.allocated_block_vcns();
        assert_eq!(
            index.tree_block_vcns(io).expect("follow index routing"),
            allocated,
            "reachable and allocated blocks disagree {stage}"
        );

        let img = image.path_str();
        let mut listed = ntfsls(img, "/d");
        listed.sort_unstable();
        assert_eq!(listed.len(), expected.len(), "ntfs-3g name count {stage}");
        for (listed, expected) in listed.iter().zip(expected) {
            assert_eq!(listed, expected, "ntfs-3g listing {stage}");
        }
        let (ntfs, mut reader) = common::open(img);
        let ordered = common::list_names(&ntfs, &mut reader, "/d");
        assert!(ordered == expected, "tree key order disagrees {stage}");
        // Check the empty files too. The Windows manifest describes every
        // listed file, so both readers must grade the same set of contents.
        for (i, name) in expected.iter().enumerate() {
            let payload = payloads.get(i).map_or(&[][..], Vec::as_slice);
            let out = ntfs_3g("ntfscat", &[img, &format!("/d/{name}")]);
            assert!(out.stdout == payload, "ntfs-3g content of {name} {stage}");
        }
        (index, allocated.len())
    };

    let (grown, grown_blocks) = verify(&mut io, &names, "after growth");
    assert!(grown_blocks > 64, "only {grown_blocks} blocks in use");
    assert!(
        grown.bitmap.len() > 8,
        "the nonresident bitmap did not grow"
    );
    let runs = &grown.runs;
    assert!(
        runs.iter().all(|run| run.lcn.is_some())
            && runs
                .windows(2)
                .any(|pair| pair[0].lcn.map(|lcn| lcn + pair[0].length) != pair[1].lcn),
        "expected physically fragmented index blocks, got {:?}",
        runs
    );
    // On a copy, send an interior route to an unallocated VCN. Both the
    // tree walk and a create must refuse, and the create must leave every
    // byte of the damaged volume as it found it.
    refuses_a_corrupted_routing_entry(image.path(), directory, &grown);
    let root_children = grown.root_children.expect("read root routing entries");
    assert!(
        root_children.len() < grown_blocks,
        "some allocated blocks must be reached through an interior block"
    );
    let windows_capture = std::env::var_os("NTFS_DIRECTORY_GROWTH_CAPTURE");
    if let Some(out) = &windows_capture {
        capture_for_windows(Path::new(out), image.path(), "grown", &names, &payloads);
    }

    for name in &names[EARLIER..] {
        prepare_write(&mut io);
        write::unlink_io(&mut io, &format!("/d/{name}"))
            .unwrap_or_else(|error| panic!("unlink {name}: {error}"));
        io.assert_saved();
    }
    let (_, remaining_blocks) = verify(&mut io, &names[..EARLIER], "after removal");
    assert!(
        remaining_blocks < grown_blocks,
        "removing the later names did not free any index blocks"
    );
    if let Some(out) = &windows_capture {
        capture_for_windows(
            Path::new(out),
            image.path(),
            "collapsed",
            &names[..EARLIER],
            &payloads,
        );
    }
}

/// Rewrites, on a copy of `source`, the child VCN of the first entry of an
/// interior block the root routes to, pointing it past every allocated block,
/// and requires the tree walk and the writer to refuse the index.
fn refuses_a_corrupted_routing_entry(
    source: &Path,
    directory: u64,
    grown: &idx_block::IndexAllocation,
) {
    use common::ScratchVolume;

    const HEADER: usize = 0x18;
    const NODE_HAS_CHILDREN: u8 = 0x01;
    const ENTRY_HAS_SUBNODE: u16 = 0x01;

    let le16 = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let le32 = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());

    let mut copy = ScratchVolume::copy_of("fragmented-index-corrupt-route", source);
    let index = idx_block::load_for_directory_io(&mut copy, directory).expect("load copied index");
    let allocated = index.allocated_block_vcns();
    assert_eq!(
        allocated,
        grown.allocated_block_vcns(),
        "the copy holds the grown index"
    );
    let bogus = allocated.last().expect("allocated blocks") + 1;

    // The root reaches fewer blocks than are allocated, so one of its
    // children is interior.
    let interior = index
        .root_children
        .clone()
        .expect("read root routing entries")
        .into_iter()
        .find(|&vcn| {
            let block = idx_block::read_indx_block_io(&mut copy, &index, vcn).expect("read block");
            block[HEADER + 12] & NODE_HAS_CHILDREN != 0
        })
        .expect("an interior block below the root");

    let mut previous = None;
    idx_block::update_indx_block_io(&mut copy, &index, interior, |block| {
        let entry = HEADER + le32(block, HEADER) as usize;
        assert_ne!(
            le16(block, entry + 12) & ENTRY_HAS_SUBNODE,
            0,
            "an interior block's first entry routes to a child"
        );
        let child = entry + le16(block, entry + 8) as usize - 8;
        previous = Some(u64::from_le_bytes(
            block[child..child + 8].try_into().unwrap(),
        ));
        block[child..child + 8].copy_from_slice(&bogus.to_le_bytes());
        Ok(())
    })
    .expect("corrupt the routing entry");
    let previous = previous.expect("the routing entry was read");
    assert!(
        allocated.binary_search(&previous).is_ok(),
        "before corruption the entry routed to allocated VCN {previous}"
    );

    let index = idx_block::load_for_directory_io(&mut copy, directory).expect("reload index");
    let error = index
        .tree_block_vcns(&mut copy)
        .expect_err("a route to an unallocated block must be refused");
    assert!(
        error.to_string().contains(&format!("VCN {bogus}")),
        "the refusal names the unallocated VCN {bogus}: {error}"
    );

    prepare_write(&mut copy);
    let before = copy.snapshot();
    let result = write::create_file_io(&mut copy, "/d", "refused-write.txt");
    copy.assert_unchanged(&before, "create in the damaged directory");
    let error = result.expect_err("create must refuse an unallocated child VCN");
    assert!(
        error.to_string().contains(&format!("VCN {bogus}")),
        "create must report the unallocated VCN {bogus}: {error}"
    );
}
