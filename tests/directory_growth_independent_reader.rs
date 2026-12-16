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
use fs_ntfs::{fsck, idx_block, index_io, mft_io, read, write};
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
fn ntfs_3g_reads_the_single_directory_from_the_1522_regression() {
    use common::{counted_saves::UnsyncedIo, ScratchVolume};

    // The original split-extents setup (#1346) put 1,800 one-cluster
    // files under /c on a 64 MiB image with 4 KiB FILE records.
    const FILES: usize = 1800;
    let names: Vec<_> = (1..=FILES).map(|i| i.to_string()).collect();
    let payload = vec![0xc5; CLUSTER as usize];
    let image = ScratchVolume::new("index-growth-1522-ntfs-3g", VOL_SIZE);
    let img = image.path_str();
    let read_bitmap = || ntfs_3g("ntfscat", &["-a", "0xb0", "-n", "$I30", img, "/c"]).stdout;
    let mut io = UnsyncedIo::open_scratch(image.path()).expect("open scratch volume");
    format_filesystem(
        &mut io,
        VOL_SIZE,
        CLUSTER,
        CLUSTER,
        Some("CLI SPLIT"),
        Some(1346),
    )
    .expect("format");
    prepare_write(&mut io);
    let directory = write::mkdir_io(&mut io, "/", "c").expect("mkdir /c");
    for (i, name) in names.iter().enumerate() {
        write::create_file_io(&mut io, "/c", name)
            .unwrap_or_else(|error| panic!("create /c/{name}: {error}"));
        write::replace_file_contents_io(&mut io, &format!("/c/{name}"), &payload)
            .unwrap_or_else(|error| panic!("write /c/{name}: {error}"));
        io.assert_saved();
        if i == 499 {
            io.persist()
                .expect("persist before checking the initial bitmap");
            assert_eq!(read_bitmap().len(), 8, "initial $Bitmap:$I30");
        }
    }

    let index = idx_block::load_for_directory_io(&mut io, directory).expect("load the grown index");
    let reachable = index
        .tree_block_vcns(&mut io)
        .expect("walk the grown index");
    assert_eq!(reachable, index.allocated_block_vcns());
    assert!(
        reachable.len() > 64,
        "the directory never used more than 64 blocks"
    );
    io.persist().expect("persist before ntfs-3g readback");

    let bitmap = read_bitmap();
    assert!(bitmap.len() > 8, "the directory never grew its bitmap");
    assert_eq!(bitmap, index.bitmap, "ntfs-3g read a different bitmap");
    let mut listed = ntfsls(img, "/c");
    listed.sort_unstable();
    let mut expected = names;
    expected.sort_unstable();
    assert_eq!(listed, expected, "ntfs-3g listing after /c grows");
    for name in &expected {
        let out = ntfs_3g("ntfscat", &[img, &format!("/c/{name}")]);
        assert!(
            out.stdout == payload,
            "ntfs-3g read the wrong bytes for /c/{name}"
        );
    }
    if let Some(out) = std::env::var_os("NTFS_DIRECTORY_GROWTH_CAPTURE") {
        capture_for_windows(
            Path::new(&out),
            image.path(),
            "single-directory",
            &expected,
            &vec![payload; FILES],
        );
    }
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
    refuses_a_routing_cycle(image.path(), directory, &names[0]);
    refuses_a_stale_file_reference(image.path(), &names[0]);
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

    let mut copy = ScratchVolume::copy_of("fragmented-index-corrupt-route", source);
    let index = idx_block::load_for_directory_io(&mut copy, directory).expect("load copied index");
    let allocated = index.allocated_block_vcns();
    assert_eq!(
        allocated,
        grown.allocated_block_vcns(),
        "the copy holds the grown index"
    );
    let bogus = allocated.last().expect("allocated blocks") + 1;

    let interior = first_root_child(&index);
    replace_first_child(&mut copy, &index, interior, bogus);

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

fn first_root_child(index: &idx_block::IndexAllocation) -> u64 {
    *index
        .root_children
        .as_deref()
        .and_then(|children| children.first())
        .expect("the root has a leftmost child")
}

fn replace_first_child(
    io: &mut impl BlockIo,
    index: &idx_block::IndexAllocation,
    interior: u64,
    target: u64,
) {
    const HEADER: usize = idx_block::INDX_INDEX_HEADER_OFFSET;
    const ENTRY_HAS_SUBNODE: u16 = 0x01;

    idx_block::update_indx_block_io(io, index, interior, |block| {
        assert_ne!(
            block[HEADER + 12] & index_io::IH_FLAG_HAS_SUBNODES,
            0,
            "interior block"
        );
        let entries_offset = u32::from_le_bytes(block[HEADER..HEADER + 4].try_into().unwrap());
        let entry = HEADER + entries_offset as usize;
        let entry_length = u16::from_le_bytes(block[entry + 8..entry + 10].try_into().unwrap());
        let flags = u16::from_le_bytes(block[entry + 12..entry + 14].try_into().unwrap());
        assert_ne!(flags & ENTRY_HAS_SUBNODE, 0, "first entry has a child");
        let child = entry + usize::from(entry_length) - 8;
        let previous = u64::from_le_bytes(block[child..child + 8].try_into().unwrap());
        assert_ne!(previous, interior, "the route did not already cycle");
        assert!(
            index
                .allocated_block_vcns()
                .binary_search(&previous)
                .is_ok(),
            "before corruption the entry routed to allocated VCN {previous}"
        );
        block[child..child + 8].copy_from_slice(&target.to_le_bytes());
        Ok(())
    })
    .expect("replace the first child VCN");
}

fn refuses_a_routing_cycle(source: &Path, directory: u64, first_name: &str) {
    let mut copy = common::ScratchVolume::copy_of("fragmented-index-cycle", source);
    let path = format!("/d/{first_name}");
    read::resolve_path(&mut copy, &path).expect("resolve the leftmost name before corruption");
    let index = idx_block::load_for_directory_io(&mut copy, directory).expect("load copied index");
    let interior = first_root_child(&index);
    replace_first_child(&mut copy, &index, interior, interior);

    let error = read::resolve_path(&mut copy, &path).expect_err("lookup must refuse a cycle");
    assert!(
        error.contains(&format!("cycle at index VCN {interior}")),
        "{error}"
    );

    // This name sorts before the first existing name, so insertion follows
    // the same leftmost route as the lookup that encountered the cycle.
    prepare_write(&mut copy);
    let before = copy.snapshot();
    let result = write::create_file_io(&mut copy, "/d", "a.txt");
    copy.assert_unchanged(&before, "create through a routing cycle");
    let error = result.expect_err("create must refuse a repeated child VCN");
    assert!(
        error.contains(&format!("repeated VCN {interior}")),
        "{error}"
    );
}

fn refuses_a_stale_file_reference(source: &Path, name: &str) {
    let mut copy = common::ScratchVolume::copy_of("fragmented-index-stale-reference", source);
    let path = format!("/d/{name}");
    let target = read::resolve_path(&mut copy, &path).expect("resolve the live reference");
    let (_, record) = mft_io::read_mft_record_io(&mut copy, target).expect("read target record");
    let sequence = mft_io::record_sequence(&record);
    assert_ne!(
        sequence, 0,
        "the live reference must have a sequence to check"
    );
    let next = sequence.wrapping_add(1).max(1);
    // Model a reused MFT slot while leaving the grown directory's index as-is.
    mft_io::update_mft_record_io(&mut copy, target, |record| {
        record[0x10..0x12].copy_from_slice(&next.to_le_bytes());
        Ok(())
    })
    .expect("advance the target record's sequence");

    let error = read::resolve_path(&mut copy, &path).expect_err("lookup must refuse a stale name");
    assert!(
        error.contains("stale") && error.contains(&format!("record {target} with sequence")),
        "{error}"
    );

    prepare_write(&mut copy);
    let before = copy.snapshot();
    let result = write::unlink_io(&mut copy, &path);
    copy.assert_unchanged(&before, "unlink through a stale file reference");
    let error = result.expect_err("unlink must refuse a stale name");
    assert!(
        error.contains("stale") && error.contains(&format!("record {target} with sequence")),
        "{error}"
    );
}

#[test]
fn ntfs_3g_reads_a_directory_that_outgrows_its_full_base_record() {
    let mut image = common::ScratchVolume::new("full-base-directory-ntfs-3g", VOL_SIZE);
    format_filesystem(
        &mut image,
        VOL_SIZE,
        CLUSTER,
        1024,
        Some("FULLI30"),
        Some(1585),
    )
    .expect("format with 1 KiB FILE records");
    prepare_write(&mut image);
    let parent_name = "d".repeat(180);
    let parent = format!("/{parent_name}");
    let directory = write::mkdir_io(&mut image, "/", &parent_name).expect("mkdir");
    let earlier_name = "earlier.txt";
    let earlier = format!("{parent}/{earlier_name}");
    write::create_file_io(&mut image, &parent, earlier_name).expect("create earlier file");
    write::write_file_contents_io(&mut image, &earlier, b"earlier contents")
        .expect("write content");
    let ea = [7; 800];
    write::write_ea_io(&mut image, &parent, b"USER.BIG", &ea, 0)
        .expect("fill the attribute family");

    let (_, mut record) = mft_io::read_mft_record_io(&mut image, directory).expect("base record");
    assert!(attr_io::find_attribute(&record, AttrType::AttributeList, None).is_some());
    assert_eq!(
        index_io::index_root_flags(&record).expect("resident index root")
            & index_io::IH_FLAG_HAS_SUBNODES,
        0,
        "the index starts entirely in the base record"
    );
    let added = format!("new-{}", "x".repeat(200));
    let entry = index_io::build_file_name_index_entry(0, 0, &added, 0, false).expect("build key");
    let error = index_io::insert_entry_into_index_root(&mut record, &entry, &added)
        .expect_err("the directory's base record has no room for this key");
    assert!(error.contains("exceeds record capacity"), "{error}");

    write::create_file_io(&mut image, &parent, &added).expect("grow past the base record");
    let new_path = format!("{parent}/{added}");
    write::write_file_contents_io(&mut image, &new_path, b"new contents")
        .expect("write new content");
    let list = read::read_attribute_value(&mut image, directory, AttrType::AttributeList, None)
        .expect("read the grown attribute list");
    let entries = read::parse_attribute_list(&list).expect("parse the grown attribute list");
    assert!(
        entries.iter().any(|entry| {
            entry.record_number != directory
                && [AttrType::IndexAllocation as u32, AttrType::Bitmap as u32]
                    .contains(&entry.type_code)
        }),
        "the full base record must put an index attribute in an extension"
    );
    assert_eq!(
        write::list_eas_io(&mut image, &parent).expect("read directory EA")[0].value,
        ea
    );
    write::create_file_io(&mut image, &parent, "Zebra.txt").expect("insert a mixed-case name");
    image.sync().expect("persist before ntfs-3g readback");
    let img = image.path_str();
    let info = ntfs_3g("ntfsinfo", &["-F", &parent, img]);
    let info = String::from_utf8_lossy(&info.stdout);
    let bitmap_record = info
        .lines()
        .find_map(|line| {
            line.strip_prefix("Dumping attribute $BITMAP (0xb0) from mft record ")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or_else(|| panic!("ntfsinfo did not report the directory bitmap:\n{info}"));
    assert!(
        bitmap_record != directory
            && entries.iter().any(|entry| {
                entry.type_code == AttrType::Bitmap as u32
                    && entry.name.as_deref() == Some("$I30")
                    && entry.record_number == bitmap_record
            }),
        "ntfsinfo must find $Bitmap:$I30 in the listed extension, got record {bitmap_record}"
    );
    let mut names = ntfsls(img, &parent);
    names.sort_unstable();
    assert_eq!(names, ["Zebra.txt", earlier_name, &added]);
    // The index uses upcase collation: Zebra sorts last in key order.
    let (ntfs, mut reader) = common::open(img);
    assert_eq!(
        common::list_names(&ntfs, &mut reader, &parent),
        [earlier_name, &added, "Zebra.txt"]
    );
    let names = [earlier_name.to_owned(), added, "Zebra.txt".to_owned()];
    let payloads = [
        b"earlier contents".to_vec(),
        b"new contents".to_vec(),
        Vec::new(),
    ];
    for (name, payload) in names.iter().zip(&payloads) {
        let path = format!("{parent}/{name}");
        assert_eq!(ntfs_3g("ntfscat", &[img, &path]).stdout, *payload, "{path}");
    }
    if let Some(out) = std::env::var_os("NTFS_DIRECTORY_GROWTH_CAPTURE") {
        capture_for_windows(
            Path::new(&out),
            image.path(),
            "full-base-record",
            &names,
            &payloads,
        );
    }
}
