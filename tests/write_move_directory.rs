//! A directory moves into another directory (#1591, VALIDATE-01).
//!
//! The operation-sequence model accepts a cross-parent directory move and
//! the harness records the driver's refusal as advisory, so the
//! VALIDATE-01 scenario never executes one. This test runs one on a fresh
//! volume and grades the result with the upstream `ntfs` crate, which
//! shares none of this driver's parsing, and then with `check_io`.

use crate::common;

use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::fsck;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::write;
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::NtfsFileNamespace;
use ntfs::{Ntfs, NtfsAttributeType, NtfsReadSeek};
use std::io::BufReader;
use std::path::Path;

const VOL_SIZE: u64 = 64 * 1024 * 1024;
const CLUSTER: u32 = 4096;
const RECORD: u32 = 1024;

fn fresh_vol(tag: &str) -> String {
    let dst = common::temp_image_path(format!("move_dir_{tag}"));
    let f = std::fs::File::create(&dst).expect("create temp image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = PathIo::open_rw(Path::new(&dst)).expect("open_rw");
    format_filesystem(
        &mut io,
        VOL_SIZE,
        CLUSTER,
        RECORD,
        Some("MV"),
        Some(0x4D_56),
    )
    .expect("format_filesystem");
    <PathIo as BlockIo>::sync(&mut io).expect("sync");
    drop(io);
    dst
}

/// The record number at `path` and the parent record its `$FILE_NAME`
/// names, as the upstream crate reads them; `None` when a component is
/// not indexed.
fn upstream_lookup(img: &str, path: &str) -> Option<(u64, u64)> {
    let mut r = BufReader::new(std::fs::File::open(img).expect("open"));
    let mut ntfs = Ntfs::new(&mut r).expect("Ntfs::new");
    ntfs.read_upcase_table(&mut r).expect("upcase");
    let mut cur = ntfs.root_directory(&mut r).expect("root");
    let mut parent_ref = 0;
    for comp in path.trim_start_matches('/').split('/') {
        let idx = cur.directory_index(&mut r).expect("index");
        let mut finder = idx.finder();
        let entry = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut r, comp)?.expect("find");
        let key = entry.key().expect("key").expect("file name");
        parent_ref = key.parent_directory_reference().file_record_number();
        cur = entry.to_file(&ntfs, &mut r).expect("to_file");
    }
    // The record's own $FILE_NAME must name the same parent the index
    // entry does: the index key is a copy of it.
    let mut attrs = cur.attributes();
    let mut own_parents = Vec::new();
    while let Some(item) = attrs.next(&mut r) {
        let item = item.expect("attribute");
        let attr = item.to_attribute().expect("to_attribute");
        if attr.ty().ok() == Some(NtfsAttributeType::FileName) {
            let name = attr
                .structured_value::<_, ntfs::structured_values::NtfsFileName>(&mut r)
                .expect("file name value");
            if name.namespace() != NtfsFileNamespace::Dos {
                own_parents.push(name.parent_directory_reference().file_record_number());
            }
        }
    }
    assert_eq!(
        own_parents,
        vec![parent_ref],
        "{path}: the record's $FILE_NAME and its index entry disagree on the parent"
    );
    Some((cur.file_record_number(), parent_ref))
}

fn upstream_names(img: &str, dir: &str) -> Vec<String> {
    let mut r = BufReader::new(std::fs::File::open(img).expect("open"));
    let mut ntfs = Ntfs::new(&mut r).expect("Ntfs::new");
    ntfs.read_upcase_table(&mut r).expect("upcase");
    let mut cur = ntfs.root_directory(&mut r).expect("root");
    for comp in dir
        .trim_start_matches('/')
        .split('/')
        .filter(|c| !c.is_empty())
    {
        let idx = cur.directory_index(&mut r).expect("index");
        let mut finder = idx.finder();
        let entry = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut r, comp)
            .expect("indexed")
            .expect("find");
        cur = entry.to_file(&ntfs, &mut r).expect("to_file");
    }
    let idx = cur.directory_index(&mut r).expect("index");
    let mut it = idx.entries();
    let mut names = Vec::new();
    while let Some(entry) = it.next(&mut r) {
        if let Some(Ok(name)) = entry.expect("entry").key() {
            if name.namespace() != NtfsFileNamespace::Dos {
                names.push(name.name().to_string_lossy());
            }
        }
    }
    names
}

fn upstream_data(img: &str, path: &str) -> Vec<u8> {
    let mut r = BufReader::new(std::fs::File::open(img).expect("open"));
    let mut ntfs = Ntfs::new(&mut r).expect("Ntfs::new");
    ntfs.read_upcase_table(&mut r).expect("upcase");
    let mut cur = ntfs.root_directory(&mut r).expect("root");
    for comp in path.trim_start_matches('/').split('/') {
        let idx = cur.directory_index(&mut r).expect("index");
        let mut finder = idx.finder();
        let entry = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut r, comp)
            .expect("indexed")
            .expect("find");
        cur = entry.to_file(&ntfs, &mut r).expect("to_file");
    }
    let item = cur
        .data(&mut r, "")
        .expect("unnamed $DATA")
        .expect("data item");
    let attr = item.to_attribute().expect("to_attribute");
    let mut value = attr.value(&mut r).expect("value");
    let mut buf = vec![0u8; attr.value_length() as usize];
    let mut filled = 0;
    while filled < buf.len() {
        let n = value.read(&mut r, &mut buf[filled..]).expect("read");
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf
}

#[test]
fn a_directory_moves_into_another_directory_with_its_children() {
    let img = fresh_vol("tree");
    let p = Path::new(&img);
    write::mkdir(p, "/", "src").expect("mkdir /src");
    write::mkdir(p, "/", "dst").expect("mkdir /dst");
    let moved = write::mkdir(p, "/src", "tree").expect("mkdir /src/tree");
    write::create_file(p, "/src/tree", "leaf").expect("create leaf");
    write::write_file_contents(p, "/src/tree/leaf", b"moved with its parent").expect("write leaf");
    let (dst_rec, _) = upstream_lookup(&img, "/dst").expect("/dst indexed");

    write::move_to(p, "/src/tree", "/dst", "Bäume")
        .expect("a directory moves into another directory");

    assert!(
        upstream_lookup(&img, "/src/tree").is_none(),
        "/src still indexes the moved directory: {:?}",
        upstream_names(&img, "/src")
    );
    assert!(upstream_names(&img, "/src").is_empty(), "/src is not empty");
    let (rec, parent) = upstream_lookup(&img, "/dst/Bäume").expect("/dst indexes the move");
    assert_eq!(rec, moved, "the move keeps the directory's record");
    assert_eq!(parent, dst_rec, "the moved $FILE_NAME names /dst as parent");
    assert_eq!(upstream_names(&img, "/dst/Bäume"), vec!["leaf".to_string()]);
    assert_eq!(
        upstream_data(&img, "/dst/Bäume/leaf"),
        b"moved with its parent"
    );

    let mut io = PathIo::open_rw(p).expect("open_rw");
    let report = fsck::check_io(&mut io).expect("check the volume");
    assert!(
        report.findings.is_empty(),
        "check_io finds the volume unclean: {:?}",
        report.findings
    );
}

#[test]
fn a_directory_does_not_move_below_itself() {
    let img = fresh_vol("self");
    let p = Path::new(&img);
    write::mkdir(p, "/", "a").expect("mkdir /a");
    write::mkdir(p, "/a", "b").expect("mkdir /a/b");
    let before = common::snapshot_image(&img).expect("snapshot");

    let error = write::move_to(p, "/a", "/a/b", "a").expect_err("a directory below itself");
    assert!(
        !error.to_string().contains("not yet moved"),
        "refused as unsupported rather than as a cycle: {error}"
    );
    common::assert_image_unchanged(&img, &before, "a refused move below itself");
}
