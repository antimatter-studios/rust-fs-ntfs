//! A missing path is the CLI contract's `not_found` kind on every verb, in
//! JSON and with the same exit status in text (#1462, #1402 PLATFORM-03;
//! sources #1182, #1192). A missing stream or EA on a file that is there
//! is not a missing path, and does not claim to be.
//!
//! Reading verbs exit 1. Namespace verbs exit 4, the volume's state
//! refusing them, and keep the kind, as rust-fs-core's `CliError::not_found`
//! says a verb with another status must. A refusal for another reason (a
//! name already there) is exit 4 without the kind, and no refusal changes
//! the image.

#![cfg(feature = "cli")]

use std::fs::File;
use std::path::Path;
use std::process::{Command, Output};

fn fs_ntfs(img: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-fs-ntfs"))
        .arg("fs")
        .arg(img)
        .args(args)
        .output()
        .expect("spawn fs.ntfs")
}

fn said(out: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A volume with `/d/` and `/d/f` (one byte, no EA, no named stream).
fn volume(name: &str) -> String {
    let img = crate::common::temp_image_path(name);
    File::create(&img).unwrap().set_len(64 << 20).unwrap();
    let mut dev = fs_ntfs::block_io::PathIo::open_rw(Path::new(&img)).unwrap();
    fs_ntfs::mkfs::format_filesystem(&mut dev, 64 << 20, 4096, 4096, None, Some(1)).unwrap();
    drop(dev);
    fs_ntfs::write::mkdir(Path::new(&img), "/", "d").unwrap();
    fs_ntfs::write::create_file(Path::new(&img), "/d", "f").unwrap();
    fs_ntfs::write::write_at(Path::new(&img), "/d/f", 0, b"x").unwrap();
    img
}

/// `args` exits `code` with the `not_found` kind in JSON, and the same
/// status in text.
fn assert_not_found(img: &str, args: &[&str], code: i32) {
    let mut json = args.to_vec();
    json.push("--json");
    let out = fs_ntfs(img, &json);
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?} --json: {}",
        said(&out)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(r#""kind": "not_found""#),
        "{args:?} --json has no not_found kind: {}",
        said(&out)
    );
    let mut text = args.to_vec();
    text.push("--text");
    let out = fs_ntfs(img, &text);
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?} --text: {}",
        said(&out)
    );
}

#[test]
fn reading_verbs_report_a_missing_path_as_not_found() {
    let img = volume("missing_read");
    let dest = format!("{img}.out");
    for args in [
        vec!["ls", "/missing"],
        vec!["stat", "/missing"],
        vec!["streams", "/missing"],
        vec!["xattr", "/missing"],
        vec!["acl", "show", "/missing"],
        vec!["read", "/missing"],
        vec!["export", "/missing", dest.as_str()],
    ] {
        assert_not_found(&img, &args, 1);
    }
    assert!(!Path::new(&dest).exists());
    std::fs::remove_file(&img).unwrap();
}

/// The other side of the line: a missing named stream or EA on a file that
/// is there fails (exit 1) with its own error and no `not_found` kind, so a
/// script matching the kind is never told the file is gone.
#[test]
fn a_missing_stream_or_ea_on_a_present_file_is_not_not_found() {
    let img = volume("missing_named");
    for args in [
        vec!["read", "--stream", "nosuch", "/d/f", "--json"],
        vec!["xattr", "/d/f", "nosuch", "--json"],
    ] {
        let out = fs_ntfs(&img, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", said(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("not found") && !err.contains("not_found"),
            "{args:?}: {}",
            said(&out)
        );
    }
    std::fs::remove_file(&img).unwrap();
}

#[test]
fn write_does_not_report_missing_file_data_as_a_missing_path() {
    use fs_ntfs::attr_io::{attr_off, find_attribute, AttrType};
    use fs_ntfs::{mft_io, read};

    let img = volume("missing_file_data");
    let mut dev = fs_ntfs::block_io::PathIo::open_rw(Path::new(&img)).unwrap();
    let record = read::resolve_path(&mut dev, "/d/f").unwrap();
    mft_io::update_mft_record_io(&mut dev, record, |record| {
        // Model a damaged listed file whose directory entry still resolves.
        // Replace its resident $DATA with an empty $ATTRIBUTE_LIST.
        let data = find_attribute(record, AttrType::Data, None).unwrap();
        assert!(data.is_resident);
        let start = data.attr_offset;
        record[start..start + 4].copy_from_slice(&(AttrType::AttributeList as u32).to_le_bytes());
        let length = start + attr_off::RESIDENT_VALUE_LENGTH;
        record[length..length + 4].copy_from_slice(&0u32.to_le_bytes());
        Ok(())
    })
    .unwrap();
    drop(dev);
    let before = crate::common::image_digest(&img).unwrap();
    let out = fs_ntfs(&img, &["write", "/d/f", "--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert!(
        err["error"].as_str().unwrap().contains("$DATA"),
        "{}",
        said(&out)
    );
    assert!(err.get("kind").is_none(), "{}", said(&out));
    assert_eq!(crate::common::image_digest(&img).unwrap(), before);
    std::fs::remove_file(&img).unwrap();
}

#[test]
fn namespace_verbs_refuse_a_missing_path_with_exit_4_and_not_found() {
    let img = volume("missing_namespace");
    let before = crate::common::image_digest(&img).unwrap();
    for args in [
        vec!["rm", "/missing"],
        vec!["rmdir", "/missing"],
        vec!["mv", "/missing", "/d/g"],
        vec!["ln", "/missing", "/d/g"],
    ] {
        assert_not_found(&img, &args, 4);
    }
    assert!(
        crate::common::image_digest(&img).unwrap() == before,
        "a refusal changed the image"
    );
    std::fs::remove_file(&img).unwrap();
}

/// The control: a state refusal for another reason keeps exit 4 and does
/// not claim the path is missing.
#[test]
fn an_existing_name_is_refused_with_exit_4_and_no_not_found() {
    let img = volume("missing_control");
    let out = fs_ntfs(&img, &["mkdir", "/d", "--json"]);
    assert_eq!(out.status.code(), Some(4), "{}", said(&out));
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("not_found"),
        "{}",
        said(&out)
    );
    std::fs::remove_file(&img).unwrap();
}
