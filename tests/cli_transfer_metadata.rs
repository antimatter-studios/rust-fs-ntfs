//! `fs.ntfs import` and `fs.ntfs export`: a requested piece of metadata is
//! kept or refused by name, an existing name is never overwritten, and a
//! local path that is the backing image is never written (#1461, #1402
//! PLATFORM-02).
//!
//! Each refusal is checked to leave the image byte for byte as it was, and
//! the local file too where there is one.

use std::fs::{self, File, FileTimes};
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 100-ns intervals between 1601-01-01 and 1970-01-01.
const NT_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

fn nt_time(t: SystemTime) -> u64 {
    let since = t.duration_since(UNIX_EPOCH).expect("after 1970");
    NT_EPOCH_OFFSET + since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos()) / 100
}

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

/// A fresh 64 MiB volume holding `/d/` and `/d/old.bin`.
fn volume(name: &str) -> String {
    let img = crate::common::temp_image_path(name);
    File::create(&img).unwrap().set_len(64 << 20).unwrap();
    let mut dev = fs_ntfs::block_io::PathIo::open_rw(Path::new(&img)).unwrap();
    fs_ntfs::mkfs::format_filesystem(&mut dev, 64 << 20, 4096, 4096, None, Some(1)).unwrap();
    drop(dev);
    fs_ntfs::write::mkdir(Path::new(&img), "/", "d").unwrap();
    fs_ntfs::write::create_file(Path::new(&img), "/d", "old.bin").unwrap();
    fs_ntfs::write::write_at(Path::new(&img), "/d/old.bin", 0, b"the old contents").unwrap();
    img
}

fn stat(img: &str, path: &str) -> fs_ntfs::read::Stat {
    let mut dev = fs_ntfs::block_io::PathIo::open_ro(Path::new(img)).unwrap();
    let record = fs_ntfs::read::resolve_path(&mut dev, path).unwrap();
    fs_ntfs::read::read_stat(&mut dev, record).unwrap()
}

fn exists(img: &str, path: &str) -> bool {
    let mut dev = fs_ntfs::block_io::PathIo::open_ro(Path::new(img)).unwrap();
    fs_ntfs::read::resolve_path(&mut dev, path).is_ok()
}

/// A local file with fixed, distinct access and modification times.
fn source(img: &str, bytes: &[u8]) -> (String, SystemTime, SystemTime) {
    let src = format!("{img}.src");
    fs::write(&src, bytes).unwrap();
    let modified = UNIX_EPOCH + Duration::new(981_173_106, 123_456_700);
    let accessed = UNIX_EPOCH + Duration::new(1_234_567_890, 987_654_300);
    File::options()
        .write(true)
        .open(&src)
        .unwrap()
        .set_times(
            FileTimes::new()
                .set_modified(modified)
                .set_accessed(accessed),
        )
        .unwrap();
    (src, modified, accessed)
}

fn cleanup(paths: &[&str]) {
    for p in paths {
        let _ = fs::remove_file(p);
    }
}

#[test]
fn import_preserve_times_keeps_the_source_times() {
    let img = volume("xfer_meta_times");
    let (src, modified, accessed) = source(&img, b"kept with its times");
    let out = fs_ntfs(&img, &["import", "--preserve=times", &src, "/d/new.bin"]);
    assert!(out.status.success(), "{}", said(&out));
    let st = stat(&img, "/d/new.bin");
    assert_eq!(st.modified_nt, nt_time(modified), "modification time");
    assert_eq!(st.accessed_nt, nt_time(accessed), "access time");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        report.contains("times"),
        "the report names what it kept: {report}"
    );
    // ntfs-3g reads the same $STANDARD_INFORMATION times at arm's length,
    // to the second (its format): 2001-02-03 04:05:06 and 2009-02-13 23:31:30.
    let info = Command::new("ntfsinfo")
        .args(["-F", "/d/new.bin", &img])
        .output()
        .unwrap_or_else(|e| {
            panic!("ntfsinfo could not be run ({e}): install ntfs-3g (`apt-get install ntfs-3g`)")
        });
    assert!(info.status.success(), "ntfsinfo: {}", said(&info));
    let info = String::from_utf8_lossy(&info.stdout);
    let first = |label: &str| {
        info.lines()
            .find(|l| l.contains(label))
            .unwrap_or_else(|| panic!("ntfsinfo prints no {label}: {info}"))
            .to_string()
    };
    assert!(
        first("File Altered Time").contains("Feb  3 04:05:06 2001"),
        "ntfs-3g's modification time: {info}"
    );
    assert!(
        first("Last Accessed Time").contains("Feb 13 23:31:30 2009"),
        "ntfs-3g's access time: {info}"
    );
    cleanup(&[&img, &src]);
}

#[test]
fn import_without_preserve_does_not_copy_times() {
    let img = volume("xfer_meta_no_times");
    let (src, modified, _) = source(&img, b"no times asked for");
    let out = fs_ntfs(&img, &["import", &src, "/d/new.bin"]);
    assert!(out.status.success(), "{}", said(&out));
    assert_ne!(stat(&img, "/d/new.bin").modified_nt, nt_time(modified));
    cleanup(&[&img, &src]);
}

/// Each preservation the driver cannot keep exits 3 by name, before the
/// image is opened for writing.
#[test]
fn import_refuses_each_preservation_it_cannot_keep() {
    let img = volume("xfer_meta_refuse");
    let (src, _, _) = source(&img, b"never written");
    let before = crate::common::image_digest(&img).unwrap();
    for what in ["links", "sparse", "xattrs", "times,xattrs"] {
        let out = fs_ntfs(
            &img,
            &["import", &format!("--preserve={what}"), &src, "/d/new.bin"],
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "--preserve={what}: {}",
            said(&out)
        );
        let refused = what.rsplit(',').next().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(refused),
            "--preserve={what} does not name {refused}: {}",
            said(&out)
        );
        assert!(!exists(&img, "/d/new.bin"), "--preserve={what} wrote PATH");
        assert!(
            crate::common::image_digest(&img).unwrap() == before,
            "--preserve={what} changed the image"
        );
    }
    cleanup(&[&img, &src]);
}

#[test]
fn import_from_stdin_cannot_preserve_times() {
    let img = volume("xfer_meta_stdin");
    let before = crate::common::image_digest(&img).unwrap();
    let out = fs_ntfs(&img, &["import", "--preserve=times", "-", "/d/new.bin"]);
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        crate::common::image_digest(&img).unwrap() == before,
        "the image changed"
    );
    cleanup(&[&img]);
}

#[test]
fn import_never_overwrites_an_existing_name() {
    let img = volume("xfer_meta_no_overwrite");
    let (src, _, _) = source(&img, b"would overwrite");
    let before = crate::common::image_digest(&img).unwrap();
    let out = fs_ntfs(&img, &["import", &src, "/d/old.bin"]);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    let out = fs_ntfs(&img, &["import", "--replace", &src, "/d/old.bin"]);
    assert_eq!(out.status.code(), Some(3), "--replace: {}", said(&out));
    assert!(
        crate::common::image_digest(&img).unwrap() == before,
        "the image changed"
    );
    cleanup(&[&img, &src]);
}

#[test]
fn import_refuses_the_image_as_its_source() {
    let img = volume("xfer_meta_import_alias");
    let link = format!("{img}.hardlink");
    fs::hard_link(&img, &link).unwrap();
    let before = crate::common::image_digest(&img).unwrap();
    for src in [&img, &link] {
        let out = fs_ntfs(&img, &["import", src, "/d/new.bin"]);
        assert_eq!(out.status.code(), Some(1), "{src}: {}", said(&out));
        assert!(
            crate::common::image_digest(&img).unwrap() == before,
            "{src}: the image changed"
        );
    }
    cleanup(&[&img, &link]);
}

/// The backing image, by its own name or by another link to it, is never
/// an export's destination, even with --replace: publishing over it would
/// replace the volume with one of its files.
#[test]
fn export_refuses_the_image_as_its_destination() {
    let img = volume("xfer_meta_export_alias");
    let link = format!("{img}.hardlink");
    fs::hard_link(&img, &link).unwrap();
    let before = crate::common::image_digest(&img).unwrap();
    for dest in [&img, &link] {
        for replace in [false, true] {
            let mut args = vec!["export", "/d/old.bin", dest.as_str()];
            if replace {
                args.push("--replace");
            }
            let out = fs_ntfs(&img, &args);
            assert_eq!(
                out.status.code(),
                Some(1),
                "{dest} {replace}: {}",
                said(&out)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("same file"),
                "{dest} {replace}: {}",
                said(&out)
            );
            assert!(
                crate::common::image_digest(&img).unwrap() == before,
                "{dest} {replace}: the image changed"
            );
        }
    }
    cleanup(&[&img, &link]);
}

#[test]
fn export_never_overwrites_an_existing_file_without_replace() {
    let img = volume("xfer_meta_export_exists");
    let dest = format!("{img}.out");
    fs::write(&dest, b"keep me").unwrap();
    let out = fs_ntfs(&img, &["export", "/d/old.bin", &dest]);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert_eq!(crate::common::read_small_file(&dest).unwrap(), b"keep me");
    let out = fs_ntfs(&img, &["export", "/d/old.bin", &dest, "--replace"]);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(
        crate::common::read_small_file(&dest).unwrap(),
        b"the old contents"
    );
    cleanup(&[&img, &dest]);
}

/// Export keeps no metadata yet; asking for any is refused by name, and
/// nothing is published.
#[test]
fn export_refuses_preservation() {
    let img = volume("xfer_meta_export_preserve");
    let dest = format!("{img}.out");
    for what in ["times", "links", "sparse", "xattrs"] {
        let out = fs_ntfs(
            &img,
            &["export", &format!("--preserve={what}"), "/d/old.bin", &dest],
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "--preserve={what}: {}",
            said(&out)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(what),
            "--preserve={what}: {}",
            said(&out)
        );
        assert!(
            !Path::new(&dest).exists(),
            "--preserve={what} published DEST"
        );
    }
    cleanup(&[&img, &dest]);
}
