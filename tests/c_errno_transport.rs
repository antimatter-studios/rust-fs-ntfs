//! Each errno the header documents crosses the C ABI as the documented
//! code, seen by a real C consumer (#1464 AC02).
//!
//! `tests/abi/c_errno_probe.c` includes `include/fs_ntfs.h`, links this
//! crate's staticlib with the platform C compiler (`$CC`, else `cc`), and
//! drives each failure through the C entry points. It reports what
//! `fs_ntfs_last_errno` returned beside the code from the C compiler's own
//! `<errno.h>`, and the message from `fs_ntfs_last_error`. This test checks
//! every case is present, `got == want`, the C `<errno.h>` value equals the
//! one the Rust side raises (`libc`), and a failure carries a message.
//!
//! The Rust-side tests (`errno_kinds`, `errno_companion`, `errno_as_data`)
//! call the same `extern "C"` functions from Rust, so they never cross a C
//! compiler's view of the ABI; this one does. Unix only: the Windows MSVC
//! consumer needs cl.exe and is not part of this test.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::mkfs::format_filesystem;

const VOL_SIZE: u64 = 16 * 1024 * 1024;

fn fresh_volume(tag: &str) -> String {
    let dst = crate::common::temp_image_path(format!("c_errno_{tag}"));
    let f = std::fs::File::create(&dst).expect("create image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = PathIo::open_rw(Path::new(&dst)).expect("open_rw");
    format_filesystem(&mut io, VOL_SIZE, 4096, 4096, Some("ERRNO"), Some(0x1464)).expect("mkfs");
    io.sync().expect("sync");
    dst
}

/// The staticlib cargo built beside this test binary.
fn staticlib() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let deps = exe.parent().unwrap();
    for dir in [deps.parent().unwrap(), deps] {
        let p = dir.join("libfs_ntfs.a");
        if p.is_file() {
            return p;
        }
    }
    let found = std::fs::read_dir(deps)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("libfs_ntfs-") && n.ends_with(".a")
        });
    found.unwrap_or_else(|| panic!("no libfs_ntfs staticlib beside {}", exe.display()))
}

fn build_probe() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c_errno_probe");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let mut cmd = Command::new(&cc);
    cmd.arg("-std=c99")
        .arg("-Wall")
        .arg("-Werror")
        .arg("-I")
        .arg(root.join("include"))
        .arg(root.join("tests/abi/c_errno_probe.c"))
        .arg(staticlib())
        .arg("-o")
        .arg(&out)
        .args(["-lpthread", "-ldl", "-lm"]);
    if cfg!(target_os = "macos") {
        cmd.args(["-framework", "CoreFoundation", "-framework", "Security"]);
    }
    let st = cmd
        .status()
        .unwrap_or_else(|e| panic!("C compiler `{cc}` could not run (set CC): {e}"));
    assert!(st.success(), "C compiler `{cc}` failed on the errno probe");
    out
}

#[test]
fn every_documented_errno_reaches_a_c_consumer_with_its_message() {
    let img = fresh_volume("probe");
    let junk = crate::common::temp_image_path("c_errno_junk");
    std::fs::write(&junk, vec![0u8; 1024 * 1024]).unwrap();

    let probe = build_probe();
    let out = Command::new(&probe).arg(&img).arg(&junk).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe failed: {}\nstdout:\n{stdout}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    // Every case the probe must report, with the Rust side's value.
    let expected: &[(&str, i32)] = &[
        ("cleared", 0),
        ("EINVAL", libc::EINVAL),
        ("ENOENT", libc::ENOENT),
        ("success", 0),
        ("EEXIST", libc::EEXIST),
        ("ENOTDIR", libc::ENOTDIR),
        ("EISDIR", libc::EISDIR),
        ("ENOTEMPTY", libc::ENOTEMPTY),
        ("EPERM", libc::EPERM),
        ("ERANGE", libc::ERANGE),
        ("ENOSPC", libc::ENOSPC),
        ("EIO", libc::EIO),
    ];
    let lines: Vec<Vec<&str>> = stdout
        .lines()
        .map(|l| l.splitn(4, '\t').collect())
        .collect();
    let names: Vec<&str> = lines.iter().map(|f| f[0]).collect();
    let want_names: Vec<&str> = expected.iter().map(|e| e.0).collect();
    assert_eq!(names, want_names, "cases reported:\n{stdout}");

    for (fields, (name, rust_code)) in lines.iter().zip(expected) {
        let got: i32 = fields[1].parse().unwrap();
        let c_code: i32 = fields[2].parse().unwrap();
        let msg = fields.get(3).copied().unwrap_or("");
        assert_eq!(
            c_code, *rust_code,
            "{name}: C <errno.h> and Rust libc disagree"
        );
        assert_eq!(
            got, c_code,
            "{name}: errno crossed the ABI as {got}; message {msg:?}"
        );
        match *name {
            "cleared" => assert_eq!(msg, "", "cleared state keeps a message"),
            // A success resets the errno and keeps the last message.
            "success" => assert_eq!(msg, lines[2][3], "success replaced the message"),
            _ => assert!(!msg.is_empty(), "{name}: no message"),
        }
    }
    let erange = &lines[9][3];
    assert!(
        erange.chars().any(|c| c.is_ascii_digit()),
        "ERANGE message does not name the size needed: {erange:?}"
    );
}
