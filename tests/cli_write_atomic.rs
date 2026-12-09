#![cfg(feature = "cli")]

use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_rust-fs-ntfs");
const REFUSAL: &str = "--atomic: NTFS cannot replace a file in one step with this driver \
                       (it does not log its own changes in $LogFile); nothing was written";

#[test]
fn write_atomic_refuses_without_reading_stdin_or_changing_the_image() {
    let img = crate::common::temp_image_path("cli_write_atomic");
    let format = Command::new(EXE)
        .args(["mkfs", "--size", "16M", &img])
        .output()
        .expect("format test image");
    assert!(format.status.success(), "{format:?}");
    let create = Command::new(EXE)
        .args(["fs", &img, "write", "/existing"])
        .stdin(Stdio::null())
        .output()
        .expect("create /existing");
    assert!(create.status.success(), "{create:?}");
    let before = crate::common::snapshot_image(&img).expect("snapshot image");
    let digest = crate::common::image_digest(&img).expect("hash image");

    for args in [
        &["/existing"][..],
        &["/missing"],
        &["--at", "1", "/existing"],
    ] {
        let mut child = Command::new(EXE)
            .args(["fs", &img, "write", "--atomic", "--json"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run write --atomic");
        // Keep the pipe open without writing, so a command that tries to
        // read stdin cannot complete.
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("check write --atomic").is_none() {
            if Instant::now() >= deadline {
                child.kill().expect("stop stalled write --atomic");
                child.wait().expect("reap stalled write --atomic");
                panic!("write --atomic {args:?} did not exit with stdin open");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let out = child
            .wait_with_output()
            .expect("collect write --atomic output");
        assert_eq!(out.status.code(), Some(3), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        let error: serde_json::Value = serde_json::from_slice(&out.stderr).expect("parse refusal");
        assert_eq!(error["error"], REFUSAL, "{args:?}");
        assert_eq!(
            crate::common::image_digest(&img).expect("hash image"),
            digest
        );
        crate::common::assert_image_unchanged(&img, &before, "write --atomic");
    }
}

#[test]
fn write_help_lists_atomic() {
    let out = Command::new(EXE)
        .args(["fs", "unused.img", "write", "--help"])
        .output()
        .expect("run write --help");
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("--atomic"));
}
