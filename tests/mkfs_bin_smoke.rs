//! Smoke test for the `rust-ntfs format` binary subcommand.
//!
//! Pre-creates a 64 MiB regular file, runs the binary against it with a
//! known label + serial, then re-opens the file via the upstream `ntfs`
//! crate's parser (same path the existing `mkfs_roundtrip` test uses)
//! and verifies the on-disk layout the binary produced is parseable
//! and reflects the CLI args. Catches:
//!   - args plumbed to format_filesystem() correctly (label, serial propagate)
//!   - file-as-device path opens R/W under the binary's process
//!   - resulting bytes parse cleanly via the upstream crate (same library
//!     Windows + our FSKit extension would use to read the volume)
//!
//! The test deliberately mirrors the structure of `mkfs_roundtrip.rs`.
//! The authoritative correctness check is Microsoft's chkdsk in the
//! windows-validation CI job — these crate-internal tests just confirm
//! the binary is plumbed through to the formatter at all.

use crate::common;

use ntfs::Ntfs;
use std::process::Command;

const SIZE_BYTES: u64 = 64 * 1024 * 1024;
const TEST_LABEL: &str = "BINSMOKE";
const TEST_SERIAL_HEX: &str = "deadbeefcafe1234";
const TEST_SERIAL: u64 = 0xdeadbeefcafe1234;

/// The `rust-ntfs` binary, which cargo builds only with the test-only
/// `harness` feature (#452). Without it each test here fails by name
/// rather than the file quietly selecting nothing.
fn rust_ntfs() -> &'static str {
    match option_env!("CARGO_BIN_EXE_rust-ntfs") {
        Some(exe) => exe,
        None => panic!(
            "rust-ntfs is built only with the `harness` feature: run with --features cli,harness"
        ),
    }
}

#[test]
fn mkfs_bin_formats_a_pre_sized_file_and_parses_clean() {
    let bin = rust_ntfs();
    let img = common::temp_image_path("mkfs_bin_img");

    // Pre-size with std (no `truncate` shell-out — keeps the test
    // platform-portable for when this runs on Windows CI later).
    {
        let f = std::fs::File::create(&img).expect("create img");
        f.set_len(SIZE_BYTES).expect("set_len");
    }

    let out = Command::new(bin)
        .args([
            "format",
            "-L",
            TEST_LABEL,
            "--serial",
            TEST_SERIAL_HEX,
            &img,
        ])
        .output()
        .expect("spawn rust-ntfs format");

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!(
            "rust-ntfs format failed: status={:?}\nstderr:\n{stderr}",
            out.status
        );
    }

    // Parse the result via the upstream `ntfs` crate — the same parser
    // our crate's read path and the FSKit extension use. Anything that
    // works through this parser is something Windows would also accept,
    // modulo deeper chkdsk-style checks.
    let mut cursor =
        std::io::BufReader::new(std::fs::File::open(&img).expect("open formatted image"));
    let ntfs = Ntfs::new(&mut cursor).expect("Ntfs::new on freshly formatted volume");

    assert_eq!(
        ntfs.cluster_size(),
        4096,
        "default cluster size should be 4096"
    );
    assert_eq!(
        ntfs.serial_number(),
        TEST_SERIAL,
        "--serial argument did not propagate to boot sector"
    );
}

#[test]
fn mkfs_bin_create_size_creates_then_formats() {
    // --create-size end-to-end: point at a non-existent path with
    // --create-size 64M, expect the binary to create + size + format.
    // No prior `truncate` step.
    let bin = rust_ntfs();
    let img = common::temp_image_path("mkfs_bin_createsize");

    let out = Command::new(bin)
        .args([
            "format",
            "--create-size",
            "64M",
            "--serial",
            TEST_SERIAL_HEX,
            &img,
        ])
        .output()
        .expect("spawn rust-ntfs format --create-size");
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!("rust-ntfs format --create-size failed: {stderr}");
    }

    let meta = std::fs::metadata(&img).expect("formatted file exists");
    assert_eq!(
        meta.len(),
        64 * 1024 * 1024,
        "--create-size should size the file exactly"
    );

    // Result must parse as NTFS via the upstream crate.
    let mut cursor =
        std::io::BufReader::new(std::fs::File::open(&img).expect("open formatted image"));
    let ntfs = Ntfs::new(&mut cursor).expect("Ntfs::new on --create-size output");
    assert_eq!(ntfs.serial_number(), TEST_SERIAL);
}

#[test]
fn mkfs_bin_dry_run_does_not_modify_file() {
    let bin = rust_ntfs();
    let img = common::temp_image_path("mkfs_bin_dryrun");

    let pattern = vec![0xAAu8; common::IMAGE_CHUNK_SIZE];
    let mut file = std::fs::File::create(&img).expect("create image");
    use std::io::Write;
    for _ in 0..SIZE_BYTES / pattern.len() as u64 {
        file.write_all(&pattern).expect("seed pattern");
    }
    drop(file);
    let before = common::snapshot_image(&img).expect("snapshot pattern");

    let out = Command::new(bin)
        .args(["format", "-n", "-L", "DRYRUN", &img])
        .output()
        .expect("spawn rust-ntfs format -n");
    assert!(
        out.status.success(),
        "dry-run rust-ntfs format should exit 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    common::assert_images_equal(&img, before.path(), "image contents");
}

#[test]
fn mkfs_bin_rejects_undersized_records_before_creating_the_target() {
    let bin = rust_ntfs();
    for (record_size, constraint) in [("512", "$Secure"), ("1024", "root directory")] {
        let img = common::temp_image_path(format!("mkfs_bin_record_{record_size}"));

        let out = Command::new(bin)
            .args([
                "format",
                "--create-size",
                "64M",
                "--mft-record-size",
                record_size,
                &img,
            ])
            .output()
            .expect("spawn rust-ntfs format with an undersized record");

        assert!(
            !out.status.success(),
            "{record_size}-byte records must be rejected"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(constraint),
            "the {record_size}-byte constraint is explained: {stderr}"
        );
        assert!(
            stderr.contains(&format!("does not fit in a {record_size}-byte MFT record")),
            "failing geometry is named: {stderr}"
        );
        assert!(
            stderr.contains("smallest supported size is 2048 bytes"),
            "supported replacement is named: {stderr}"
        );
        assert!(
            !std::path::Path::new(&img).exists(),
            "argument validation must run before --create-size creates the target"
        );
    }
}

#[test]
fn mkfs_bin_accepts_the_smallest_supported_2048_byte_record() {
    let bin = rust_ntfs();
    let img = common::temp_image_path("mkfs_bin_record_2048");

    let out = Command::new(bin)
        .args([
            "format",
            "--create-size",
            "64M",
            "--mft-record-size",
            "2048",
            &img,
        ])
        .output()
        .expect("spawn rust-ntfs format with 2048-byte records");

    assert!(
        out.status.success(),
        "2048-byte records must remain supported: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let params = fs_ntfs::mft_io::read_boot_params(std::path::Path::new(&img))
        .expect("read formatted boot geometry");
    assert_eq!(params.file_record_size, 2048);
}

#[test]
fn mkfs_bin_help_advertises_only_record_sizes_the_formatter_can_build() {
    let out = Command::new(rust_ntfs())
        .args(["format", "--help"])
        .output()
        .expect("spawn rust-ntfs format --help");

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Power of 2, 2048..=16384"),
        "help must advertise the measured supported range: {stdout}"
    );
    assert!(
        stdout.contains("512 cannot hold $Secure"),
        "help must explain why the old documented value is gone: {stdout}"
    );
}

/// A packaged binary is identified by asking it, which is what a package
/// manager's install test does. `mkfs.ntfs --version` used to be rejected as
/// an unknown flag, so there was nothing for such a test to check.
///
/// `mkfs.ntfs` is the multi-call binary under that name (it was the
/// `mkfs_ntfs` target). The repository-named form reaches the same tool by
/// verb or by full name, and so does the binary started as `mkfs.ntfs`,
/// which is how an install's link reaches it: it answers to the name in
/// argv[0].
#[test]
fn mkfs_ntfs_version_names_the_tool_and_the_crate_version() {
    let want = format!(
        "mkfs.ntfs ({}) {}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    );
    let entry = env!("CARGO_BIN_EXE_rust-fs-ntfs");
    for flag in ["--version", "-V"] {
        let invocations = [
            Command::new(entry).args(["mkfs", flag]).output(),
            Command::new(entry).args(["mkfs.ntfs", flag]).output(),
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                Command::new(entry).arg0("mkfs.ntfs").arg(flag).output()
            },
        ];
        for (i, out) in invocations.into_iter().enumerate() {
            let out = out.expect("spawn mkfs.ntfs");
            assert!(
                out.status.success(),
                "form {i}, {flag} must exit 0: {out:?}"
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                stdout.trim_end(),
                want,
                "form {i}, {flag} must print the conventional name and the crate version"
            );
        }
    }
}

/// `fs.ntfs acl catalog` lists the formatter's `$Secure:$SDS` copy by copy
/// (#606): its one descriptor, security id 256, at offset 0 and again in
/// the mirror region 256 KiB on, both copies verified and agreeing, and
/// each descriptor decoded. `--id` selects copies by security id, and
/// `--jsonl` prints the same copies one per line.
#[test]
fn acl_catalog_lists_the_formatters_descriptor_and_its_mirror() {
    let img = common::temp_image_path("acl_catalog_img");
    {
        let f = std::fs::File::create(&img).expect("create img");
        f.set_len(SIZE_BYTES).expect("set_len");
    }
    let out = Command::new(rust_ntfs())
        .args(["format", "-L", TEST_LABEL, &img])
        .output()
        .expect("spawn rust-ntfs format");
    assert!(
        out.status.success(),
        "rust-ntfs format: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entry = env!("CARGO_BIN_EXE_rust-fs-ntfs");
    let run = |args: &[&str]| {
        let out = Command::new(entry)
            .args(["fs", &img, "acl", "catalog"])
            .args(args)
            .output()
            .expect("spawn fs.ntfs acl catalog");
        assert!(
            out.status.success(),
            "acl catalog {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("UTF-8 report")
    };
    let all = run(&[]);
    for (needle, count) in [
        ("\"security_id\": 256", 2),
        ("\"copy\": \"primary\"", 1),
        ("\"copy\": \"mirror\"", 1),
        ("\"physical\": 0,", 1),
        ("\"physical\": 262144,", 1),
        ("\"logical\": 0,", 2),
        ("\"hash_verified\": true", 2),
        ("\"offset_verified\": true", 2),
        ("\"mirror\": \"same\"", 1),
        ("\"mirror\": null", 1),
        ("\"owner\": \"S-1-5-", 2),
    ] {
        assert_eq!(all.matches(needle).count(), count, "{needle} in:\n{all}");
    }
    assert!(!all.contains("\"error\""), "{all}");
    assert_eq!(run(&["--id", "256"]), all, "the only id selects every copy");
    assert_eq!(run(&["--id", "257"]).trim_end(), "[]");
    let jsonl = run(&["--jsonl"]);
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 2, "{jsonl}");
    for (line, physical) in lines
        .iter()
        .zip(["\"physical\": 0,", "\"physical\": 262144,"])
    {
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        assert!(line.contains(physical), "{line}");
        assert!(line.contains("\"hash_verified\": true"), "{line}");
    }
}
