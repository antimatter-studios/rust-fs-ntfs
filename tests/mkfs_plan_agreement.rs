//! `mkfs.ntfs --dry-run` and a real format agree on the plan (#1585, STRUCT-10).
//!
//! The formatter decides everything in `fs_ntfs::mkfs::plan_format` and
//! writes exactly that plan, so a dry run that reports a plan and a format
//! that applies it must report the same one: capacity, label, serial,
//! defaults and every allocation the report names. These tests hold the
//! three to each other:
//!
//! - the dry run's plan equals the applied run's plan, field for field;
//! - the applied plan equals what the volume says when read back, both
//!   through the tool's own read-back and through the raw boot sector read
//!   here byte by byte, without the crate's parser;
//! - a request the formatter refuses is refused by the dry run in the same
//!   words, and neither run changes a byte of the target.
//!
//! The negative control shows the comparison can fail: a different serial
//! gives a different plan.

#![cfg(feature = "cli")]

use std::fs::File;
use std::io::Read;
use std::process::Command;

use serde_json::Value;

const EXE: &str = env!("CARGO_BIN_EXE_rust-fs-ntfs");
const SIZE_BYTES: u64 = 64 * 1024 * 1024;

fn sized_image(name: &str, size: u64) -> String {
    let img = crate::common::temp_image_path(name);
    File::create(&img)
        .and_then(|f| f.set_len(size))
        .expect("pre-size image");
    img
}

/// Run `mkfs` with `args` before the target, and return the exit status,
/// the parsed JSON report (when it succeeded) and stderr, followed by
/// stdout when it failed.
fn mkfs(args: &[&str], img: &str) -> (bool, Option<Value>, String) {
    let out = Command::new(EXE)
        .arg("mkfs")
        .args(args)
        .arg(img)
        .output()
        .expect("spawn mkfs");
    let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        // A refusal is reported on stdout as well; keep both to compare.
        stderr.push_str(&String::from_utf8_lossy(&out.stdout));
    }
    let report = out.status.success().then(|| {
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "mkfs report is JSON ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
    });
    (out.status.success(), report, stderr)
}

fn boot_sector(img: &str) -> [u8; 512] {
    let mut sector = [0u8; 512];
    File::open(img)
        .and_then(|mut f| f.read_exact(&mut sector))
        .expect("read boot sector");
    sector
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn num(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is a number in {v}"))
}

/// A boot-sector size field: a positive count of clusters, or a negative
/// `n` meaning `2^-n` bytes (MS-NTFS 2.3, `ClustersPerFileRecordSegment`).
fn record_bytes(raw: u8, cluster_size: u64) -> u64 {
    let signed = raw as i8;
    if signed < 0 {
        1u64 << (-(signed as i32))
    } else {
        signed as u64 * cluster_size
    }
}

#[test]
fn a_dry_run_reports_the_plan_a_format_applies_and_the_volume_reads_back() {
    for cluster in ["4096", "65536"] {
        let args = ["-c", cluster, "-L", "AGREE", "--serial", "0123456789abcdef"];
        let img = sized_image(&format!("mkfs_plan_agree_{cluster}"), SIZE_BYTES);
        let before = crate::common::image_digest(&img).expect("hash image");

        let (ok, dry, stderr) = mkfs(&[&["--dry-run"][..], &args].concat(), &img);
        assert!(ok, "the dry run succeeds at {cluster}: {stderr}");
        let dry = dry.unwrap();
        assert_eq!(dry["dry_run"], Value::Bool(true));
        assert_eq!(dry["formatted"], Value::Bool(false));
        assert_eq!(
            crate::common::image_digest(&img).expect("hash image"),
            before,
            "the dry run writes nothing at {cluster}"
        );

        let (ok, applied, stderr) = mkfs(&args, &img);
        assert!(ok, "the format succeeds at {cluster}: {stderr}");
        let applied = applied.unwrap();
        assert_eq!(applied["formatted"], Value::Bool(true));
        let plan = &applied["plan"];
        assert_eq!(
            &dry["plan"], plan,
            "the dry run and the format report one plan at {cluster}"
        );

        // Defaults and capacity, as the tool read them back from the volume.
        assert_eq!(num(plan, "cluster_size"), cluster.parse::<u64>().unwrap());
        assert_eq!(num(&applied, "block_size"), num(plan, "cluster_size"));
        assert_eq!(num(&applied, "total_clusters"), num(plan, "total_clusters"));
        assert_eq!(
            num(&applied, "mft_record_size"),
            num(plan, "mft_record_size")
        );
        assert_eq!(applied["label"], plan["label"]);
        assert_eq!(plan["label"], Value::from("AGREE"));
        assert_eq!(applied["serial_number"], plan["serial"]);
        assert_eq!(plan["serial"], Value::from("0123456789abcdef"));
        assert_eq!(num(&dry, "block_size"), num(plan, "cluster_size"));
        assert_eq!(num(&dry, "mft_record_size"), num(plan, "mft_record_size"));

        // The same plan, read from the boot sector's bytes without the parser.
        let boot = boot_sector(&img);
        assert_eq!(&boot[3..11], b"NTFS    ", "OEM id");
        let bps = u64::from(u16::from_le_bytes([boot[0x0B], boot[0x0C]]));
        assert_eq!(bps, num(plan, "bytes_per_sector"));
        assert_eq!(u64::from(boot[0x0D]), num(plan, "sectors_per_cluster"));
        let cluster_size = bps * u64::from(boot[0x0D]);
        assert_eq!(cluster_size, num(plan, "cluster_size"));
        assert_eq!(le_u64(&boot, 0x28), num(plan, "total_sectors"));
        assert_eq!(
            le_u64(&boot, 0x28) * bps / cluster_size,
            num(plan, "total_clusters")
        );
        assert_eq!(le_u64(&boot, 0x30), num(plan, "mft_lcn"));
        assert_eq!(le_u64(&boot, 0x38), num(plan, "mftmirr_lcn"));
        assert_eq!(
            record_bytes(boot[0x40], cluster_size),
            num(plan, "mft_record_size")
        );
        assert_eq!(
            record_bytes(boot[0x44], cluster_size),
            num(plan, "index_block_size")
        );
        assert_eq!(
            format!("{:016x}", le_u64(&boot, 0x48)),
            plan["serial"].as_str().unwrap()
        );
        // Capacity: the volume is whole clusters of the target, the last
        // sector of which holds the backup boot sector.
        assert!(le_u64(&boot, 0x28) * bps < SIZE_BYTES);
        assert!(SIZE_BYTES - le_u64(&boot, 0x28) * bps <= cluster_size + bps);
    }
}

#[test]
fn a_different_serial_gives_a_different_plan() {
    // The negative control: the comparison above can fail.
    let img = sized_image("mkfs_plan_agree_control", SIZE_BYTES);
    let (ok, a, stderr) = mkfs(&["-n", "--serial", "0000000000000001"], &img);
    assert!(ok, "{stderr}");
    let (ok, b, stderr) = mkfs(&["-n", "--serial", "0000000000000002"], &img);
    assert!(ok, "{stderr}");
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_ne!(a["plan"], b["plan"]);
    assert_eq!(a["plan"]["mft_lcn"], b["plan"]["mft_lcn"]);
}

#[test]
fn a_refused_format_is_refused_alike_by_its_dry_run_and_changes_nothing() {
    // Too small to hold the system files: planning refuses it.
    let img = sized_image("mkfs_plan_agree_refused", 256 * 1024);
    let before = crate::common::image_digest(&img).expect("hash image");

    let (dry_ok, _, dry_err) = mkfs(&["--dry-run"], &img);
    let (ok, _, err) = mkfs(&[], &img);
    assert!(!dry_ok, "the dry run refuses: {dry_err}");
    assert!(!ok, "the format refuses: {err}");
    assert!(
        err.contains("volume too small"),
        "the refusal says why: {err}"
    );
    assert_eq!(dry_err, err, "both refuse in the same words");
    assert_eq!(
        crate::common::image_digest(&img).expect("hash image"),
        before,
        "neither run wrote to the target"
    );
}

/// Windows' own smallest NTFS volumes at 4 KiB clusters, from the
/// `Windows format geometry capture` workflow's `small-volume.json`
/// (`test-disks/capture-small-volume-geometry.ps1`): run 49057497111 on
/// `main` b62be2bd, Windows Server 2025 build 26100.33828, each a GPT
/// partition of exactly `partition_bytes` formatted by
/// `Format-Volume -FileSystem NTFS -AllocationUnitSize 4096`. Only the
/// volatile fields are left out: the formatter's Activity ID, the drive
/// letter, the capture time and the runner image version.
const WINDOWS_SMALL_VOLUMES: &str = include_str!("../test-disks/windows-small-volume-4k.tsv");

/// Where this formatter does not do what Windows did at the same size, as
/// `(size_mib, field)`. The list is exact: a size that starts to agree, or a
/// new disagreement, fails the comparison until this list says so. These are
/// findings against Windows, not a statement that they are right.
const KNOWN_DIVERGENCES: &[(u64, &str)] = &[
    // Windows formats 3 and 4 MiB; this formatter's $LogFile alone
    // (0x3B_0000 bytes) does not leave room for the rest until 5 MiB.
    (3, "refused"),
    (4, "refused"),
    (5, "mft_lcn"),
    (5, "mftmirr_lcn"),
    (5, "logfile_bytes"),
    (6, "mft_lcn"),
    (6, "mftmirr_lcn"),
    (6, "logfile_bytes"),
    (7, "mft_lcn"),
    (7, "mftmirr_lcn"),
    (7, "logfile_bytes"),
    (8, "mft_lcn"),
    (8, "mftmirr_lcn"),
    (8, "logfile_bytes"),
    (12, "mft_lcn"),
    (12, "mftmirr_lcn"),
    (12, "logfile_bytes"),
    (16, "mft_lcn"),
    (16, "mftmirr_lcn"),
    (16, "logfile_bytes"),
];

#[test]
fn the_smallest_volumes_compare_with_what_windows_formats_at_4_kib_clusters() {
    let mut lines = WINDOWS_SMALL_VOLUMES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "size_mib\tpartition_bytes\taccepted\terror_id\ttotal_clusters\
         \trecord_bytes\tmft_lcn\tmftmirr_lcn\tlog_bytes"
    );
    let mut divergences = Vec::new();
    let mut windows_smallest = None;
    let mut ours_smallest = None;
    let mut rows = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "row {line:?}");
        let size_mib: u64 = f[0].parse().unwrap();
        let bytes: u64 = f[1].parse().unwrap();
        assert_eq!(bytes, size_mib * 1024 * 1024, "row {line:?}");
        let windows_accepts = match f[2] {
            "yes" => true,
            "no" => false,
            other => panic!("accepted is yes or no, not {other:?}"),
        };
        rows += 1;

        let img = sized_image(&format!("plan_small_{size_mib}"), bytes);
        let (ok, report, stderr) = mkfs(&["--dry-run", "-c", "4096", "--serial", "0x1585"], &img);
        if windows_accepts {
            windows_smallest.get_or_insert(size_mib);
        }
        if ok {
            ours_smallest.get_or_insert(size_mib);
        }
        match (windows_accepts, ok) {
            (false, false) => assert!(stderr.contains("too small"), "{size_mib} MiB: {stderr}"),
            (false, true) => divergences.push((size_mib, "accepted")),
            (true, false) => {
                assert!(stderr.contains("too small"), "{size_mib} MiB: {stderr}");
                divergences.push((size_mib, "refused"));
            }
            (true, true) => {
                let plan = &report.as_ref().unwrap()["plan"];
                // Capacity: whole clusters, the last sector kept for the
                // backup boot sector, exactly as Windows counted them.
                assert_eq!(
                    num(plan, "total_clusters"),
                    f[4].parse::<u64>().unwrap(),
                    "{size_mib} MiB: total clusters"
                );
                assert_eq!(num(plan, "cluster_size"), 4096);
                for (field, ours, windows) in [
                    ("mft_lcn", num(plan, "mft_lcn"), f[6]),
                    ("mftmirr_lcn", num(plan, "mftmirr_lcn"), f[7]),
                    ("logfile_bytes", num(plan, "logfile_bytes"), f[8]),
                ] {
                    if ours != windows.parse::<u64>().unwrap() {
                        divergences.push((size_mib, field));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&img);
    }
    assert_eq!(rows, 10, "every captured size is compared");
    assert_eq!(
        windows_smallest,
        Some(3),
        "Windows' smallest 4 KiB-cluster NTFS volume"
    );
    assert_eq!(
        ours_smallest,
        Some(5),
        "this formatter's smallest 4 KiB-cluster volume"
    );
    assert_eq!(divergences, KNOWN_DIVERGENCES, "divergences from Windows");
}
