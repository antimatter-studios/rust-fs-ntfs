//! The Rust `#[repr(C)]` types agree with `include/fs_ntfs.h` as a real C
//! compiler lays it out, on the target the tests run on.
//!
//! `tests/abi/c_layout_probe.c` includes only the header and prints every
//! struct's size, alignment and field offsets. These tests compile it with
//! the platform C compiler (`$CC`, else `cc`), run it, and compare each line
//! with `size_of`/`align_of`/`offset_of!` of the Rust type. The C compiler
//! shares no code with this crate, so a match is independent evidence, and it
//! is measured at runtime on the machine running the test: in CI that is
//! Linux x86_64 and Linux little-endian ARM64 (both `--lib` unit tiers).
//!
//! A missing compiler fails the test; it never skips. The negative control
//! compiles the same probe with `-fpack-struct=1`, which changes the C layout
//! only, and requires the comparison to report a mismatch.

use std::collections::BTreeMap;
use std::mem::{align_of, offset_of, size_of};
use std::path::Path;
use std::process::Command;

use crate::capi_sd::{FsNtfsSdAce, FsNtfsSdAcl, FsNtfsSdError, FsNtfsSdInfo};
use crate::{
    FsNtfsAttr, FsNtfsBlockdevCfg, FsNtfsDirent, FsNtfsStandardInfo, FsNtfsVolumeInfo,
    FsNtfsVolumeInfoV2, FS_NTFS_DIRENT_NAME_BYTES,
};

macro_rules! layout {
    ($m:ident, $name:literal, $t:ty, [$($f:ident),* $(,)?]) => {
        $m.insert($name.to_string(), size_of::<$t>());
        $m.insert(concat!($name, ".align").to_string(), align_of::<$t>());
        $( $m.insert(concat!($name, ".", stringify!($f)).to_string(), offset_of!($t, $f)); )*
    };
}

/// Every line the probe prints, as the Rust compiler lays the types out.
fn rust_layout() -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    m.insert(
        "FS_NTFS_DIRENT_NAME_BYTES".into(),
        FS_NTFS_DIRENT_NAME_BYTES,
    );
    // `fs_ntfs_attr_t::file_type` is the C enum; the Rust field is u32.
    m.insert("file_type".into(), size_of::<u32>());
    layout!(
        m,
        "attr",
        FsNtfsAttr,
        [
            file_record_number,
            size,
            atime_sec,
            mtime_sec,
            ctime_sec,
            crtime_sec,
            atime_nsec,
            mtime_nsec,
            ctime_nsec,
            crtime_nsec,
            mode,
            link_count,
            file_type,
            attributes,
        ]
    );
    layout!(
        m,
        "dirent",
        FsNtfsDirent,
        [file_record_number, file_type, name_len, name]
    );
    layout!(
        m,
        "volume_info",
        FsNtfsVolumeInfo,
        [
            volume_name,
            cluster_size,
            total_clusters,
            ntfs_version_major,
            ntfs_version_minor,
            serial_number,
            total_size,
        ]
    );
    layout!(
        m,
        "volume_info_v2",
        FsNtfsVolumeInfoV2,
        [
            volume_name,
            cluster_size,
            total_clusters,
            ntfs_version_major,
            ntfs_version_minor,
            serial_number,
            total_size,
            volume_flags,
            is_dirty,
            _pad,
            mft_record_size,
            bytes_per_sector,
        ]
    );
    layout!(
        m,
        "blockdev_cfg",
        FsNtfsBlockdevCfg,
        [read, context, size_bytes, write]
    );
    layout!(m, "sd_error", FsNtfsSdError, [offset, kind]);
    layout!(
        m,
        "sd_acl",
        FsNtfsSdAcl,
        [offset, size, ace_count, revision, state]
    );
    layout!(
        m,
        "sd_info",
        FsNtfsSdInfo,
        [
            revision,
            resource_manager_control,
            control,
            owner_offset,
            owner_len,
            group_offset,
            group_len,
            sacl,
            dacl,
        ]
    );
    layout!(
        m,
        "sd_ace",
        FsNtfsSdAce,
        [
            offset,
            size,
            ace_type,
            flags,
            decoded,
            is_object,
            mask,
            object_flags,
            sid_offset,
            sid_len,
            data_offset,
            data_len,
            object_type,
            inherited_object_type,
        ]
    );
    layout!(
        m,
        "standard_info",
        FsNtfsStandardInfo,
        [
            creation_time,
            modification_time,
            mft_modification_time,
            access_time,
            file_attributes,
            maximum_versions,
            version_number,
            class_id,
            owner_id,
            security_id,
            quota,
            usn,
            has_v3,
            _pad,
        ]
    );
    m
}

/// Compile and run the C probe, packed to one byte when `packed`; return
/// its lines.
fn c_layout(tag: &str, packed: bool) -> BTreeMap<String, usize> {
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tmp/c-abi-layout");
    std::fs::create_dir_all(&out_dir).expect("create the C layout probe output directory");
    let exe = out_dir.join(format!(
        "c_layout_probe_{tag}_{}{}",
        std::process::id(),
        std::env::consts::EXE_SUFFIX
    ));
    compile_probe(&exe, packed);
    let out = Command::new(&exe).output().expect("run the C layout probe");
    let _ = std::fs::remove_file(&exe);
    assert!(out.status.success(), "C layout probe exited {}", out.status);
    String::from_utf8(out.stdout)
        .expect("probe prints ASCII")
        .lines()
        .map(|l| {
            let (k, v) = l.trim_end().split_once('=').expect("key=value");
            (k.to_string(), v.parse().expect("decimal value"))
        })
        .collect()
}

/// `$CC` (else `cc`): GCC or Clang on Linux and the other Unix targets.
#[cfg(unix)]
fn compile_probe(exe: &Path, packed: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-std=c11", "-Wall", "-Werror"])
        .args(packed.then_some("-fpack-struct=1"))
        .arg("-I")
        .arg(root.join("include"))
        .arg(root.join("tests/abi/c_layout_probe.c"))
        .arg("-o")
        .arg(exe)
        .status()
        .unwrap_or_else(|e| panic!("C compiler `{cc}` could not run (set CC): {e}"));
    assert!(
        status.success(),
        "C compiler `{cc}` failed on the layout probe"
    );
}

/// MSVC's `cl.exe`, the compiler a Windows C caller of the DLL uses. It runs
/// inside `vcvars64.bat` from the newest Visual Studio `vswhere` finds, so
/// the test needs no developer prompt; a missing install fails, never skips.
#[cfg(windows)]
fn compile_probe(exe: &Path, packed: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pf86 = std::env::var("ProgramFiles(x86)").expect("ProgramFiles(x86) is set");
    let vswhere = Path::new(&pf86).join("Microsoft Visual Studio/Installer/vswhere.exe");
    let found = Command::new(&vswhere)
        .args(["-latest", "-products", "*", "-property", "installationPath"])
        .output()
        .unwrap_or_else(|e| panic!("vswhere {} could not run: {e}", vswhere.display()));
    let vs = String::from_utf8(found.stdout).expect("vswhere prints UTF-8");
    let vs = vs.lines().next().map(str::trim).unwrap_or_default();
    assert!(!vs.is_empty(), "vswhere found no Visual Studio with MSVC");
    let vcvars = Path::new(vs).join("VC/Auxiliary/Build/vcvars64.bat");
    assert!(vcvars.is_file(), "{} is missing", vcvars.display());
    let script = format!(
        "call \"{}\" >nul && cl /nologo /std:c11 /W3 /WX {} /I \"{}\" \"{}\" /Fo\"{}\" /Fe\"{}\"",
        vcvars.display(),
        if packed { "/Zp1" } else { "" },
        root.join("include").display(),
        root.join("tests/abi/c_layout_probe.c").display(),
        exe.with_extension("obj").display(),
        exe.display(),
    );
    let bat = exe.with_extension("bat");
    std::fs::write(&bat, format!("@echo off\r\n{script}\r\n")).expect("write the cl script");
    let out = Command::new("cmd")
        .arg("/C")
        .arg(&bat)
        .output()
        .expect("cmd.exe runs");
    let _ = std::fs::remove_file(&bat);
    let _ = std::fs::remove_file(exe.with_extension("obj"));
    assert!(
        out.status.success(),
        "cl.exe failed on the layout probe:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Every key whose value differs, or that only one side has.
fn mismatches(rust: &BTreeMap<String, usize>, c: &BTreeMap<String, usize>) -> Vec<String> {
    let mut keys: Vec<&String> = rust.keys().chain(c.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| rust.get(*k) != c.get(*k))
        .map(|k| format!("{k}: rust={:?} c={:?}", rust.get(k), c.get(k)))
        .collect()
}

#[test]
fn every_header_struct_has_the_c_compilers_layout_on_this_target() {
    let c = c_layout("native", false);
    let rust = rust_layout();
    let bad = mismatches(&rust, &c);
    assert!(
        bad.is_empty(),
        "Rust and C disagree on {} for {}-{}-endian:\n{}",
        bad.len(),
        std::env::consts::ARCH,
        if cfg!(target_endian = "little") {
            "little"
        } else {
            "big"
        },
        bad.join("\n")
    );
    // Not vacuous: the probe printed a line for every struct and field.
    assert_eq!(c.len(), rust.len());
    assert!(c.len() > 90, "probe printed only {} lines", c.len());
}

#[test]
fn a_packed_c_layout_is_reported_as_a_mismatch() {
    let packed = c_layout("packed", true);
    let bad = mismatches(&rust_layout(), &packed);
    // The 1-byte gap after dirent.file_type closes under packing (GCC and
    // Clang `-fpack-struct=1`, MSVC `/Zp1`), among others.
    assert!(
        bad.iter().any(|l| l.starts_with("dirent.name_len:")),
        "packing the C side went unnoticed: {bad:?}"
    );
    assert!(bad.iter().any(|l| l.starts_with("attr.align:")));
}
