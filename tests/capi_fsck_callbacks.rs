//! Smoke tests for the callback-based fsck C ABI added in v0.1.1:
//! `fs_ntfs_is_dirty_with_callbacks` + `fs_ntfs_fsck_with_callbacks`.
//!
//! These drive the FFI layer via Rust paths (same convention as
//! `capi_fsck.rs`). The callbacks are closures wrapped in a raw fn
//! pointer + context, which is exactly how a Swift/FSKit or Go consumer
//! would plumb them.

#![allow(unused_unsafe)]

use crate::common;

use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

use ntfs::structured_values::NtfsVolumeFlags;
use ntfs::{KnownNtfsFileRecordNumber, Ntfs, NtfsAttributeType};

use fs_ntfs::{
    fs_ntfs_fsck_with_callbacks, fs_ntfs_is_dirty_with_callbacks, fs_ntfs_last_error,
    FsNtfsBlockdevCfg, FS_NTFS_FSCK_CLEAR_DIRTY,
};

const BASIC_IMG: &str = "test-disks/ntfs-basic.img";

// --------------------------------------------------------------------------
// Fixture helpers (same shape as capi_fsck.rs; copy-paste is cheaper than
// sharing because tests/common/mod.rs is mount-centric).
// --------------------------------------------------------------------------

fn dirty_copy(tag: &str, dirty_flag: bool, corrupt_log: bool) -> String {
    let dst = common::temp_image_path(format!("capi_fsck_cb_{tag}"));
    common::copy_sparse(BASIC_IMG, &dst).expect("copy fixture");

    if dirty_flag {
        let off = upstream_volume_flags_offset(&dst);
        patch_u16_le(&dst, off, |f| f | NtfsVolumeFlags::IS_DIRTY.bits());
    }
    if corrupt_log {
        let (off, _) = upstream_logfile_data_start(&dst);
        let junk = b"TXN leftover mid-transaction bytes XXXXXXX".repeat(32);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&dst)
            .expect("open rw");
        f.seek(SeekFrom::Start(off)).expect("seek");
        f.write_all(&junk).expect("write");
        f.sync_all().expect("fsync");
    }
    dst
}

fn upstream_volume_flags_offset(path: &str) -> u64 {
    let f = std::fs::File::open(path).expect("open");
    let mut reader = std::io::BufReader::new(f);
    let ntfs = Ntfs::new(&mut reader).expect("parse");
    let vol = ntfs
        .file(&mut reader, KnownNtfsFileRecordNumber::Volume as u64)
        .expect("open $Volume");
    let mut attrs = vol.attributes();
    while let Some(item) = attrs.next(&mut reader) {
        let item = item.expect("item");
        let a = item.to_attribute().expect("attr");
        if a.ty().ok() != Some(NtfsAttributeType::VolumeInformation) {
            continue;
        }
        let attr_pos = a.position().value().expect("pos").get();
        drop(reader);
        let value_offset = read_u16_le_at(path, attr_pos + 0x14);
        return attr_pos + value_offset as u64 + 10;
    }
    panic!("no $VOLUME_INFORMATION");
}

fn upstream_logfile_data_start(path: &str) -> (u64, u64) {
    let f = std::fs::File::open(path).expect("open");
    let mut reader = std::io::BufReader::new(f);
    let ntfs = Ntfs::new(&mut reader).expect("parse");
    let log = ntfs
        .file(&mut reader, KnownNtfsFileRecordNumber::LogFile as u64)
        .expect("open $LogFile");
    let mut attrs = log.attributes();
    while let Some(item) = attrs.next(&mut reader) {
        let item = item.expect("item");
        let a = item.to_attribute().expect("attr");
        if a.ty().ok() != Some(NtfsAttributeType::Data) {
            continue;
        }
        if !a.name().map(|n| n.is_empty()).unwrap_or(true) {
            continue;
        }
        let v = a.value(&mut reader).expect("value");
        let pos = v.data_position().value().expect("pos").get();
        return (pos, a.value_length());
    }
    panic!("no unnamed $DATA on $LogFile");
}

fn read_u16_le_at(path: &str, offset: u64) -> u16 {
    let mut f = std::fs::File::open(path).expect("open");
    f.seek(SeekFrom::Start(offset)).expect("seek");
    let mut buf = [0u8; 2];
    f.read_exact(&mut buf).expect("read");
    u16::from_le_bytes(buf)
}

fn patch_u16_le(path: &str, offset: u64, mutate: impl FnOnce(u16) -> u16) {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open");
    f.seek(SeekFrom::Start(offset)).expect("seek read");
    let mut b = [0u8; 2];
    f.read_exact(&mut b).expect("read");
    let new = mutate(u16::from_le_bytes(b));
    f.seek(SeekFrom::Start(offset)).expect("seek write");
    f.write_all(&new.to_le_bytes()).expect("write");
    f.sync_all().expect("fsync");
}

fn read_volume_flags(path: &str) -> NtfsVolumeFlags {
    let f = std::fs::File::open(path).expect("open");
    let mut reader = std::io::BufReader::new(f);
    let ntfs = Ntfs::new(&mut reader).expect("parse");
    ntfs.volume_info(&mut reader).expect("vi").flags()
}

fn read_logfile_first_page(path: &str) -> Vec<u8> {
    let (pos, _) = upstream_logfile_data_start(path);
    let mut f = std::fs::File::open(path).expect("open");
    f.seek(SeekFrom::Start(pos)).expect("seek");
    let mut buf = vec![0u8; 4096];
    f.read_exact(&mut buf).expect("read");
    buf
}

fn empty_logfile(path: &str) {
    let (pos, len) = upstream_logfile_data_start(path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open image");
    file.seek(SeekFrom::Start(pos)).expect("seek log");
    file.write_all(&vec![0xFF; len as usize])
        .expect("empty log");
    file.sync_all().expect("sync log");
}

fn last_error() -> String {
    unsafe {
        let p = fs_ntfs_last_error();
        if p.is_null() {
            return String::new();
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

// --------------------------------------------------------------------------
// Callback context: a file handle plus its length, shared across
// read/write. Wrapped in a Mutex because Rust's borrow checker doesn't
// trust the FFI contract (serial access per mount).
// --------------------------------------------------------------------------

struct FileCtx {
    file: Mutex<std::fs::File>,
    // Total size of the underlying file. Not read in tests (callers
    // read the size_bytes field on the cfg struct) but kept so the
    // ctx matches the shape a real consumer would build.
    #[allow(dead_code)]
    size: u64,
}

unsafe extern "C" fn read_cb(
    ctx: *mut c_void,
    buf: *mut c_void,
    offset: u64,
    length: u64,
) -> c_int {
    let ctx = &*(ctx as *const FileCtx);
    let mut f = ctx.file.lock().expect("lock");
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return 1;
    }
    let slice = std::slice::from_raw_parts_mut(buf as *mut u8, length as usize);
    if f.read_exact(slice).is_err() {
        return 2;
    }
    0
}

unsafe extern "C" fn write_cb(
    ctx: *mut c_void,
    buf: *const c_void,
    offset: u64,
    length: u64,
) -> c_int {
    let ctx = &*(ctx as *const FileCtx);
    let mut f = ctx.file.lock().expect("lock");
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return 1;
    }
    let slice = std::slice::from_raw_parts(buf as *const u8, length as usize);
    if f.write_all(slice).is_err() {
        return 2;
    }
    0
}

fn make_ctx(path: &str) -> (FileCtx, u64) {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open rw");
    let size = f.metadata().expect("stat").len();
    (
        FileCtx {
            file: Mutex::new(f),
            size,
        },
        size,
    )
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

#[test]
fn is_dirty_with_callbacks_returns_0_on_clean() {
    let img = dirty_copy("cb_clean", false, false);
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: None, // read-only suffices
    };
    let rc = unsafe { fs_ntfs_is_dirty_with_callbacks(&cfg) };
    assert_eq!(rc, 0, "expected clean; last_error={}", last_error());
}

#[test]
fn is_dirty_with_callbacks_returns_1_on_dirty() {
    let img = dirty_copy("cb_dirty", true, false);
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: None,
    };
    let rc = unsafe { fs_ntfs_is_dirty_with_callbacks(&cfg) };
    assert_eq!(rc, 1, "expected dirty; last_error={}", last_error());
}

#[test]
fn is_dirty_with_callbacks_neg1_on_null_cfg() {
    let rc = unsafe { fs_ntfs_is_dirty_with_callbacks(std::ptr::null()) };
    assert_eq!(rc, -1);
}

#[test]
fn fsck_with_callbacks_refuses_to_clear_dirty_without_a_flush() {
    // Clearing the flag is a repair whose writes must reach the disk in
    // order, and this callback pair has no flush callback to order them
    // (#518), so it is refused before anything is written. An fs_core
    // device with a flush callback clears it (capi_fsck_fs_core_device.rs).
    let img = dirty_copy("cb_full", true, false);
    empty_logfile(&img);
    let before = common::snapshot_image(&img).expect("snapshot image");
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: Some(write_cb),
    };

    let mut cleared: u8 = 0;
    let rc = unsafe {
        fs_ntfs_fsck_with_callbacks(
            &cfg,
            None,
            std::ptr::null_mut(),
            &mut cleared,
            FS_NTFS_FSCK_CLEAR_DIRTY,
        )
    };
    assert_eq!(rc, -1, "refused");
    let why = last_error();
    assert!(
        why.contains("#518") && why.contains("flush"),
        "refused, but not for the missing flush: {why}"
    );
    assert_eq!(cleared, 0);
    drop(ctx);
    common::assert_images_equal(&img, before.path(), "image contents");
    assert!(read_volume_flags(&img).contains(NtfsVolumeFlags::IS_DIRTY));
    assert!(read_logfile_first_page(&img).iter().all(|&b| b == 0xFF));
}

#[test]
fn fsck_with_callbacks_refuses_dirty_nonempty_log_without_writes() {
    let img = dirty_copy("cb_refuse_pending", true, true);
    let before = common::snapshot_image(&img).expect("snapshot image");
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: Some(write_cb),
    };
    let rc = fs_ntfs_fsck_with_callbacks(
        &cfg,
        None,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        FS_NTFS_FSCK_CLEAR_DIRTY,
    );
    assert_eq!(rc, -1);
    assert!(last_error().contains("$LogFile"));
    drop(ctx);
    common::assert_images_equal(&img, before.path(), "image contents");
}

#[test]
fn fsck_with_callbacks_errors_without_write_cb() {
    let img = dirty_copy("cb_no_write", true, true);
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: None, // no write callback → fsck must refuse
    };
    let rc = unsafe {
        fs_ntfs_fsck_with_callbacks(
            &cfg,
            None,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            FS_NTFS_FSCK_CLEAR_DIRTY,
        )
    };
    assert_eq!(rc, -1);
    let err = last_error();
    assert!(
        err.contains("NULL") || err.contains("write") || err.contains("RW"),
        "expected write-nullity error; got {err:?}"
    );
}

// --- progress callback -----------------------------------------------------

struct ProgressLog(Vec<(String, u64, u64)>);

unsafe extern "C" fn progress_cb(
    ctx: *mut c_void,
    phase: *const c_char,
    done: u64,
    total: u64,
) -> c_int {
    let log = &mut *(ctx as *mut ProgressLog);
    let phase = if phase.is_null() {
        "".to_string()
    } else {
        CStr::from_ptr(phase).to_string_lossy().into_owned()
    };
    log.0.push((phase, done, total));
    0
}

#[test]
fn fsck_with_callbacks_emits_progress() {
    let img = dirty_copy("cb_progress", true, false);
    empty_logfile(&img);
    let (ctx, size) = make_ctx(&img);
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &ctx as *const FileCtx as *mut c_void,
        size_bytes: size,
        write: Some(write_cb),
    };

    let mut log = ProgressLog(Vec::new());
    let rc = unsafe {
        fs_ntfs_fsck_with_callbacks(
            &cfg,
            Some(progress_cb),
            &mut log as *mut ProgressLog as *mut c_void,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(rc, 0, "last_error={}", last_error());

    // fsck reads the log and, not asked to clear the flag, leaves it
    // (#519): this callback pair could not clear it anyway (#518). It
    // never resets the log, so the `reset_logfile` phase is not emitted
    // (#376) -- the C ABI change this pins.
    let phases: Vec<(&str, u64, u64)> =
        log.0.iter().map(|(p, d, t)| (p.as_str(), *d, *t)).collect();
    assert_eq!(
        phases,
        [("check_logfile", 0, 1), ("check_logfile", 1, 1)],
        "progress phases"
    );
}
