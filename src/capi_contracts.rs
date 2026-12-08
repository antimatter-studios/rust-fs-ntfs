//! AC01 contracts of the callback C ABI (#1464), fixture-free: every test
//! formats an in-memory image with `fs_ntfs_mkfs` through the callbacks.
//!
//! - Stack and allocation bounds: a whole mkfs/mount/create/write/read
//!   session runs on a 256 KiB thread stack, and no single device callback
//!   is asked for more than the larger of [`MAX_IO`] and the caller's own
//!   buffer rounded up to a cluster. (A request is not split below the
//!   caller's size: a 3 MiB write reaches the device as one 3 MiB request.)
//! - Flush contract: the callback config has no flush callback, so a call
//!   that returns has written through; a byte copy of the device taken
//!   right after the call, without unmounting, already holds the data.
//! - Scratch contract: `fs_ntfs_dir_next` returns the iterator's own
//!   scratch entry, valid until the next call; a caller that copies out
//!   before advancing sees every name.
//! - Callback unwind: callbacks are `extern "C"`, so a host callback that
//!   panics aborts the process; it never unwinds into the driver.
//! - Callback blocking: callbacks run on the calling thread, and a callback
//!   blocked on one mount does not stop another mount.

use std::ffi::{c_int, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use crate::test_image::ScratchVolume;

use crate::{
    fs_ntfs_create_file_h, fs_ntfs_dir_close, fs_ntfs_dir_next, fs_ntfs_dir_open,
    fs_ntfs_last_errno, fs_ntfs_mkfs, fs_ntfs_mount_with_callbacks, fs_ntfs_read_file,
    fs_ntfs_umount, fs_ntfs_write_file_contents_h, FsNtfsBlockdevCfg, FsNtfsHandle,
};

const SIZE: usize = 32 << 20;
/// The largest single device request a session may make, beyond the
/// caller's own buffer.
const MAX_IO: u64 = 1 << 20;
const CLUSTER: u64 = 4096;

struct Dev {
    /// The volume lives in a sparse file (crate::test_image::ScratchVolume),
    /// never a Vec: the C ABI test formats a real 32 MiB volume, and holding
    /// that in memory is what the whole-image guard refuses.
    bytes: Mutex<ScratchVolume>,
    max_len: AtomicU64,
    threads: Mutex<Vec<ThreadId>>,
    /// While set, the next read callback reports `entered` and waits on
    /// `release` before it reads.
    block: AtomicBool,
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
    /// While set, the read callback panics.
    panic: AtomicBool,
}

impl Dev {
    fn new(volume: ScratchVolume) -> Arc<Dev> {
        Arc::new(Dev {
            bytes: Mutex::new(volume),
            max_len: AtomicU64::new(0),
            threads: Mutex::new(Vec::new()),
            block: AtomicBool::new(false),
            entered: Mutex::new(None),
            release: Mutex::new(None),
            panic: AtomicBool::new(false),
        })
    }

    fn cfg(self: &Arc<Dev>) -> FsNtfsBlockdevCfg {
        FsNtfsBlockdevCfg {
            read: read_cb,
            context: Arc::as_ptr(self) as *mut c_void,
            size_bytes: SIZE as u64,
            write: Some(write_cb),
        }
    }

    fn note(&self, len: u64) {
        self.max_len.fetch_max(len, Ordering::SeqCst);
        self.threads
            .lock()
            .unwrap()
            .push(std::thread::current().id());
    }
}

unsafe extern "C" fn read_cb(ctx: *mut c_void, buf: *mut c_void, off: u64, len: u64) -> c_int {
    let dev = unsafe { &*(ctx as *const Dev) };
    if dev.panic.load(Ordering::SeqCst) {
        panic!("host read callback panicked");
    }
    if dev.block.swap(false, Ordering::SeqCst) {
        if let Some(tx) = dev.entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = dev.release.lock().unwrap().take() {
            let _ = rx.recv();
        }
    }
    dev.note(len);
    let len = len as usize;
    let mut dst = vec![0u8; len];
    if dev.bytes.lock().unwrap().read_into(off, &mut dst).is_err() {
        return 1;
    }
    unsafe { std::ptr::copy_nonoverlapping(dst.as_ptr(), buf as *mut u8, len) };
    0
}

unsafe extern "C" fn write_cb(ctx: *mut c_void, buf: *const c_void, off: u64, len: u64) -> c_int {
    let dev = unsafe { &*(ctx as *const Dev) };
    dev.note(len);
    let len = len as usize;
    let src = unsafe { std::slice::from_raw_parts(buf as *const u8, len) };
    if dev.bytes.lock().unwrap().write_from(off, src).is_err() {
        return 1;
    }
    0
}

/// A formatted, mounted device. The handle is a raw pointer; the tests that
/// move it to another thread pass it as `usize`.
fn mounted() -> (Arc<Dev>, *mut FsNtfsHandle) {
    let dev = Dev::new(ScratchVolume::new("capi-contracts", SIZE as u64));
    let cfg = dev.cfg();
    assert_eq!(fs_ntfs_mkfs(&cfg), 0, "mkfs errno {}", fs_ntfs_last_errno());
    let fs = fs_ntfs_mount_with_callbacks(&cfg);
    assert!(!fs.is_null(), "mount errno {}", fs_ntfs_last_errno());
    (dev, fs)
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn create(fs: *mut FsNtfsHandle, name: &str) -> i64 {
    fs_ntfs_create_file_h(fs, c("/").as_ptr(), c(name).as_ptr())
}

fn write(fs: *mut FsNtfsHandle, path: &str, data: &[u8]) -> i64 {
    fs_ntfs_write_file_contents_h(
        fs,
        c(path).as_ptr(),
        data.as_ptr().cast(),
        data.len() as u64,
    )
}

fn read(fs: *mut FsNtfsHandle, path: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let n = fs_ntfs_read_file(fs, c(path).as_ptr(), out.as_mut_ptr().cast(), 0, len as u64);
    assert_eq!(n, len as i64, "read {path}: errno {}", fs_ntfs_last_errno());
    out
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn a_session_runs_on_a_256k_stack_and_no_device_request_is_unbounded() {
    const DATA: usize = 3 << 20;
    let dev = std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(|| {
            let (dev, fs) = mounted();
            assert!(
                create(fs, "f") >= 0,
                "create errno {}",
                fs_ntfs_last_errno()
            );
            let data = pattern(DATA);
            assert_eq!(write(fs, "/f", &data), data.len() as i64);
            assert!(read(fs, "/f", data.len()) == data, "read back differs");
            fs_ntfs_umount(fs);
            dev
        })
        .unwrap()
        .join()
        .expect("the session overflowed or panicked on a 256 KiB stack");
    let max = dev.max_len.load(Ordering::SeqCst);
    let bound = MAX_IO.max((DATA as u64).div_ceil(CLUSTER) * CLUSTER);
    assert!(
        max > 0 && max <= bound,
        "largest device request {max} bytes, bound {bound}"
    );
}

#[test]
fn a_write_that_returned_is_on_the_device_without_a_flush_or_unmount() {
    let (dev, fs) = mounted();
    assert!(create(fs, "durable") >= 0);
    let data = pattern(100_000);
    assert_eq!(write(fs, "/durable", &data), data.len() as i64);

    // A crash here: copy the device as it is, the first mount still open.
    let copy_volume =
        ScratchVolume::copy_of("capi-contracts-copy", dev.bytes.lock().unwrap().path());
    let copy = Dev::new(copy_volume);
    let other = fs_ntfs_mount_with_callbacks(&copy.cfg());
    assert!(
        !other.is_null(),
        "copy mount errno {}",
        fs_ntfs_last_errno()
    );
    assert!(
        read(other, "/durable", data.len()) == data,
        "the copy lacks bytes the call said it wrote"
    );
    fs_ntfs_umount(other);
    fs_ntfs_umount(fs);
}

#[test]
fn dir_next_entries_copied_before_advancing_name_every_file() {
    let (_dev, fs) = mounted();
    let names = ["alpha", "bravo", "charlie", "delta"];
    for n in names {
        assert!(create(fs, n) >= 0);
    }
    let it = fs_ntfs_dir_open(fs, c("/").as_ptr());
    assert!(!it.is_null());
    let mut seen = Vec::new();
    let mut first: *const crate::FsNtfsDirent = std::ptr::null();
    loop {
        let e = fs_ntfs_dir_next(it);
        if e.is_null() {
            break;
        }
        if first.is_null() {
            first = e;
        }
        // The contract: one scratch entry, reused by every call.
        assert_eq!(
            e, first,
            "dir_next must return the iterator's scratch entry"
        );
        let e = unsafe { &*e };
        let name = unsafe { CStr::from_ptr(e.name.as_ptr().cast()) };
        seen.push(name.to_string_lossy().into_owned());
    }
    fs_ntfs_dir_close(it);
    for n in names {
        assert!(seen.iter().any(|s| s == n), "{n} missing from {seen:?}");
    }
    fs_ntfs_umount(fs);
}

#[test]
fn callbacks_run_on_the_calling_thread() {
    let (dev, fs) = mounted();
    dev.threads.lock().unwrap().clear();
    assert!(create(fs, "here") >= 0);
    let me = std::thread::current().id();
    let threads = dev.threads.lock().unwrap();
    assert!(!threads.is_empty());
    assert!(
        threads.iter().all(|t| *t == me),
        "a callback ran on another thread"
    );
    drop(threads);
    fs_ntfs_umount(fs);
}

#[test]
fn a_callback_blocked_on_one_mount_does_not_stop_another_mount() {
    let (a, fs_a) = mounted();
    let (_b, fs_b) = mounted();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *a.entered.lock().unwrap() = Some(entered_tx);
    *a.release.lock().unwrap() = Some(release_rx);
    a.block.store(true, Ordering::SeqCst);

    let fs_a_addr = fs_a as usize;
    let blocked = std::thread::spawn(move || create(fs_a_addr as *mut FsNtfsHandle, "a"));
    entered_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("mount A never called its device");

    // A's callback is parked. B, on another thread, must still finish.
    let fs_b_addr = fs_b as usize;
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(create(fs_b_addr as *mut FsNtfsHandle, "b"));
    });
    let b_rc = done_rx.recv_timeout(Duration::from_secs(30));
    release_tx.send(()).unwrap();
    assert!(blocked.join().unwrap() >= 0);
    let b_rc = b_rc.expect("mount B waited on mount A's blocked callback");
    assert!(b_rc >= 0, "create on B: errno {}", fs_ntfs_last_errno());
    fs_ntfs_umount(fs_a);
    fs_ntfs_umount(fs_b);
}

/// Run in a child process: the abort is the outcome under test.
const PANIC_CHILD: &str = "FS_NTFS_TEST_CALLBACK_PANIC_CHILD";

#[test]
fn a_panicking_callback_aborts_and_never_unwinds_into_the_driver() {
    if std::env::var_os(PANIC_CHILD).is_some() {
        let (dev, fs) = mounted();
        dev.panic.store(true, Ordering::SeqCst);
        let rc = create(fs, "never");
        // Reaching here means the panic unwound into the driver and was
        // turned into an error return.
        println!("CHILD-RETURNED rc={rc}");
        std::process::exit(0);
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "capi_contracts::a_panicking_callback_aborts_and_never_unwinds_into_the_driver",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PANIC_CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && !stdout.contains("CHILD-RETURNED"),
        "the callback's panic unwound into the driver: {stdout}"
    );
    assert!(
        stderr.contains("panic in a function that cannot unwind"),
        "the child did not abort at the callback boundary: {stderr}"
    );
}
