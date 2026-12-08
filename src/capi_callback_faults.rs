//! AC01 errno faults (#1464): a device callback that reports an error
//! reaches the C caller as `-1` and `fs_ntfs_last_errno() == EIO`, and the
//! next call that succeeds resets the errno to 0.
//!
//! Fixture-free: `fs_ntfs_mkfs` formats an in-memory image through the same
//! callbacks, so the test runs in every `--lib` unit tier.

use std::cell::{Cell, RefCell};
use std::ffi::{c_int, c_void, CString};

use crate::test_image::ScratchVolume;
use crate::{
    fs_ntfs_create_file_h, fs_ntfs_last_errno, fs_ntfs_last_error, fs_ntfs_mkfs,
    fs_ntfs_mount_with_callbacks, fs_ntfs_umount, FsNtfsBlockdevCfg,
};

const SIZE: usize = 32 << 20;

struct Dev {
    /// A sparse file, not a Vec: a 32 MiB volume in memory is what the
    /// whole-image guard refuses.
    bytes: RefCell<ScratchVolume>,
    /// While set, every read and write callback returns this code.
    fail: Cell<c_int>,
    fails_seen: Cell<u32>,
}

unsafe extern "C" fn read_cb(ctx: *mut c_void, buf: *mut c_void, off: u64, len: u64) -> c_int {
    let dev = unsafe { &*(ctx as *const Dev) };
    if dev.fail.get() != 0 {
        dev.fails_seen.set(dev.fails_seen.get() + 1);
        return dev.fail.get();
    }
    let len = len as usize;
    let mut dst = vec![0u8; len];
    if dev.bytes.borrow().read_into(off, &mut dst).is_err() {
        return 1;
    }
    unsafe { std::ptr::copy_nonoverlapping(dst.as_ptr(), buf as *mut u8, len) };
    0
}

unsafe extern "C" fn write_cb(ctx: *mut c_void, buf: *const c_void, off: u64, len: u64) -> c_int {
    let dev = unsafe { &*(ctx as *const Dev) };
    if dev.fail.get() != 0 {
        dev.fails_seen.set(dev.fails_seen.get() + 1);
        return dev.fail.get();
    }
    let len = len as usize;
    let src = unsafe { std::slice::from_raw_parts(buf as *const u8, len) };
    if dev.bytes.borrow().write_from(off, src).is_err() {
        return 1;
    }
    0
}

#[test]
fn a_failing_device_callback_is_eio_and_the_next_success_clears_it() {
    let dev = Box::new(Dev {
        bytes: RefCell::new(ScratchVolume::new("capi-callback-faults", SIZE as u64)),
        fail: Cell::new(0),
        fails_seen: Cell::new(0),
    });
    let cfg = FsNtfsBlockdevCfg {
        read: read_cb,
        context: &*dev as *const Dev as *mut c_void,
        size_bytes: SIZE as u64,
        write: Some(write_cb),
    };
    assert_eq!(fs_ntfs_mkfs(&cfg), 0, "mkfs errno {}", fs_ntfs_last_errno());
    let fs = fs_ntfs_mount_with_callbacks(&cfg);
    assert!(!fs.is_null(), "mount errno {}", fs_ntfs_last_errno());
    let root = CString::new("/").unwrap();

    // The device fails every read and write: a negative code, as a host
    // passing -errno would.
    dev.fail.set(-5);
    let name = CString::new("faulted").unwrap();
    let rc = fs_ntfs_create_file_h(fs, root.as_ptr(), name.as_ptr());
    assert!(
        dev.fails_seen.get() > 0,
        "the call never reached the device"
    );
    assert_eq!(rc, -1, "a failed device must fail the call");
    assert_eq!(fs_ntfs_last_errno(), EIO, "callback failure is EIO");
    // EIO is also the fallback for corrupt metadata; the message says it
    // was the device, with the code the callback returned.
    let msg = unsafe { std::ffi::CStr::from_ptr(fs_ntfs_last_error()) }
        .to_string_lossy()
        .into_owned();
    assert!(msg.contains("callback failed: rc=-5"), "message: {msg}");

    // The device recovers; the next call succeeds and errno is 0 again.
    dev.fail.set(0);
    let name = CString::new("after").unwrap();
    let rc = fs_ntfs_create_file_h(fs, root.as_ptr(), name.as_ptr());
    assert!(
        rc >= 0,
        "create after recovery: errno {}",
        fs_ntfs_last_errno()
    );
    assert_eq!(fs_ntfs_last_errno(), 0);
    fs_ntfs_umount(fs);
}

/// EIO is 5 in Linux's, macOS's and MSVC's <errno.h> alike.
const EIO: c_int = 5;
