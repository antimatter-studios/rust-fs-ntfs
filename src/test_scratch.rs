//! The one place a test allocates a generated image.
//!
//! Unit tests in `src/` compile this as `crate::test_scratch`, and the
//! integration tests compile the same file through `tests/common`, so there
//! is one implementation and `tests/temp_image_policy.rs` can refuse every
//! other spelling of a generated image path, including `temp_dir()`.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Paths of generated images owned by the current test worker.
///
/// The registry's destructor runs when the worker exits, including after a
/// panicking test. Keeping the guard here rather than in each fixture builder
/// also lets builders continue returning `String` without dropping the guard
/// before their caller uses the image.
struct TempImages(RefCell<Vec<PathBuf>>);

impl Drop for TempImages {
    fn drop(&mut self) {
        for path in self.0.get_mut().drain(..).rev() {
            remove_with_sidecars(&path);
        }
    }
}

/// Remove `path` and every file beside it named `path` followed by `.`:
/// what a test writes next to its image, such as an export's `<image>.img`
/// or an incomplete export's `<image>.missing.txt`. Generated names carry
/// the process id and a serial, so no other test's file matches.
fn remove_with_sidecars(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let Some(name) = name.to_str() else {
        return;
    };
    let prefix = format!("{name}.");
    let directory = if directory.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        directory
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|file| file.starts_with(&prefix))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

thread_local! {
    static TEMP_IMAGES: TempImages = const { TempImages(RefCell::new(Vec::new())) };
}

/// Allocate a collision-safe, panic-cleaned image path under `test-disks/`.
pub fn temp_image_path(stem: impl AsRef<str>) -> String {
    let path = allocate(stem.as_ref());
    TEMP_IMAGES.with(|images| images.0.borrow_mut().push(path.clone()));
    path.into_os_string()
        .into_string()
        .expect("temporary image path is UTF-8")
}

/// Allocate a collision-safe image path under `test-disks/` that every test
/// in this process may use, removed when the process exits.
///
/// [`temp_image_path`] removes its image when the test that asked for it
/// ends, so it cannot hold an image several tests share. This one keeps the
/// image until the test program exits (`exit` runs the removal, and libtest
/// ends through it), so an image built once can serve every test that only
/// reads it. A test that writes takes its own copy with [`temp_image_path`].
#[allow(dead_code)] // integration tests use it; the library's own tests do not
pub fn shared_temp_image_path(stem: impl AsRef<str>) -> String {
    use std::sync::{Mutex, Once};

    static SHARED_IMAGES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static REMOVE_AT_EXIT: Once = Once::new();

    extern "C" {
        fn atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
    }
    extern "C" fn remove_shared_images() {
        let paths = match SHARED_IMAGES.lock() {
            Ok(mut paths) => std::mem::take(&mut *paths),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for path in paths.into_iter().rev() {
            let _ = std::fs::remove_file(path);
        }
    }

    REMOVE_AT_EXIT.call_once(|| {
        // SAFETY: the callback is a plain function that touches only the
        // static above, which outlives every call.
        let status = unsafe { atexit(remove_shared_images) };
        assert_eq!(status, 0, "register the shared image removal at exit");
    });
    let path = allocate(stem.as_ref());
    SHARED_IMAGES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(path.clone());
    path.into_os_string()
        .into_string()
        .expect("temporary image path is UTF-8")
}

fn allocate(stem: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);

    assert!(!stem.is_empty(), "temporary image stem must not be empty");
    assert!(
        stem.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "temporary image stem contains a path separator or unsupported byte: {stem:?}"
    );

    std::fs::create_dir_all("test-disks").expect("create test-disks directory");
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!(
        "test-disks/_{stem}_{}_{}.img",
        std::process::id(),
        serial
    ))
}
