//! Generated integration-test images must be isolated and panic-safe.

use crate::common;

use std::fs;
use std::path::Path;
use std::sync::{mpsc, Arc, Barrier};

fn rust_sources_below(directory: &Path, paths: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(directory).expect("read test source directory") {
        let path = entry.expect("read test source entry").path();
        if path.is_dir() {
            rust_sources_below(&path, paths);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            paths.push(path);
        }
    }
}

fn bypasses_temp_image_primitive(source: &str) -> bool {
    // Scan raw source, including comments, so there is no Rust comment or
    // string grammar to misparse. Documentation examples should not normalize
    // the unsafe convention either.
    let compact: String = source
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '\\')
        .collect();
    let compact = compact.replace("test-disks/_does_not_exist.img", "");

    // OS temporary paths lack the shared guard just as fixed test-disks paths do.
    if compact.contains("test-disks/_") || compact.contains("temp_dir()") {
        return true;
    }

    // Also catch a generated filename joined to a dynamically supplied
    // directory, for example `format!("{TEST_DIR}/_scratch.img")`.
    source.split('"').skip(1).step_by(2).any(|literal| {
        let literal: String = literal
            .chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '\\')
            .collect();
        let filename = literal.rsplit('/').next().unwrap_or(&literal);
        filename.starts_with('_') && filename.ends_with(".img") && filename != "_does_not_exist.img"
    })
}

/// The one implementation of the primitive. Unit tests in `src/` and the
/// integration tests here both compile this file, so it is the only source
/// allowed to spell a generated image path.
const PRIMITIVE: &str = "src/test_scratch.rs";

#[test]
fn generated_images_use_the_shared_temp_image_primitive() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();

    // `src/` too: unit tests there write images as readily as tests/ does.
    let mut sources = Vec::new();
    rust_sources_below(&root.join("tests"), &mut sources);
    rust_sources_below(&root.join("src"), &mut sources);
    for path in sources {
        if path == root.join("tests/temp_image_policy.rs") || path == root.join(PRIMITIVE) {
            continue;
        }
        let source = fs::read_to_string(&path).expect("read test source");
        if bypasses_temp_image_primitive(&source) {
            violations.push(path.display().to_string());
        }
    }

    assert!(
        violations.is_empty(),
        "generated images bypass the shared temporary-image primitive:\n{}",
        violations.join("\n")
    );
}

#[test]
fn policy_scan_covers_nested_multiline_and_dynamic_paths() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut sources = Vec::new();
    rust_sources_below(&tests, &mut sources);
    assert!(
        sources.contains(&tests.join("common/mod.rs")),
        "recursive scan did not descend into tests/common"
    );

    assert!(bypasses_temp_image_primitive(
        r#"let path = format!("test-disks/\
             _multiline.img");"#
    ));
    assert!(bypasses_temp_image_primitive(
        r#"let path = format!("{TEST_DIR}/_dynamic.img");"#
    ));
    assert!(bypasses_temp_image_primitive(
        r#"let path = "test-disks//_double_slash.img";"#
    ));
    assert!(bypasses_temp_image_primitive(
        r#"let missing = "test-disks/_does_not_exist.img";
           let generated = "test-disks/_fixed.img";"#
    ));
    assert!(!bypasses_temp_image_primitive(
        r#"let path = common::temp_image_path("safe");"#
    ));
    assert!(!bypasses_temp_image_primitive(
        r#"let url = "https://example.test/path"; // benign comment"#
    ));
    assert!(bypasses_temp_image_primitive(
        r#"// Do not create test-disks/_documented_but_unsafe.img"#
    ));
    assert!(bypasses_temp_image_primitive(
        r#"let path = std::env::temp_dir().join("scratch.img");"#
    ));
}

#[test]
fn generated_image_names_are_unique_and_worker_exit_cleans_them() {
    let barrier = Arc::new(Barrier::new(3));
    let (send, receive) = mpsc::channel();
    let mut workers = Vec::new();

    for _ in 0..2 {
        let barrier = Arc::clone(&barrier);
        let send = send.clone();
        workers.push(std::thread::spawn(move || {
            let path = common::temp_image_path("policy_probe");
            fs::write(&path, b"probe").expect("create temporary image probe");
            send.send(path).expect("report temporary image path");
            barrier.wait();
        }));
    }
    drop(send);

    let paths: Vec<String> = (0..2)
        .map(|_| receive.recv().expect("receive temporary image path"))
        .collect();
    assert_eq!(paths.len(), 2);
    assert_ne!(paths[0], paths[1], "concurrent workers reused one path");
    let pid_marker = format!("_{}_", std::process::id());
    for path in &paths {
        assert!(path.contains(&pid_marker), "path omits process id: {path}");
        assert!(Path::new(path).is_file(), "probe was not created: {path}");
    }

    barrier.wait();
    for worker in workers {
        worker.join().expect("temporary-image worker panicked");
    }
    for path in paths {
        assert!(
            !Path::new(&path).exists(),
            "worker exit did not clean temporary image: {path}"
        );
    }
}

/// A file a test writes beside its generated image, named after it, goes
/// when the image goes: an export's `<image>.img`, an incomplete export's
/// `<image>.missing.txt`, an unfinished `<image>.partial`. Only the image
/// itself used to be removed, and the full suite left
/// `_cli_rescue_*.ntrescue_*.img.img` and `.missing.txt` files in
/// `test-disks/`. A file whose name merely starts with the image's, without
/// the dot, is not the image's and stays.
#[test]
fn worker_exit_cleans_files_named_after_its_generated_image() {
    let worker = std::thread::spawn(|| {
        let path = common::temp_image_path("sidecar_probe");
        fs::write(&path, b"probe").expect("create sidecar probe image");
        let beside: Vec<String> = [".img", ".missing.txt", ".partial"]
            .iter()
            .map(|suffix| format!("{path}{suffix}"))
            .collect();
        for file in &beside {
            fs::write(file, b"probe").expect("create file beside the image");
        }
        let unrelated = format!("{path}0");
        fs::write(&unrelated, b"probe").expect("create unrelated file");
        (path, beside, unrelated)
    });
    let (path, beside, unrelated) = worker.join().expect("sidecar worker panicked");

    let left: Vec<&String> = std::iter::once(&path)
        .chain(&beside)
        .filter(|file| Path::new(file).exists())
        .collect();
    let unrelated_kept = Path::new(&unrelated).exists();
    let _ = fs::remove_file(&unrelated);
    for file in &left {
        let _ = fs::remove_file(file);
    }
    assert!(
        left.is_empty(),
        "worker exit left files named after its image: {left:?}"
    );
    assert!(
        unrelated_kept,
        "worker exit removed a file that only shares the image's prefix: {unrelated}"
    );
}

#[test]
fn panicking_worker_still_cleans_its_generated_image() {
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let path = common::temp_image_path("panic_probe");
        fs::write(&path, b"probe").expect("create panic-cleanup probe");
        send.send(path).expect("report panic-cleanup path");
        panic!("intentional panic exercises thread-local cleanup");
    });

    let path = receive.recv().expect("receive panic-cleanup path");
    assert!(worker.join().is_err(), "worker was expected to panic");
    assert!(
        !Path::new(&path).exists(),
        "panic did not clean temporary image: {path}"
    );
}

#[test]
fn generated_image_stems_cannot_escape_the_owned_directory() {
    let result = std::panic::catch_unwind(|| common::temp_image_path("../escape"));
    assert!(
        result.is_err(),
        "path traversal was accepted as an image stem"
    );
}
