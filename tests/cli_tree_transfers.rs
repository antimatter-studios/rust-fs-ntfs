//! `fs.ntfs export` and `import` of trees and large files through
//! rust-fs-core's shared bounded transfer (#1460, #1402 PLATFORM-01).
//!
//! - A tree exported with `--recursive` has every file's bytes, checked
//!   against what was written and against ntfs-3g's `ntfscat`, and stops
//!   at `--max-depth` with what came before kept.
//! - A tree imported with `--recursive` reads back the same through
//!   ntfs-3g; a refused item (a name Windows cannot hold, or an existing
//!   name in another spelling) leaves its siblings imported and nothing of
//!   its own, no staging name included.
//! - A 64 MiB file goes each way with `--verify`, and the process's peak
//!   resident memory stays far under the file's size (Linux, from the run's
//!   own `VmHWM`).

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Output, Stdio};

#[cfg(target_os = "linux")]
const BIG: usize = 64 << 20;
/// The peak a 64 MiB transfer may reach: the binary, one shared 1 MiB
/// chunk, a compression unit and the engine's caches fit well inside it;
/// holding the file would not.
#[cfg(target_os = "linux")]
const PEAK_LIMIT_KIB: i64 = 40 * 1024;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rust-fs-ntfs")
}

fn fs_ntfs(img: &str, args: &[&str]) -> Output {
    Command::new(bin())
        .arg("fs")
        .arg(img)
        .args(args)
        .output()
        .expect("spawn fs.ntfs")
}

fn said(out: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed) >> 3) as u8)
        .collect()
}

/// A fresh sparse volume of `mib` MiB.
fn volume(name: &str, mib: u64) -> String {
    let img = crate::common::temp_image_path(name);
    File::create(&img).unwrap().set_len(mib << 20).unwrap();
    let mut dev = fs_ntfs::block_io::PathIo::open_rw(Path::new(&img)).unwrap();
    fs_ntfs::mkfs::format_filesystem(&mut dev, mib << 20, 4096, 4096, None, Some(1)).unwrap();
    img
}

/// The 64 MiB pattern a chunk at a time, so this process never holds it:
/// `ru_maxrss` carries the spawning process's high-water mark across exec,
/// so a test holding the file would measure itself, not fs.ntfs.
#[cfg(target_os = "linux")]
fn big_chunks(seed: u32) -> impl Iterator<Item = Vec<u8>> {
    (0..BIG >> 20).map(move |i| pattern(1 << 20, seed.wrapping_add(i as u32 * 7)))
}

#[cfg(target_os = "linux")]
fn big_sha(seed: u32) -> String {
    let mut hash = Sha256::new();
    for chunk in big_chunks(seed) {
        hash.update(&chunk);
    }
    hex(hash.finalize())
}

fn put(img: &str, parent: &str, name: &str, bytes: &[u8]) {
    let image = Path::new(img);
    fs_ntfs::write::create_file(image, parent, name).unwrap();
    let path = format!("{}/{name}", parent.trim_end_matches('/'));
    for (i, chunk) in bytes.chunks(1 << 20).enumerate() {
        fs_ntfs::write::write_at(image, &path, (i << 20) as u64, chunk).unwrap();
    }
}

fn ntfs3g(tool: &str, args: &[&str]) -> Output {
    Command::new(tool).args(args).output().unwrap_or_else(|e| {
        panic!("{tool} could not be run ({e}): install ntfs-3g (`apt-get install ntfs-3g`)")
    })
}

/// ntfs-3g's SHA-256 of a file in the image, streamed.
fn ntfscat_sha(img: &str, path: &str) -> String {
    let mut child = Command::new("ntfscat")
        .args([img, path])
        .stdout(Stdio::piped())
        .spawn()
        .expect("ntfscat could not be run: install ntfs-3g (`apt-get install ntfs-3g`)");
    let mut out = child.stdout.take().unwrap();
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = out.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    assert!(child.wait().unwrap().success(), "ntfscat {path}");
    hex(hash.finalize())
}

fn file_sha(path: impl AsRef<Path>) -> String {
    crate::common::sha256_file(path).unwrap()
}

/// The peak resident set `pid` itself reached, in KiB, from its `VmHWM`.
///
/// `wait4`'s `ru_maxrss` is not this figure: it carries the *spawning*
/// process's high-water mark across `fork` and `exec`, so a test running
/// beside this one that holds 64 MiB becomes the number (run 48426055362
/// read 85548 KiB for both transfers, whose own peaks here are 8036 and
/// 9024 KiB). `exec` gives the child a new mm, whose high-water starts
/// empty, so its `VmHWM` is its own.
#[cfg(target_os = "linux")]
fn peak_kib(pid: u32) -> Option<i64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Run fs.ntfs and return its exit status and its own peak resident set in
/// KiB, sampled from `VmHWM` while it runs. A copy that held the file
/// would keep it resident for the whole transfer, far longer than the 2 ms
/// between samples, so such a peak cannot pass unseen.
#[cfg(target_os = "linux")]
fn measured(img: &str, args: &[&str]) -> (i32, i64) {
    let mut child = Command::new(bin())
        .arg("fs")
        .arg(img)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fs.ntfs");
    let mut peak = 0;
    let mut samples = 0;
    loop {
        match child.try_wait().expect("wait for fs.ntfs") {
            Some(status) => {
                assert!(
                    samples > 0,
                    "fs.ntfs {args:?} ended before its peak was read"
                );
                let code = status
                    .code()
                    .unwrap_or_else(|| panic!("fs.ntfs {args:?} did not exit"));
                return (code, peak);
            }
            None => {
                if let Some(kib) = peak_kib(child.id()) {
                    peak = peak.max(kib);
                    samples += 1;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
}

fn local_dir(name: &str) -> String {
    let dir = format!("{}.d", crate::common::temp_image_path(name));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn export_recursive_copies_every_file_of_a_tree() {
    let img = volume("tree_export", 64);
    let a = pattern(1000, 1);
    let b = pattern(3 << 20, 2); // three shared chunks and a bit
    fs_ntfs::write::mkdir(Path::new(&img), "/", "t").unwrap();
    fs_ntfs::write::mkdir(Path::new(&img), "/t", "sub").unwrap();
    fs_ntfs::write::mkdir(Path::new(&img), "/t", "empty dir").unwrap();
    put(&img, "/t", "a.txt", &a);
    put(&img, "/t/sub", "b.bin", &b);
    put(&img, "/t/sub", "zero", b"");
    let dest = local_dir("tree_export_out");
    let out = fs_ntfs(&img, &["export", "--recursive", "/t", &dest]);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(file_sha(format!("{dest}/a.txt")), hex(Sha256::digest(&a)));
    assert_eq!(
        file_sha(format!("{dest}/sub/b.bin")),
        hex(Sha256::digest(&b))
    );
    assert_eq!(
        file_sha(format!("{dest}/sub/b.bin")),
        ntfscat_sha(&img, "/t/sub/b.bin")
    );
    assert_eq!(fs::metadata(format!("{dest}/sub/zero")).unwrap().len(), 0);
    assert!(Path::new(&format!("{dest}/empty dir")).is_dir());
    let names: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.iter().all(|n| !n.starts_with('$')),
        "a metafile was exported: {names:?}"
    );
    fs::remove_dir_all(&dest).unwrap();
    fs::remove_file(&img).unwrap();
}

#[test]
fn export_recursive_stops_at_max_depth_and_keeps_what_came_before() {
    let img = volume("tree_export_depth", 64);
    fs_ntfs::write::mkdir(Path::new(&img), "/", "t").unwrap();
    fs_ntfs::write::mkdir(Path::new(&img), "/t", "sub").unwrap();
    put(&img, "/t", "top.txt", b"top");
    put(&img, "/t/sub", "deep.txt", b"deep");
    let dest = local_dir("tree_export_depth_out");
    let out = fs_ntfs(
        &img,
        &["export", "--recursive", "--max-depth", "1", "/t", &dest],
    );
    assert!(!out.status.success(), "{}", said(&out));
    assert_eq!(
        crate::common::read_small_file(format!("{dest}/top.txt")).unwrap(),
        b"top"
    );
    assert!(!Path::new(&format!("{dest}/sub/deep.txt")).exists());
    let _ = fs::remove_dir_all(&dest);
    fs::remove_file(&img).unwrap();
}

#[test]
fn export_of_a_directory_needs_recursive() {
    let img = volume("tree_export_norec", 64);
    fs_ntfs::write::mkdir(Path::new(&img), "/", "t").unwrap();
    let dest = local_dir("tree_export_norec_out");
    let out = fs_ntfs(&img, &["export", "/t", &dest]);
    assert!(!out.status.success(), "{}", said(&out));
    assert!(
        !Path::new(&dest).exists(),
        "a directory export without --recursive wrote DEST"
    );
    fs::remove_file(&img).unwrap();
}

#[test]
fn import_recursive_imports_a_tree_that_ntfs3g_reads_back() {
    let img = volume("tree_import", 64);
    let src = local_dir("tree_import_src");
    fs::create_dir_all(format!("{src}/sub/deeper")).unwrap();
    fs::create_dir_all(format!("{src}/empty")).unwrap();
    let files = [
        ("one.txt", pattern(10, 3)),
        ("sub/two.bin", pattern(2 << 20, 4)),
        ("sub/deeper/three", pattern(5000, 5)),
        ("sub/zero", Vec::new()),
    ];
    for (name, bytes) in &files {
        fs::write(format!("{src}/{name}"), bytes).unwrap();
    }
    fs_ntfs::write::mkdir(Path::new(&img), "/", "in").unwrap();
    let out = fs_ntfs(&img, &["import", "--recursive", &src, "/in/tree"]);
    assert!(out.status.success(), "{}", said(&out));
    for (name, bytes) in &files {
        assert_eq!(
            ntfscat_sha(&img, &format!("/in/tree/{name}")),
            hex(Sha256::digest(bytes)),
            "{name} as ntfs-3g reads it"
        );
    }
    let listed = ntfs3g("ntfsls", &["-p", "/in/tree", &img]);
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.lines().any(|l| l == "empty"),
        "empty directory: {listed}"
    );
    assert!(
        !listed.contains(".partial"),
        "a staging name was left: {listed}"
    );
    fs::remove_dir_all(&src).unwrap();
    fs::remove_file(&img).unwrap();
}

/// One refused item does not stop its siblings, and leaves nothing of its
/// own: a name Windows cannot hold, and an existing name in another
/// spelling (NTFS names compare through the volume's $UpCase).
#[test]
fn import_recursive_refuses_an_item_and_keeps_its_siblings() {
    let img = volume("tree_import_partial", 64);
    fs_ntfs::write::mkdir(Path::new(&img), "/", "in").unwrap();
    put(&img, "/in", "Readme.txt", b"already here");
    let src = local_dir("tree_import_partial_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(format!("{src}/good.txt"), b"good").unwrap();
    fs::write(format!("{src}/bad:name"), b"bad").unwrap();
    fs::write(format!("{src}/README.TXT"), b"clash").unwrap();
    let out = fs_ntfs(&img, &["import", "--recursive", &src, "/in"]);
    assert!(!out.status.success(), "{}", said(&out));
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        report.contains("bad:name"),
        "the refused name is reported: {report}"
    );
    assert!(
        report.contains("README.TXT"),
        "the clash is reported: {report}"
    );
    assert_eq!(
        ntfscat_sha(&img, "/in/good.txt"),
        hex(Sha256::digest(b"good"))
    );
    assert_eq!(
        ntfscat_sha(&img, "/in/Readme.txt"),
        hex(Sha256::digest(b"already here")),
        "the existing file was overwritten"
    );
    let listed = ntfs3g("ntfsls", &["-p", "/in", &img]);
    let listed = String::from_utf8_lossy(&listed.stdout);
    let names: Vec<&str> = listed
        .lines()
        .filter(|n| !matches!(*n, "." | ".."))
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        ["Readme.txt", "good.txt"],
        "what /in holds: {listed}"
    );
    fs::remove_dir_all(&src).unwrap();
    fs::remove_file(&img).unwrap();
}

#[test]
fn import_recursive_refuses_verify_and_stdin_by_name() {
    let img = volume("tree_import_refusals", 64);
    let src = local_dir("tree_import_refusals_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(format!("{src}/f"), b"f").unwrap();
    let before = crate::common::image_digest(&img).unwrap();
    let out = fs_ntfs(&img, &["import", "--recursive", "--verify", &src, "/t"]);
    assert_eq!(out.status.code(), Some(3), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--verify"),
        "{}",
        said(&out)
    );
    let out = fs_ntfs(&img, &["import", "--recursive", "-", "/t"]);
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        crate::common::image_digest(&img).unwrap() == before,
        "the image changed"
    );
    fs::remove_dir_all(&src).unwrap();
    fs::remove_file(&img).unwrap();
}

#[test]
fn import_recursive_preserve_times_sets_each_file() {
    let img = volume("tree_import_times", 64);
    let src = local_dir("tree_import_times_src");
    fs::create_dir_all(format!("{src}/sub")).unwrap();
    fs::write(format!("{src}/sub/f"), b"timed").unwrap();
    let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(981_173_106);
    File::options()
        .write(true)
        .open(format!("{src}/sub/f"))
        .unwrap()
        .set_times(
            fs::FileTimes::new()
                .set_modified(modified)
                .set_accessed(modified),
        )
        .unwrap();
    let out = fs_ntfs(
        &img,
        &["import", "--recursive", "--preserve=times", &src, "/t"],
    );
    assert!(out.status.success(), "{}", said(&out));
    let mut dev = fs_ntfs::block_io::PathIo::open_ro(Path::new(&img)).unwrap();
    let record = fs_ntfs::read::resolve_path(&mut dev, "/t/sub/f").unwrap();
    let st = fs_ntfs::read::read_stat(&mut dev, record).unwrap();
    assert_eq!(fs_ntfs::read::nt_to_unix(st.modified_nt), 981_173_106);
    fs::remove_dir_all(&src).unwrap();
    fs::remove_file(&img).unwrap();
}

/// A 64 MiB file imported with --verify: the staged copy is read back and
/// compared before the rename, ntfs-3g reads the same bytes, and the
/// import's peak memory stays far under the file's size.
#[cfg(target_os = "linux")]
#[test]
fn a_64_mib_import_with_verify_is_exact_and_bounded() {
    let img = volume("big_import", 256);
    let src = format!("{img}.src");
    let mut file = File::create(&src).unwrap();
    for chunk in big_chunks(6) {
        std::io::Write::write_all(&mut file, &chunk).unwrap();
    }
    drop(file);
    let want = big_sha(6);
    let (status, peak) = measured(&img, &["import", "--verify", &src, "/big.bin"]);
    assert_eq!(status, 0, "import --verify of 64 MiB");
    eprintln!("import --verify of 64 MiB peaked at {peak} KiB");
    assert!(
        peak < PEAK_LIMIT_KIB,
        "import peaked at {peak} KiB for a 64 MiB file"
    );
    assert_eq!(ntfscat_sha(&img, "/big.bin"), want);
    fs::remove_file(&src).unwrap();
    fs::remove_file(&img).unwrap();
}

/// The same file exported with --verify: exact, read back before
/// publication, and bounded.
#[cfg(target_os = "linux")]
#[test]
fn a_64_mib_export_with_verify_is_exact_and_bounded() {
    let img = volume("big_export", 256);
    fs_ntfs::write::create_file(Path::new(&img), "/", "big.bin").unwrap();
    for (i, chunk) in big_chunks(7).enumerate() {
        fs_ntfs::write::write_at(Path::new(&img), "/big.bin", (i << 20) as u64, &chunk).unwrap();
    }
    let want = big_sha(7);
    let dest = format!("{img}.out");
    let (status, peak) = measured(&img, &["export", "--verify", "/big.bin", &dest]);
    assert_eq!(status, 0, "export --verify of 64 MiB");
    eprintln!("export --verify of 64 MiB peaked at {peak} KiB");
    assert!(
        peak < PEAK_LIMIT_KIB,
        "export peaked at {peak} KiB for a 64 MiB file"
    );
    assert_eq!(file_sha(&dest), want);
    fs::remove_file(&dest).unwrap();
    fs::remove_file(&img).unwrap();
}
