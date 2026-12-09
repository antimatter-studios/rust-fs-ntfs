//! Compares every index block a replay's undo wrote with the same block on
//! a volume Windows' own restart finished (#756). CAPTURE is the untouched
//! capture: it is replayed here, uninterrupted, and each `INDX` block a
//! write stamps with undo's LSN is remembered. RESTARTED is the image of a
//! replay stopped after its first undo write (#754) once Windows attached
//! it and ran its restart over the log the stop left (#755). Both sides
//! have their fixups undone, the update sequence number blanked and the LSN
//! ignored before they are compared, so only what an index holds counts.
//!
//! A listing and `chkdsk /scan` both pass a block holding a duplicated
//! entry, which is the shape #514 found on `open-at-checkpoint`, so the
//! blocks are compared directly and every entry of a differing one is
//! printed.
//!
//! The node's allocated size is at INDEX_HEADER + 0x08, or INDX + 0x20:
//! <https://flatcap.github.io/linux-ntfs/ntfs/concepts/node_header.html>
//! <https://flatcap.github.io/linux-ntfs/ntfs/concepts/index_record.html>
//!
//! Usage: `cargo run --release --example undo_index_compare -- CAPTURE RESTARTED`

#[path = "../tests/replay_stop/mod.rs"]
#[allow(dead_code)]
mod replay_stop;

#[path = "undo_index_compare/observer.rs"]
mod observer;

use fs_ntfs::block_io::PathIo;
use observer::{normalised, RecordUndo};
use std::path::Path;

#[cfg(test)]
#[path = "../src/test_scratch.rs"]
mod test_scratch;
#[cfg(test)]
use test_scratch::temp_image_path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [capture, restarted] = args.as_slice() else {
        eprintln!("usage: undo_index_compare CAPTURE RESTARTED");
        std::process::exit(2);
    };
    match compare(capture, restarted) {
        Ok(0) => println!("undo_index_compare: no index block undo touched differs"),
        Ok(n) => {
            eprintln!("undo_index_compare: {n} index block(s) undo touched differ");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("undo_index_compare: {e}");
            std::process::exit(2);
        }
    }
}

/// Returns how many of the blocks undo touched differ.
fn compare(capture: &str, restarted: &str) -> Result<usize, String> {
    let mut io = PathIo::open_rw(Path::new(capture))?;
    let stamp = replay_stop::undo_stamp(&mut io)?;
    let sector = fs_ntfs::mft_io::read_boot_params_io(&mut io)
        .map_err(|e| e.to_string())?
        .bytes_per_sector;
    let mut rec = RecordUndo {
        io: &mut io,
        stamp,
        blocks: Vec::new(),
    };
    fs_ntfs::fsck::fsck_io(&mut rec, None).map_err(|e| format!("the uninterrupted replay: {e}"))?;
    let mut blocks = rec.blocks;
    blocks.sort_unstable();
    blocks.dedup();
    if blocks.is_empty() {
        return Err(format!(
            "the uninterrupted replay wrote no index block stamped {stamp:#x}"
        ));
    }
    let mut theirs = PathIo::open_rw(Path::new(restarted))?;
    let mut differ = 0;
    for &(at, len) in &blocks {
        let ours = normalised(&mut io, at, len, sector)?;
        let restart = normalised(&mut theirs, at, len, sector)?;
        if ours == restart {
            continue;
        }
        differ += 1;
        println!("index block at {at:#x} ({len} bytes) differs");
        // WHAT DIFFERS, not just that something does: the entries print the
        // same for a block whose bytes are not, and the fields print_entries
        // does not show -- the parent reference, the entry flags, the slack
        // past the entries -- are then the only candidates. On 2026-12-09 the
        // two interrupted-replay tests failed on 11 and 26 identical entries
        // with no way to say which of those it was.
        let mut shown = 0;
        for (i, (a, b)) in ours.iter().zip(&restart).enumerate() {
            if a != b && shown < 16 {
                println!("    byte {i:#x}: replay {a:#04x}, restart {b:#04x}");
                shown += 1;
            }
        }
        if shown == 0 {
            println!(
                "    the bytes are equal where this block was read: {}",
                ours.len()
            );
        }
        print_entries("  uninterrupted replay", &ours);
        print_entries("  Windows' restart", &restart);
    }
    println!(
        "undo_index_compare: {} index block(s) undo touched, {differ} differ",
        blocks.len()
    );
    Ok(differ)
}

fn print_entries(side: &str, block: &[u8]) {
    let mut entries = Vec::new();
    match fs_ntfs::index_io::collect_indx_block_entries(block, &mut entries) {
        Ok(()) => {
            println!("{side}: {} entries", entries.len());
            for e in &entries {
                println!(
                    "    record {} seq {}: {}",
                    e.file_record_number, e.sequence, e.name
                );
            }
        }
        Err(e) => println!("{side}: entries unreadable: {e}"),
    }
}
