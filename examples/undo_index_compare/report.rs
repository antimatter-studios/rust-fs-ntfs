/// What to print about two normalised copies of the index block at `at`, or
/// `None` when they are the same. Any byte that differs is a difference.
pub(super) fn block_report(at: u64, ours: &[u8], restart: &[u8]) -> Option<Vec<String>> {
    if ours == restart {
        return None;
    }
    let mut lines = vec![format!(
        "index block at {at:#x} ({} bytes) differs",
        ours.len()
    )];
    // WHAT DIFFERS, not just that something does: the entries print the
    // same for a block whose bytes are not, and the fields entry_lines
    // does not show -- the parent reference, the entry flags, the slack
    // past the entries -- are then the only candidates. On 2026-12-09 the
    // two interrupted-replay tests failed on 11 and 26 identical entries
    // with no way to say which of those it was.
    lines.extend(
        ours.iter()
            .zip(restart)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .take(16)
            .map(|(i, (a, b))| format!("    byte {i:#x}: replay {a:#04x}, restart {b:#04x}")),
    );
    entry_lines("  uninterrupted replay", ours, &mut lines);
    entry_lines("  Windows' restart", restart, &mut lines);
    Some(lines)
}

fn entry_lines(side: &str, block: &[u8], lines: &mut Vec<String>) {
    let mut entries = Vec::new();
    match fs_ntfs::index_io::collect_indx_block_entries(block, &mut entries) {
        Ok(()) => {
            lines.push(format!("{side}: {} entries", entries.len()));
            for e in &entries {
                lines.push(format!(
                    "    record {} seq {}: {}",
                    e.file_record_number, e.sequence, e.name
                ));
            }
        }
        Err(e) => lines.push(format!("{side}: entries unreadable: {e}")),
    }
}
