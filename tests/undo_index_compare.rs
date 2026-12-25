use crate::common::temp_image_path;

// Keep the observer’s libtest name stable across the target consolidation.
#[allow(clippy::module_inception)]
#[path = "../examples/undo_index_compare/observer.rs"]
mod undo_index_compare;

#[path = "../examples/undo_index_compare/report.rs"]
mod report;

/// What a differing block's report says (#1672): the entry and the field,
/// so a time is told apart from structure, and always a difference.
mod names_the_field {
    use super::report::block_report;
    use std::process::Command;

    /// Where the index block both failing runs named sits on
    /// `windows-interrupted-undo`.
    const AT: u64 = 0xd6a400;
    /// Its first three entries, and what follows an entry's 16-byte header:
    /// a `$FILE_NAME` with its last access time at 0x20, its real size at
    /// 0x30 and its name at 0x42.
    /// <https://flatcap.github.io/linux-ntfs/ntfs/concepts/index_record.html>
    /// <https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html>
    const FIRST: usize = 0x40;
    const SECOND: usize = 0xb0;
    const THIRD: usize = 0x120;
    const KEY: usize = 0x10;

    /// The block as Windows itself left it when it recovered the capture,
    /// its fixups undone.
    fn windows_block() -> Vec<u8> {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-disks/windows-interrupted-undo.recovered.img.gz"
        );
        let output = Command::new("gzip")
            .args(["-dc", fixture])
            .output()
            .expect("run gzip for the Windows-authored fixture");
        assert!(output.status.success(), "decompress {fixture}");
        let mut block = output.stdout[AT as usize..][..4096].to_vec();
        fs_ntfs::mft_io::apply_fixup_on_read_magic(&mut block, 512, b"INDX")
            .expect("undo the fixups of the Windows-authored block");
        block
    }

    /// The report on `restart` against the Windows-authored block, which
    /// must be there: a difference of any kind fails the comparison.
    fn report(restart: &[u8]) -> Vec<String> {
        block_report(AT, &windows_block(), restart).expect("a changed block must be a difference")
    }

    #[track_caller]
    fn assert_names(report: &[String], wanted: &str) {
        assert!(
            report.iter().any(|line| line.trim() == wanted),
            "no line says {wanted:?}:\n{}",
            report.join("\n")
        );
    }

    #[test]
    fn an_unchanged_block_is_no_difference() {
        let block = windows_block();
        assert_eq!(block_report(AT, &block, &block), None);
    }

    #[test]
    fn a_last_access_time_is_named_with_both_times() {
        let mut restart = windows_block();
        // What Windows' restart held here in Actions run 51146039540.
        restart[FIRST + KEY + 0x20..][..6].copy_from_slice(&[0x0b, 0xc3, 0xee, 0xce, 0x54, 0x92]);
        let report = report(&restart);
        assert_names(
            &report,
            "entry at 0x40 (record 905 seq 1, f0000778.bin): last access time: \
             replay 2026-10-02T23:27:54.9215843Z, restart 2026-12-22T20:41:23.7645067Z",
        );
        assert_eq!(
            report.iter().filter(|l| l.contains("entry at")).count(),
            1,
            "one field of one entry changed:\n{}",
            report.join("\n")
        );
    }

    #[test]
    fn a_file_reference_a_size_and_a_name_are_named() {
        let mut restart = windows_block();
        restart[FIRST] = restart[FIRST].wrapping_add(1);
        restart[SECOND + KEY + 0x30] = restart[SECOND + KEY + 0x30].wrapping_add(1);
        restart[THIRD + KEY + 0x42] = b'g';
        let report = report(&restart);
        for wanted in [
            "entry at 0x40 (record 905 seq 1, f0000778.bin): file reference: \
             replay record 905 seq 1, restart record 906 seq 1",
            "entry at 0xb0 (record 967 seq 1, f0000842.bin): real size: \
             replay 6003, restart 6004",
            "entry at 0x120 (record 1020 seq 1, f0000906.bin.renamed): name: \
             replay f0000906.bin.renamed, restart g0000906.bin.renamed",
        ] {
            assert_names(&report, wanted);
        }
    }

    /// The shape #514 found, which a listing and `chkdsk /scan` both pass.
    #[test]
    fn a_duplicated_entry_is_named_as_an_entry_of_one_side() {
        let mut restart = windows_block();
        let total = u32::from_le_bytes(restart[0x1c..0x20].try_into().unwrap()) as usize;
        let len = SECOND - FIRST;
        restart.copy_within(FIRST..0x18 + total, SECOND);
        restart[0x1c..0x20].copy_from_slice(&((total + len) as u32).to_le_bytes());
        assert_names(
            &report(&restart),
            "entry at 0xb0 (record 905 seq 1, f0000778.bin): only in Windows' restart",
        );
    }
}
