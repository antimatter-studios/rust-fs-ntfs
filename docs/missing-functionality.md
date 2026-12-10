# Missing Functionality / API Gaps

Status of write-API capabilities surfaced during the test-expansion effort
(see `docs/test-expansion-plan-2026-06-01.md`). Each gap either blocks a test
from being written or marks a behaviour that diverges from NTFS.

**Last verified:** 2026-06-01, against the current `main` + the write-path /
CLI work (PRs #54–#57), including the `link` attribute-sort + `$INDEX_ROOT`
`allocated_size` fixes (now in `main` by content; chkdsk-validated on the
Windows VM this session).

---

## Fixed

| ID | Gap | How it was resolved |
|----|-----|---------------------|
| B1 | `unlink` didn't decrement `hard_link_count` | `unlink_io` reads the count (rec +0x12); when > 1 it drops only the matching `$FILE_NAME` and decrements, freeing the record/clusters only on the last link. Test: `unlink_decrements_hard_link_count`. (4279e8a) |
| B2 | `rename` onto an existing name didn't error | Rename path checks the destination in both resident `$INDEX_ROOT` and `$INDEX_ALLOCATION` INDX blocks and returns `'<name>' already exists`. Test: `rename_onto_existing_name_errors`. (4279e8a) |
| B3 | `write_resident_contents` "missing" upper-bound check | Not a code gap — the capacity guard already lives in `attr_resize::resize_resident_value`. The original failure was a *test* bug (wrong ceiling probe); fixed by measuring the real per-file ceiling. (PR #54) |
| C6 | No POSIX remove dispatching by type | Added `write::remove` / `remove_io` + the `rust_ntfs remove` CLI subcommand: file → `unlink`, directory → `rmdir`. (`unlink` stays file-only by design.) (4279e8a / f92e78b) |
| C2 | `truncate` couldn't grow (extend) | `truncate_by_record_number_io` routes `new_size > current_len` to `grow_nonresident_by_record_number_io` — the existing, matrix-validated allocation path, so no new on-disk behaviour. Tests: `truncate_grow_extends_nonresident_file`, `truncate_grow_to_same_size_is_noop`. (PR #57) |
| — | `link` wrote the 2nd `$FILE_NAME` out of type order | `insert_attribute_before_end` → `insert_attribute_sorted`: a new attribute is inserted before the first existing one of greater `type_code`, so `link`'s 2nd `$FILE_NAME` (0x30) no longer lands after `$DATA` (0x80). Eliminates chkdsk "Attribute records … are unsorted." Also fixes the latent same bug for `$OBJECT_ID` (0x40). Found by the new `mac-format-hardlink-unlink-win-chkdsk` matrix scenario. (c3a83ec) |
| — | `$INDEX_ROOT` `allocated_size` left stale after index-entry removal | `remove_index_entry` now updates the node header's `allocated_size` to match `total_size` for resident `$INDEX_ROOT` (the mirror of the insert-path invariant; INDX blocks keep their fixed slack). Eliminates chkdsk "Error detected in index $I30 for file 5" after a hard-link unlink. (c3a83ec) |

Both `link`/index fixes are validated chkdsk-clean (readonly 0, /scan 0) by the
two new mac-side matrix scenarios added in `f92e78b`:
`mac-format-hardlink-unlink-win-chkdsk` and `mac-format-rename-win-chkdsk`.

---

## Outstanding

The remaining gaps change **on-disk write structure** and therefore must
be validated against Windows chkdsk via the 42-scenario matrix
(`windows-test-skill`) before they can land. The VM/chkdsk loop **is**
available (VM `192.168.213.146`) and was used this session to validate the
link/unlink + rename write paths — the two new scenarios above pass
chkdsk-clean. They are **not** safe to implement blind; drive the matrix per
the steps below. Listed by area.

### A. No API exists — scenario can't be tested at all

**A1 — Sparse-file punch-hole.**
Checked 2026-11-28: `write::write_sparse_file` / `write_sparse_file_io` write a
sparse stream, with holes for all-zero sparse units, the SPARSE data flag and
`FILE_ATTRIBUTE_SPARSE_FILE`. Tests:
`sparse_hole_in_middle_roundtrips_and_saves_a_cluster` and
`fully_sparse_file_allocates_nothing_and_reads_zeros` in
`tests/sparse_write.rs`.
**Remaining:** there is no API that punches a hole in an existing file, and
`write_sparse_file` refuses a file whose `$DATA` is already non-resident.
*Needs:* a punch-hole operation that frees clusters and re-encodes the run list,
chkdsk-gated.

**A2 — Directory index bitmap outside the MFT record.**
Checked 2026-11-28: inserts allocate new INDX blocks, split them and add index
levels (`tests/large_directory.rs`, `tests/index_bitmap_growth.rs`,
`tests/indx_insert_interior.rs`).
**Remaining:** a directory whose `$Bitmap:$I30` outgrows its MFT record, or is
already non-resident, is refused when an insert needs a new index block (#1398).

**A3 — Compressed-stream write.**
No write path for NTFS-compressed `$DATA` (LZNT1). *Needs:* a compressor + the
compressed-run on-disk format. Large; chkdsk-gated.

**A4 — New security-descriptor authoring.**
Write can only point a file's `security_id` at an existing `$Secure:$SDS`
entry (the canonical `0x100` system DACL). No API to author a new SD and append
it to `$SDS`/`$SDH`/`$SII`. *Needs:* SD serialisation + `$Secure` hash-tree
insertion, chkdsk-gated. Blocks custom-ACL / inheritance / per-file-owner tests.

### B. Behaviour diverges — `#[ignore]`d test pending a fix

**B4 — `$FILE_NAME` duplicate size/attr fields not refreshed on write.**
`write_file_contents` doesn't update `$FILE_NAME.data_size`/`allocated_size`;
`set_file_attributes` updates only `$STANDARD_INFORMATION`, not the
`$FILE_NAME` copy. **May be correct as-is** — Windows refreshes these lazily
(on rename/close). **Do not "fix" without Windows-VM + chkdsk confirmation.**
`tests/field_exhaustion_fn.rs` carries the `#[ignore]`d cases.

### C. Write refused / not wired

**C1 — Resident `$DATA` through record-number APIs.**
Verified 2026-11-04 against `main` (`690d35c5`): the path-based `write_at`,
`grow_nonresident`, and `truncate` APIs (and their `_io` forms) already handle
resident `$DATA`. They rewrite the resident value while it fits and
automatically promote it when it outgrows the record. `write_at_io` supports
overwrites, appends, and zero-filled gaps; `truncate_io` shrinks or extends
with zeros, and `grow_nonresident_io` delegates resident resizing to it.
Tests: `a_small_file_is_overwritten_appended_to_and_resized`,
`appends_extend_a_large_file_and_promote_a_small_one`, and
`a_new_file_is_written_in_chunks_at_increasing_offsets` in
`tests/positional_writes.rs`, with readback through this crate and `ntfs`.
`truncate_by_record_number` / `truncate_by_record_number_io` resize a resident
value the same way (`tests/resident_resize_by_record.rs`, #1398).
**Remaining:** the other `*_by_record_number` / `*_by_record_number_io`
primitives still refuse resident `$DATA` for non-empty writes and growth;
those callers must promote first (`promote_resident_data_to_nonresident`).
*Needs:* resident mutation or transparent promotion for those primitives,
chkdsk-gated, not another implementation of the path-based behaviour.

**C3 — Non-resident forms of metadata attributes.**
Checked 2026-11-28: a regular file's `$EA` is stored non-resident when it
outgrows the record, up to 64 KiB (`tests/non_resident_ea.rs`).
**Remaining:** a non-resident `$REPARSE_POINT` is not rewritten (`write.rs`), and
a non-resident `$Bitmap:$I30` is refused as A2 describes.
*Needs:* resident to non-resident conversion for these, chkdsk-gated.

**C4 — WOF-compressed file read.**
Checked 2026-11-28: LZNT1-compressed `$DATA` is read, one compression unit at a
time (`src/read.rs::read_compressed_nonresident`,
`src/compression.rs::decompress_unit`, `tests/native_read_fixtures.rs`).
**Remaining:** a WOF-compressed file (`compact /exe`, Compact OS) is refused
(`tests/wof_read.rs`). *Needs:* a WOF decompressor. A3 is the write side of
LZNT1.

**C5 — Case-sensitive directory collation not wired in.**
`compare_names_ordinal` exists but isn't used by `find_index_entry` or the
insert paths (lookups/inserts are always case-insensitive). **Additionally
blocked:** the `FILE_ATTRIBUTE_CASE_SENSITIVE_DIR` bit position is unpinned and
needs a byte-diff against a real WSL/Docker volume to determine. Blocks
WSL/Docker case-sensitive-directory scenarios.

---

## How to close an outstanding gap safely

1. Drive the Windows VM per the `windows-test-skill` skill (the chkdsk oracle).
2. Implement against the matrix, not blind — every on-disk change must pass the
   relevant scenarios.
3. Verify the round-trip with the upstream `ntfs` parser in a self-generated
   test, then re-run the matrix and seal `matrix-results.json`.
4. Move the entry from **Outstanding** to **Fixed** with the commit/PR.
