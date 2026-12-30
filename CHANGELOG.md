# Changelog

Changes not yet released are fragments in [`changelog.d/`](changelog.d/), one per
pull request; a release gathers them into a section here.

## [Unreleased]

## [0.14.0] — 2026-12-30

### Added

- **An explicit UID/GID-to-SID mapping builds an access token.** `SidMapping` and `token_for` map the file's `$LXUID` to the token user and its `$LXGID` plus every supplementary GID to enabled group SIDs, adding Everyone, so deny ACEs on supplementary groups apply and an unmapped ID is refused rather than bypassing the descriptor's policy.

- **A configured named-stream write enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::write_named_stream_with` requires the caller's mapped owner, group or other class to hold the write bit in `$LXMOD` as well as the native DACL's `FILE_WRITE_DATA` right, refusing a refused class and leaving the stream unchanged. Without both fields the default `write_named_stream` path is unchanged.

- **A configured delete enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::unlink_with`, `remove_with` and `rmdir_with` require the caller's token to satisfy the entry's native DACL for `DELETE` and the caller's mapped owner, group or other class to hold write and execute on the parent directory's explicit `$LXMOD`, refusing a refused class and leaving the entry in place. Without both fields the default `unlink`, `remove` and `rmdir` paths are unchanged.

- **A configured write or truncate enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::write_file_contents_with` and `truncate_with` require the caller's mapped owner, group or other class to hold the write bit in `$LXMOD` as well as the native DACL's `FILE_WRITE_DATA` right, refusing a refused class or an explicit mode whose `$LXUID`/`$LXGID` cannot map and leaving the file unchanged. Without both fields the default `write_file_contents` and `truncate` paths are unchanged.

- **A configured UID/GID-to-SID mapping derives the stat mode's owner and group classes, and a supplied token enforces the DACL per caller.** `posix_mode::AccessConfig` carries an optional `SidMapping` and `Token`, `facade::Filesystem::stat_with` and `read_file_with` apply them, and `read::read_stat_with` is the underlying stat entry point. A token must be granted `FILE_READ_ATTRIBUTES` for stat or `FILE_READ_DATA` for a read, and a missing, malformed or unsupported descriptor refuses access. With no configuration the default remains the descriptor-SID mode from #1691 and no caller enforcement.

- **A configured create enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::create_file_with` and `mkdir_with` require the caller's token to satisfy the parent directory's native DACL for `FILE_ADD_FILE` or `FILE_ADD_SUBDIRECTORY` and the caller's mapped owner, group or other class to hold write and execute on the parent directory's explicit `$LXMOD`, refusing a refused class and leaving the parent unchanged. Without both fields the default `create_file` and `mkdir` paths are unchanged.

- Open a borrowed NTFS image with `NtfsVolume::open_slice`, or pass a
  `block_io::SliceDevice` to a low-level reader. Neither needs a temporary
  file or a copy of the image (#1687).

### Changed

- **`facade::Error` keeps the underlying `error::Kind`** (#1695). Its message stays in the public tuple's first field, and `Error::kind()` reports whether a failure is a refusal, a missing path, or another kind.

### Fixed

- **A configured caller read enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::read_file_with` requires the caller's mapped owner, group or other class to hold the read bit in `$LXMOD` before the DACL decision allows the read, refusing a class whose mode bits are absent and a file whose `$LXUID` or `$LXGID` cannot map. Without both fields the default path is unchanged.

- **A journal append no longer overwrites records a restart still needs.**
  `logfile_write` reserves room for a change and its rollback before it
  writes, and refuses a full log, leaving it as it was. It used to run over
  the oldest live records of a log that had wrapped and report success.

- **Hostile metadata lengths no longer drive unbounded allocations.** `$UpCase` is read as its fixed 128 KiB window, full-value and compressed attribute reads validate declared lengths against the volume, device and a 256 MiB cap, and buffers allocate fallibly so oversized claims return an error instead of aborting.

- **`stat` derives its POSIX mode from the stored security descriptor and `$LXMOD`.** The C ABI stat, the facade and the CLI no longer hard-code 0644/0755: they evaluate the file's `$SECURITY_DESCRIPTOR` or `$Secure:$SDS` entry (through `$SII`) for the owner, group and Everyone classes, fold `FILE_ATTRIBUTE_READONLY` into the write bits, and fail closed when the descriptor is missing or unsupported.

- A named-stream delete whose owner's quota entry is missing or undercharged is refused before the stream or file record changes.

### Thanks

- Thank you to @manysuq for contributing the borrowed-slice device and
  `open_slice`, carried here from #1687.

### Breaking

The next release is **0.14.0**, not 0.13.1: `read::Stat` has a new public field,
and `chore check:semver` refuses the change otherwise.

- **`read::Stat` has a new public field, `mode`** (#1691). An exhaustive struct
  literal no longer compiles. It carries the POSIX mode derived from `$LXMOD` or
  the file's security descriptor DACL.

## [0.13.0] — 2026-12-22

### Added

- Releases carry the command-line tools for Windows, as `windows-x86_64` and `windows-arm64` zips.

### Changed

- **The C ABI is behind an `ffi` feature, off by default** (#641).
  `src/capi.rs` and rust-fs-core's `ffi` module beneath it compile only
  with `features = ["ffi"]`, so a Rust crate depending on this one no
  longer links a second copy of core's `fs_core_*` symbols. A consumer of
  the C ABI (the static library and `include/fs_ntfs.h`) must now ask for
  `ffi`; `chore staticlib` does. The crate adopts rust-fs-core 0.7.1, and
  `scripts/check-ffi-symbols.sh` checks the built archive against the
  headers.
- **The lockfiles adopt serde 1.0.230**, replacing the yanked 1.0.229.
- **The fuzz manifest, fuzz lockfile and third-party notices follow rust-fs-core 0.7.1 and serde 1.0.230**, so every fuzz target builds and `THIRD-PARTY-LICENSES.md` is current.

### Fixed

- **On Windows `fsck.ntfs` recognises a hard link to the volume as the volume
  itself** (#1668). `--plan` and `--to` compared canonical paths, which two
  hard links to one file do not share, so the refusal said only that the file
  already exists.

## [0.12.0] — 2026-12-18

### Added

- **A directory moves into another directory with its children.** `write::move_to` keeps the directory's record, adds its new name in the parent before dropping the old one, and refuses a move into itself or below itself without changing the volume.

## [0.11.0] — 2026-12-17

### Added

- **A salvage plan can carry the file's name and times.** `NtfsAdapter::plan_metadata` returns the candidate's name and the base record's created, modified and accessed FILETIMEs, in decimal, for `Plan::metadata`. Times are left absent when zero, and when the record cannot be read, does not validate or has another sequence number than the candidate's (#1390).
- **`FILE` records and `INDX` blocks can be carved from a volume with no `$MFT` map to trust.** `PrimitiveAPI::carve_file_records` looks for the signatures wherever a record or index block could start, in bounded calls that say where to go on, and reports unreadable byte ranges. Each candidate keeps its damage and says whether it lies in `$MFTMirr`'s slots. `reconstruct_relationships` reports competing slots, extension records and the state of their base, names and index entries with the state of the record and parent they refer to (stale sequence, not in use, missing, ambiguous), cross-linked clusters, runs past the volume, and disagreements with a given `$Bitmap`. The result is never marked complete (#1393).
- **The layers salvage adapter carves records outside the live `$MFT`.**
  `NtfsAdapter::find_candidates` finds a file record wherever its signature
  starts on a 512-byte boundary of the scanned range: one the live `$MFT`
  maps keeps its number, and one found anywhere else, such as an orphaned
  copy in free space or a record a damaged `$MFT` no longer reaches, is
  marked `carved` and numbered by its own header. When neither `$MFT` nor
  `$MFTMirr` gives a map, every record is carved instead of the scan
  finding nothing.
- **Named streams are salvage candidates.** Each alternate data stream is a
  candidate of its own, named `file:stream`, located at the attribute
  holding its first extent, in the base record or in an extension record
  the `$ATTRIBUTE_LIST` names; its walk joins every extension, and a torn
  extension record makes it `Broken`. A candidate's detail names its
  stream, its base record's offset and its extension records.
- `NtfsVolume::streams` lists a file's `$DATA` streams with their sizes, and
  `NtfsVolume::read_stream_at` reads one, following the `$ATTRIBUTE_LIST`.

- `chore prove` runs every task the Linux CI jobs run (formatting, both clippy targets, the `$LogFile` decoder, the shell and PowerShell script tests, the unit, fixture-free, operation-sequence, readonly, Python ABI, interrupted-bootstrap, full-suite, integration, ASan, kernel and CLI tiers, the Darwin cross-build and semver) one after another, keeps going after a failure, and ends with a verdict naming each task and its log. A script test fails when a Linux CI command has no task in `prove`.

- **Changing the EAs of a file whose `$EA` is split keeps its extents
  true (#1058, part of #805).** A non-resident `$EA` whose run list was
  split into extents across records could not be changed: the driver
  refused an attribute split across records. The `$EA` is now rewritten
  whole, as a split named stream is: every old extent's clusters are
  freed, the extents no longer needed go with their list entries,
  extension records left empty are freed, and the new `$EA` is split again
  when its run list needs it. The 64 KiB cap on a file's EAs is unchanged.

- **A `$LogFile` holding `UpdateRecordDataAllocation` redo is replayed**
  (#137). Once a volume's file owners outnumber what `$Quota`'s `$Q` index
  root holds, their entries move into index blocks, and NTFS logs each
  charge to them as this operation. `fsck` and every read-write mount that
  replays refused any log holding one. They now overwrite the entry's data
  and leave the block's LSN where it was, as Windows does. A volume Windows
  left mid-write with 48 owners, new in `test-disks/`, replays to what
  Windows' own restart produced from it.
- **The `$LogFile` capture's `mix: views` gives every file one of 48
  owners**, so `$Q` outgrows its root and captures hold
  `UpdateRecordDataAllocation` (#137).

- A directory grows past 64 index blocks: its resident `$Bitmap:$I30` lengthens while the MFT record has room (#1398).

- A malformed security descriptor names the damaged part: `security_descriptor::DecodeError` carries `component` and `ace_index`, and `fs_ntfs_sd_error_t` carries `component` (`FS_NTFS_SD_IN_*`) and `ace_index` (#1399).

- C ABI `fs_ntfs_sd_parse` and `fs_ntfs_sd_ace` decode a caller-held self-relative security descriptor into offsets over the same buffer, with ACL states, ACEs in stored order and a located error for malformed input (#1399).
- `security_descriptor::Ace::fields` decodes basic, object, audit and callback ACE layouts and keeps callback application data as raw bytes (#1399).

- **`fs.ntfs export --recursive` copies a directory tree out of the
  image.** It goes through the shared bounded tree transfer: each file is
  read a chunk at a time (a compressed one, one compression unit at a time),
  published only when complete, and reported. `--max-depth` bounds the walk,
  reparse points are reported and never followed, and an encrypted file is
  refused by name while its siblings continue.
- **`fs.ntfs export --verify`** reads each staged file back and checks its
  length and SHA-256 before publishing it.
- **`fs.ntfs import --recursive` imports a local directory tree.**
  Directories merge, and each file is staged, synced and renamed like a
  single import. A refused or failed item, such as a name Windows cannot
  hold or an existing name spelled differently, leaves its siblings
  imported and nothing of its own. `--preserve=times` sets each file's
  times. `--recursive` with `--verify` or stdin is refused by name.

- **`fs.ntfs import --preserve=times` keeps the source's times.** The
  modification and access times are written into the staged file before it
  is renamed, so PATH appears with them. `--preserve=links`, `sparse` and
  `xattrs` are refused with exit 3, by name, before the image is written;
  `--preserve=times` with stdin is a usage error. `fs.ntfs export` accepts
  `--preserve` too, and refuses every value with exit 3, since it keeps no
  metadata yet.

- `fs.ntfs write --atomic` exits 3 without reading stdin or changing the image. The driver cannot replace a file in one step because it does not log its own changes in `$LogFile`. Plain `write` still overwrites in place.

- The read-only NTFS checker reports directory entries missing a matching `$FILE_NAME` and file names missing from their parent directory index, including hard links stored in extension records. (#1506)

- **A resident metadata change can be recorded in `$LogFile` as NTFS
  records it (part of #581).** `logfile_write::append_resident_update`
  appends an `UpdateResidentValue` record, holding the new bytes and the
  old, and the `ForgetTransaction` that ends its transaction, after the
  last record of an LFS 2.x log, in memory, and returns the LSN the changed
  MFT record must carry. Both records are encoded exactly as Windows
  encodes them. The write path does not use it yet, and it refuses an LFS
  1.x log, a log marked clean, a log in which `$MFT`'s `$DATA` is not open,
  a record that crosses a log page and a log that would wrap.

- **A file moves into another directory (part of #600).** `write::move_to`
  and `fs.ntfs mv` move a regular file into another directory, under its
  own name or a new one, into and out of directories whose index lives in
  INDX blocks, and one name of a hard-linked file while its other names
  stay. The new name is added before the old one goes, so a move cut short
  leaves the file with both names and a link count of two, never with no
  name. A directory, and a file with a separate DOS 8.3 name, are still
  refused before anything is written.

- **A read-only Python ctypes client reads volume information through the
  C ABI** (#604). `python/fs_ntfs_volume_info.py` loads a shared library from
  an explicit absolute path, declares the argument and return types of
  `fs_ntfs_mount`, `fs_ntfs_umount`, `fs_ntfs_get_volume_info_v2`,
  `fs_ntfs_last_errno` and `fs_ntfs_last_error`, and mirrors
  `fs_ntfs_volume_info_v2_t`. A volume is a context manager whose `close()`
  is idempotent; use after close, an embedded NUL in the image path and C
  ABI failures each raise a named error. `cargo rustc --release --lib
  --crate-type cdylib` builds the shared library without changing the
  crate's declared staticlib and rlib outputs. CI compiles a C probe that
  reports the compiler's own `offsetof` and `sizeof` and the values a C
  caller reads, and requires the Python client to agree with both on a
  Windows-recovered fixture.
- **The Python client lists directories read-only through the C ABI**
  (#604). `Volume.open_dir` returns a context-managed iterator over
  `fs_ntfs_dir_open`, `fs_ntfs_dir_next`, `fs_ntfs_dir_skipped` and
  `fs_ntfs_dir_close` that copies each borrowed `fs_ntfs_dirent_t` before
  the next call, bounds `name_len` by the name buffer, refuses an embedded
  NUL, raises on a non-zero errno, and refuses use after close; closing a
  volume closes its open iterators first. `Volume.list_dir` raises
  `IncompleteListingError` when the library reports skipped index entries
  rather than returning a partial listing as complete. CI compiles an
  independent C caller and requires the Python names, types and record
  numbers to match it on the same fixture. A Windows producer now captures
  controlled ASCII, Unicode and empty directory listings, unchanged native
  file IDs and native FILE records on that same image. The consumer checks
  both Python and C against the image-hash and exact-head-bound record,
  validates the full-reference-to-ordinal bridge against Windows bytes,
  and requires zero skipped tests and index entries. Exact-head native
  and full-suite green evidence remains outstanding.

- `fs.ntfs acl show` decodes ACCESS_ALLOWED and ACCESS_DENIED ACEs: the numeric `mask`, its documented rights by exact Windows constant name, the `unknown_mask` bits no name covers, and the trustee `sid`. Every other ACE type reports those fields as null and keeps its raw bytes; no effective access is computed.

- `fs.ntfs acl show PATH` reports a file's persisted security descriptor as JSON: owner and group SIDs, raw control bits, and each ACL with an explicit absent, null, empty or present state and its ACEs in on-disk order with raw type, flags and bytes, unknown ACE types included. It is read-only and evaluates no access.

- `fs.ntfs TARGET acl catalog [--id ID] [--jsonl]` lists every copy in
  `$Secure:$SDS` in stream order, read-only. Each copy is reported with:
  - its physical offset and the logical offset its header claims;
  - its security id, size, and stored and computed hash, with whether each
    verifies;
  - for a primary, whether its mirror 256 KiB on is the same, different or
    missing;
  - its descriptor, decoded as `acl show` decodes one.

  `--id` keeps one security id's copies, and `--jsonl` prints one compact
  object a line. A malformed entry ends the walk: the copies before it are
  printed, and the command exits 1 naming its offset (#606).

- A bounded, allocation-free Rust view decodes self-relative security descriptor headers and optional owner/group SIDs, retaining every control bit, the full 48-bit SID authority and the original bytes. ACL and ACE lengths are validated against their declared bounds, with ordered ACE types, flags and raw payloads preserved. ACE semantics and authorization remain outside this API.

- `fs_ntfs_read_security_descriptor(image, path, out_buf, out_buf_len,
  out_len)` reads a file's stored security descriptor through the C ABI.
  It is the file's own `$SECURITY_DESCRIPTOR`, else the `$Secure:$SDS` copy
  its security id names: a verified primary, else its verified mirror,
  never an unverified copy. It follows `fs_ntfs_read_reparse_point`'s size
  query: 1 copied, 2 the buffer is too small and nothing is written, -1 an
  error. `sds::file_descriptor` and `sds::file_descriptor_io` are the
  Rust side, and `fs.ntfs acl show` now reads through them (#606).

- `sds::catalog` walks a `$Secure:$SDS` stream copy by copy, allocating
  nothing. Each copy is reported with:
  - its physical and logical offset, security id and unpadded size;
  - its stored and computed hash, and whether it is a primary or a mirror.

  The walk follows the 256 KiB primary and mirror regions. After a region's
  last entry the rest must be zero padding. A truncated entry, a size below
  the header, an entry crossing its region and bytes that are not padding
  are each a located error that ends the walk. `sds::find_descriptor`
  returns a verified primary, else its verified mirror, and refuses when
  neither verifies; `sds::mirror_state` compares a primary with its
  mirror (#606).

- `logfile_replay::walk_records` walks `$LogFile` records in LSN order,
  read-only. By default it starts where replay's analysis does, at the
  in-use client's checkpoint start; otherwise from a given LSN. Each
  record comes with its header view, its byte offset and the next LSN, read
  through replay's own page model. The walk is bounded by a record count
  and a per-record byte budget. A record that cannot be read ends it with
  the reason named and everything before it kept; an LFS 1.x log is
  refused as lookup refuses it (#607).

- A bounded internal scanner reports complete directory-index allocation slack entries with their offsets, names, and unverified references.

- **`mft_inventory::inventory_batch_io` lists in-use MFT records in bounded,
  resumable batches (#609).** Each call examines at most the requested
  number of slots, unused ones included, returns each record's full file
  reference with its sequence number, and returns the first slot it did not
  read as an explicit cursor. A zero bound, a cursor past the table, a
  `$MFT` length that is not a whole number of records, and a table larger
  than a 48-bit reference can name are refused. Nothing is written.
- **`mft_inventory::inventory_batch_cancellable_io` stops a batch when its
  caller cancels (#609).** It asks before the first metadata read and before
  each record read, and reports `InventoryOutcome::Interrupted` with the
  first unread slot and any records already read, so an interrupted batch
  cannot be mistaken for a finished table and resumes with nothing lost or
  repeated.

- **`fs.ntfs <target> inventory --max-slots N [--cursor SLOT]` prints one
  bounded, read-only MFT batch as JSON Lines (#609).** Each in-use record is
  a `record` line with its sequence number and its file and base-record
  references as decimal strings, so 64-bit values survive any JSON reader;
  each record that failed its fixup check is a `damaged` line; a final
  `batch` line reports slots examined, unused slots, `finished`, and the
  `next_cursor` that resumes the table. The bound counts unused slots, and
  successive batches are not an atomic view of a changing volume.
- **Ctrl-C or SIGTERM interrupts an inventory batch cleanly (#609).** The
  batch stops before its next record read, prints the records already read,
  and ends with a `batch` line carrying `"interrupted": true`,
  `"finished": false` and the first unread slot as `next_cursor`, so
  resuming from it neither loses nor repeats a record.

- A saved change-journal cursor is admitted against `USN_JOURNAL_DATA_V0` with its full 64-bit journal identity, and a reset journal, purged records, a cursor past `NextUsn` and contradictory journal bounds each report their own state instead of an empty batch (#609).

- **An image's change journal reads offline (#609).** `usn_image::journal_state_io`
  reports whether a volume has a change journal -- absent, being deleted, or
  active -- and an active journal's ID, `FirstUsn`, `NextUsn`,
  `LowestValidUsn`, maximum size and allocation delta from `$UsnJrnl:$Max`
  and `$J`, with no Windows API. `usn_image::read_records_io` reads a bounded
  batch of `USN_RECORD_V2` records from a saved cursor and returns the
  cursor of the first record it did not read; a cursor the journal can no
  longer answer is refused with the reason, never answered with an empty
  batch.

- **`usn::decode_usn_record_v2` decodes one change-journal record from
  Microsoft's documented `USN_RECORD_V2` layout (#609).** It keeps the full
  64-bit file and parent references, all 32 reason bits and the UTF-16 name,
  reads nothing past `RecordLength` or the buffer, and refuses a version
  other than 2.0, a truncated buffer, a record shorter than its header and a
  name outside the record. `usn::decode_usn_records_v2` decodes consecutive
  records up to a caller's bound and returns where it stopped. The Windows CI
  job captures real records with `FSCTL_READ_USN_JOURNAL` and checks the
  decoded file reference against `fsutil file queryfileid`.

- **An EA set too large for a resident `$EA` is stored non-resident, as
  Windows stores it (#661, part of #480).** A 2000-byte EA on 1 KiB records
  was refused, although a file's EAs may total 64 KiB. `$EA` now goes into
  clusters when no record holds it resident, through the file's
  `$ATTRIBUTE_LIST` where it has one, and stays there as the set is
  rewritten; removing every EA gives the clusters back. A set over 64 KiB
  is still refused, with nothing written.

- **Unlinking one of several names of a file that has an `$ATTRIBUTE_LIST`
  takes the name out through the list (#778, part of #662).** It was refused
  with "unlink a hard link: the record carries an $ATTRIBUTE_LIST". The
  `$FILE_NAME` is now found in whichever record holds it, base or extension,
  as Windows lays them out, and removed with its list entry; an extension
  record it leaves empty is freed, and the base record counts one link fewer.

- **A hard link whose `$FILE_NAME` the base record cannot hold is added
  through the file's `$ATTRIBUTE_LIST` (#779, part of #662).** `link` used to
  put the new name in the base record alone, so it was refused once that
  record was full or carried a list. The name now goes wherever the list
  puts it, base or extension record, as Windows lays names out, with its
  list entry; a file with no list whose base record is full is given one.

- **A whole rewrite of the unnamed `$DATA` of a file that has an
  `$ATTRIBUTE_LIST` goes through the list (#788, part of #663).** A file
  Windows made with its unnamed `$DATA` in an extension record was refused
  with "unnamed $DATA attribute not found", and the stream of a listed file
  was only ever written in the base record. `write_file_contents` now writes
  it where the list keeps it, resident while it fits a record and otherwise
  in new clusters, moving it only when its record cannot hold it; a base
  record too full for even the stream's non-resident form gains a list.

- **A partial write to the unnamed `$DATA` of a file that has an
  `$ATTRIBUTE_LIST` goes through the list (#789, part of #663).**
  `write_at` on a file Windows made with its unnamed `$DATA` in an
  extension record was refused with "unnamed $DATA attribute not found",
  and on any listed file it edited the base record alone. It now reads the
  stream through the list and writes it where the list keeps it, into the
  middle or past the end, resident or in clusters, moving it only when its
  record cannot hold it.

- **A truncate of the unnamed `$DATA` of a file that has an
  `$ATTRIBUTE_LIST` goes through the list (#790, part of #663).**
  `truncate` on a file Windows made with its unnamed `$DATA` in an
  extension record was refused with "unnamed $DATA attribute not found",
  and on any listed file it resized the stream in the base record alone.
  It now reads the stream through the list, cuts it short or extends it
  with zeros, and writes it where the list keeps it, resident or in
  clusters, freeing the clusters past the new end once nothing names them.

- **A write through a file's `$ATTRIBUTE_LIST` takes several runs when no
  free run holds the stream (#798, part of #664).** The unnamed `$DATA`
  and the named streams of a listed file went into clusters as one run, so
  on fragmented free space, where every free run was shorter than the
  stream, the write was refused with "no contiguous free run" however much
  space the volume had. As Windows does, the stream is now placed in as
  many runs as it takes, while its mapping pairs still fit one MFT record.

- **A run list too long for one MFT record is split into extents named in
  the `$ATTRIBUTE_LIST` (#799, part of #664).** A stream written through a
  file's `$ATTRIBUTE_LIST` onto fragmented free space takes a run per hole,
  and once its mapping pairs outgrew one MFT record the write was refused.
  As Windows does, the run list is now split into extents with ascending
  starting VCNs, each in an extension record with its own lowest and
  highest VCN and its own list entry, the first carrying the stream's
  sizes.

- **Growing, partly writing and truncating a split unnamed `$DATA` keep its
  extents true (#800, part of #664).** A stream whose run list was split
  into extents across records could not be rewritten, written at an offset
  or truncated: the driver refused an attribute split across records. The
  stream is now rewritten whole: every old extent's clusters are freed,
  the extents no longer needed go with their list entries, extension
  records left empty are freed, and the new stream is split again when its
  run list needs it.

- **Rewriting a split named stream keeps its extents true (#805, part of
  #664).** A named stream whose run list was split into extents across
  records could not be rewritten: the driver refused an attribute split
  across records. The stream is now rewritten whole, as a split unnamed
  `$DATA` is: every old extent's clusters are freed, the extents no longer
  needed go with their list entries, extension records left empty are
  freed, and the new stream is split again when its run list needs it.

- **A reparse point set on a file that has an `$ATTRIBUTE_LIST`, or whose base
  record has no room for it, goes through the list (#808, part of #665).** It
  was refused with "the record carries an $ATTRIBUTE_LIST" or "exceeds record
  capacity". The `$REPARSE_POINT` now stays where it is while its record holds
  it and goes to an extension record, with its list entry, when it does not;
  removing it takes the entry out. The reparse bit in `$STANDARD_INFORMATION`
  and the `$Extend\$Reparse:$R` entry follow as before.

- **An object id set on a file that has an `$ATTRIBUTE_LIST`, or whose base
  record has no room for it, goes through the list (#809, part of #665).** It
  was refused with "the record carries an $ATTRIBUTE_LIST" or "exceeds record
  capacity". The `$OBJECT_ID` now stays where it is while its record holds it
  and goes to an extension record, with its list entry, when it does not;
  removing it takes the entry out. The `$Extend\$ObjId:$O` entry follows as
  before.

- **`fsck.ntfs --apply PLAN --in-place --resume --journal FILE` resumes a stopped in-place repair (#963).** FILE is the journal the stopped apply left: units it marks applied are skipped, the open unit is redone and the rest are applied, through the library's `resume_in_place`, which checks the journal against the plan and the volume before writing. `--resume` naming a journal that does not exist, or the volume itself, exits with the usage status and writes nothing. Without `--resume` an existing journal is still refused.

- **`fsck.ntfs --apply PLAN --in-place --journal FILE` reports progress and stops on SIGINT at a unit boundary (#964).** While it applies, and while `--resume` continues, each unit marked applied prints a `progress: U of N units, B of T bytes` line on stderr. A SIGINT is seen before the next unit begins, so the unit in hand is finished first; the apply then names the units applied and exits with fsck(8)'s operational status (8), leaving a journal that `--resume` finishes.

- **`fsck.ntfs --apply PLAN --in-place --journal FILE` also stops at a unit boundary on SIGTERM (#967).** SIGTERM, what a service manager, a shutdown or `timeout` sends, is handled as SIGINT is: the apply, or a `--resume`, finishes the unit in hand, names the units applied and exits with fsck(8)'s operational status (8), leaving a journal that `--resume` finishes.

- **A security descriptor taken apart rebuilds byte for byte (part of #1586, ACCESS-01).** `security_descriptor::DescriptorParts` holds the header and raw control, owner and group SIDs, each ACL's header, padding and ACEs in stored order, and each ACE's decoded fields or exact opaque payload. `encode` preserves stored order, shared offsets, gaps and the single tail beyond every stored component. Absent, null and empty ACLs stay distinct. Components that overlap at different offsets rebuild in canonical order. Windows reads the same SDDL from twelve rebuilt descriptors and reads an edited mask as the edit. The Windows oracle also checks that the bytes beyond the native descriptor length survive as one tail.

- **A named stream that its file's base record cannot hold goes to an
  extension record named in an `$ATTRIBUTE_LIST`, as Windows does (#480).**
  A third or fourth stream on a full 1 KiB record was refused with "no room
  for new attribute". The file is now given a list naming every attribute,
  its named streams move to extension records, and the list goes to
  clusters once the base record cannot hold it. The named streams of a
  file that already has a list, whichever implementation made it, are
  written, rewritten and deleted through it, and an extension record left
  empty is freed. Any other attribute added to or removed from
  such a file is still refused, and so is a stream that a directory's
  record cannot hold.
- **`rust-ntfs stream` writes or deletes one of a file's named streams.**

- **An EA that its file's base record cannot hold, or one written to a file
  that has an `$ATTRIBUTE_LIST`, goes through the list, as Windows does
  (#660, part of #480).** An EA on a full 1 KiB record was refused with
  "exceeds record capacity", and any EA on a file with a list was refused
  outright. The file is now given a list when it has none, and `$EA` and
  `$EA_INFORMATION` are written, rewritten and removed wherever the list
  puts them; listing a file's EAs follows the list. An EA set too large for
  any record is still refused, and so are the EAs of a directory whose
  record cannot hold them.
- **`rust-ntfs ea` sets or removes one of a file's extended attributes.**

- **An EA a directory's base record cannot hold goes through an
  `$ATTRIBUTE_LIST` (#814, part of #666).** It was refused with "exceeds
  record capacity", and a directory that already had a list refused it with
  "is a directory, whose attributes this driver does not move between
  records". A directory now takes the list as a file does: `$EA` and
  `$EA_INFORMATION` go to an extension record, its `$INDEX_ROOT` and
  `$FILE_NAME` stay in the base record, and names added and removed
  afterwards leave the list true. Removing such a directory frees its
  extension records and the clusters they map with its base record.

- Removing names from a directory with an `$ATTRIBUTE_LIST` keeps index attributes and their list entries true, including an extension-hosted bitmap, and returns index storage when the remaining names fit in `$INDEX_ROOT` (#817).

- A directory with an `$ATTRIBUTE_LIST` can outgrow its resident index
  (#816, part of #666). Root growth moves named streams and EAs out first;
  promotion places `$INDEX_ALLOCATION` and `$BITMAP` through the list,
  in the base record while they fit and in extension records otherwise.
  Independent directory enumeration and fsck cover resident and nonresident
  lists, extension placement, and subsequent INDX splits. The Windows
  directory-stream scenario now grows the index before chkdsk grades it.

- **A reparse point on a directory goes through its `$ATTRIBUTE_LIST`
  (#1212).** Setting or removing one on a directory that already has a
  list, or setting one too large for the directory's base record, now
  takes the list path a file takes, with the directory's index left in its
  base record. Both were refused before.

- **Named streams on a full directory record use its `$ATTRIBUTE_LIST`
  (#815, part of #666).** Streams spill into extension records while the
  directory's index stays in its base record. The directory support added
  for EAs also enables this path; regression checks now require every
  stream to read back through the independent `ntfs` crate and the
  directory's entries to remain intact.

- **Cluster allocation rebuilt from the file records.** `PrimitiveAPI::derive_allocation(map, cluster_count)` walks every record an `MftMap` covers, skipping those `$MFT`'s own `$BITMAP` marks free, and claims every cluster of every non-resident attribute of every in-use record, base and extension, the metafiles and `$BadClus:$Bad` included, as chkdsk rebuilds `$Bitmap`. `DerivedAllocation` gives the claimed cluster ranges, the records that could not be read (count and ranges), records read only in part, runs past the volume, and whether the result is complete. A map from `read_mft_map_from_mirror` walks a volume whose record 0 is lost (#1388).

- **Change journal and `$LogFile` evidence from a read-only device.** `evidence::usn_journal_state`, `read_usn_records`, `logfile_state`, `read_logfile` and `walk_logfile` take an `fs_core::BlockRead`, which has no write, where the existing entry points needed a `BlockIo`. `evidence::replay_logfile_in_memory` runs the same Windows-compatible replay `fsck` writes, with every write held in memory, and returns a `ReplayedVolume`: a `BlockRead` showing the volume as the replay leaves it, which `Volume::open` reads like the recovered volume, with the report and the byte ranges the replay changed. The device is never written (#1318, #1307).

- **Salvage reads follow a record's `$ATTRIBUTE_LIST` and decode LZNT1.** `PrimitiveAPI::read_mft_map` reads where the file records are from `$MFT`'s own record (following its attribute list when it has one), and `MftMap::contiguous` states the hypothesis when that record is lost. `read_mapped_record` reads a record by number, `resolve_salvage_record` returns every attribute a base record's list names from whichever extension record holds it, with `streams()`, `stream(name)` and `file_names()` across all of them, and `read_resolved_stream_at` reads a joined stream, decoding LZNT1 units. An extension record that is missing, torn, free, or names another base record leaves the streams it held a part of incomplete, and an incomplete stream is refused naming why, never read short; an undecodable compression unit is an error, never zeros; encrypted streams are refused (#1379).

- **NTFS through rust-fs-core's three API layers.** `fs_ntfs::layers::NtfsVolume` implements rust-fs-core 0.5's `VolumeAPI` and `OpenVolume` (the boot sector, its backup, geometry, health from the dirty flag and `$LogFile`, and a salvage open from the backup boot sector when the primary is gone), `PrimitiveAPI` with the on-disk structures (boot sectors, `$MFT`, `$MFTMirr`, `$LogFile`, `$Bitmap`, the root) and `NtfsAdapter` as its `SalvageAdapter`, and `FileAPI` by record and sequence number. The adapter's candidates are file records, live and deleted; a walk places each run at its file offset, with uninitialized bytes flagged, LZNT1 units as encoded extents and resident values in the record as stored; the tree's parent claims are every hard-link name. `NtfsAdapter::from_source` builds the adapter from whichever boot sector validates (#1385).

- **Volumes on 4096-byte sectors with 1024-byte file records are read.** Windows formats a disk presenting 4096-byte sectors this way by default and keeps one update sequence word per 512 bytes of each record and index block. The boot sector is no longer refused for a record smaller than its sector, and the fixup reader takes the stride from each record's own array, the sector or 512 bytes, so every stride's tail is still checked. `PrimitiveAPI` inspects such records too (#1384).

- Directory-index slack candidates retain both device and index-stream byte offsets, including candidates read from fragmented allocation blocks (#1224).

- `fs.ntfs TARGET export PATH DEST [--replace]` copies an uncompressed regular
  file through core's shared bounded transfer, with SHA-256 reporting, stdout,
  existing-name refusal and complete-file publication (#832). Directories,
  reparse points and transformed streams are refused; recursive export is
  tracked separately in #833.

- `fs.ntfs export` copies an LZNT1-compressed file, decompressing one
  compression unit at a time so memory stays bounded by one unit plus the
  transfer's chunk; ranged reads of a compressed stream no longer
  decompress the whole stream (#835). Encrypted (EFS) streams stay refused.

- **`mkfs.ntfs --dry-run` reports the format plan.** The JSON report carries a `plan` object: bytes per sector, sectors per cluster, cluster, record and index block sizes, total sectors and clusters, where `$MFT`, `$MFTMirr` and `$LogFile` go, and the label and serial. A format reports the plan it applied, the same one a dry run with the same flags reports. Library users get it from `fs_ntfs::mkfs::plan_format`, and `format_with_plan` writes exactly the plan given.

- **The checker reports an `$ATTRIBUTE_LIST` entry naming a record that is
  not the file's extension.** `fsck::check_io` now reads every base
  record's list and reports a `BadAttributeList` (`bad_attribute_list` in
  `fs.ntfs fsck --json`) for an entry naming a record `$MFT`'s bitmap marks
  free, whose header is not in use, whose sequence number is not the
  entry's, or whose base reference names another file (#820).

- `fsck::check_io` reports an `$ATTRIBUTE_LIST` that lists itself, naming
  the base file record and entry offset even when the entry identifies the
  list attribute correctly. Checking remains read-only (#1040, part of #823).

- `fsck::check_io` reports each `$ATTRIBUTE_LIST` entry whose named record holds no attribute matching its type, exact name, lowest VCN and instance, naming the base record, entry offset, target record and expected attribute identity, without writing to the volume (#821, part of #667).

- `fsck::check_io` reports descending attribute type codes in an
  `$ATTRIBUTE_LIST`, naming the base file record, offending entry offset,
  and both type codes. Checking remains read-only (#1043, part of #1041).

- **`fsck.ntfs --dry-run --plan FILE` saves the repair plan to an external file (#906).** The dry run's plan is written through `repair_plan::save_plan` to FILE, bound to the volume's size and serial number, for `--apply` to load; the volume is opened read-only and the exit status is `-n`'s. FILE naming the volume itself (by path, or the same device and inode), FILE naming a file that exists, and `--plan` without `--dry-run` are each refused with a message naming the reason, before the volume is opened and with nothing written. A plan the repair refuses saves no file and exits 8.

- **The checker reports a hard-link count its file's names do not make
  (#583).** `fsck::check_io` and `fsck.ntfs` now compare each base
  record's hard-link count with the `$FILE_NAME` attributes it holds,
  every one but a DOS short name, and report a `LinkCountDrift`
  (`link_count_drift` in the JSON report) when they differ. A file with
  an `$ATTRIBUTE_LIST`, whose names may sit in extension records, is not
  compared yet.

- **The checker reports a file whose quota charge drifted.** On a volume
  tracking quotas, `check_io` (and `fs.ntfs fsck`) compares each charged
  file's own charge in `$STANDARD_INFORMATION` with what its allocation
  costs (its MFT record plus each non-resident `$DATA` stream's allocated
  size), and reports every file that differs as `QuotaChargeDrift`
  (`quota_charge_drift` in the CLI's JSON), naming the record and both
  numbers. Directories, files with an `$ATTRIBUTE_LIST`, and sparse or
  compressed streams are not compared yet.

- **The checker reports quota accounting drift.** On a volume tracking
  quotas, `check_io` (and `fs.ntfs fsck`) sums what each owner's files are
  charged in their `$STANDARD_INFORMATION` and compares it with the owner's
  usage in `$Extend\$Quota:$Q`, reporting every owner whose usage differs as
  `QuotaUsageDrift` (`quota_usage_drift` in the CLI's JSON), with the owner
  id and both numbers. A volume with tracking off is not checked, and a
  `$Q` that cannot be read is reported as `QuotaUnreadable`.

- `fsck::check_io` reports every extension attribute that its base record's
`$ATTRIBUTE_LIST` does not name by record reference, type, exact UTF-16 name,
lowest VCN and instance, including extensions omitted from the list entirely.
Findings identify the base record, extension record and attribute without
writing to the volume (#822, part of #667).

- `fs.ntfs TARGET import SRC PATH [--verify]` imports one regular local file,
  or stdin, through core's shared bounded transfer into a staging name beside
  PATH and renames it to PATH only when complete (#842). An existing PATH is
  refused and `--replace` exits 3; tree import is tracked in #843. Stdin is spooled beside TARGET while it
  is read, and the spool is removed on every return.

- **`fs.ntfs ln TARGET PATH` adds a hard link, and `ln -s` makes a symbolic
  link.** A hard link gives the file at TARGET a further name in any
  directory; a symbolic link's target is the text as given, relative, from
  the volume's root or a drive path, through the library's `link` and
  `create_symlink`. A directory is given no second name, a file no more
  than the 1024 Windows allows, and a name already at PATH, compared as
  Windows compares names, is refused. Every refusal is decided on a
  read-only open, with the edit rehearsed in full, so a refused command
  leaves the image byte-identical. Windows reads every file through each of
  its names, lists them with `fsutil hardlink list`, follows each symbolic
  link to its target and finds the volume clean with `chkdsk` (#646).

- Read-only, bounded `$LogFile` record lookup by LSN reuses replay's page fixups, tail-copy selection and continuation handling. Captured Windows restart LSNs grade record identity; full-field independent decoding remains outstanding (#607, #620).
- The $LogFile comparisons read four pinned Windows checkpoint captures, so a commit gets the same verdict on every run; a daily workflow takes fresh captures and runs the same comparisons over them without gating merges (#620).

- **`fs.ntfs ls --recursive PATH` (`-R`) walks a tree within stated bounds.**
  Entries add the volume-root path and depth, in deterministic byte-sorted
  depth-first order. Symlinks and junctions are listed without following
  any reparse point, hard links retain every name, and repeated directory
  records are marked `revisited`. The default depth is 64 and entry limit
  100000; exact fits succeed, while overflow or an unreadable directory
  keeps the partial report and exits 1. Windows supplies the independent
  recursive enumeration and file identities (#644).

- **`$MFTMirr` is a salvage source.** `BootParams` gains `mft_mirror_lcn` (boot sector offset 0x38), `mft_mirror_offset()` and `mft_mirror_records()`. `PrimitiveAPI::read_mirror_record` reads one of `$MFT`'s first records from the mirror with the same fixup checks and damage reports as a `$MFT` read, and `read_mft_map_from_mirror` builds the map of where file records are from the mirror's copy of record 0, saying so in its limitations, for a volume whose own record 0 is damaged (#1386).

- **`fs.ntfs mkdir --parents PATH` (`-p`) makes every missing directory on
  the way to PATH.** A directory already at PATH, or at any step, is
  success, and the report lists only what was made:
  `{"path": ..., "created": [...]}`. Names are found as Windows finds them,
  without regard to case, and `.` and `..` are read from the text of PATH as
  Windows reads them. A file or a symbolic link on the way or at PATH, a
  name Windows cannot address and a dirty volume are refused on a read-only
  open, with the whole chain rehearsed through the library's `mkdir`, so a
  refused command makes no part of the chain and leaves the image
  byte-identical. Windows lists every directory made, spelled exactly so,
  refuses the chains a file blocks as `fs.ntfs` does, and finds the volume
  clean with `chkdsk` (#647).

- **`fs.ntfs mv SOURCE PATH` renames a name within its directory.** PATH is
  the new name itself, through the library's rename: the same length,
  longer, shorter or case only, for a file or a directory. A move to another
  directory answers `not implemented` (exit 3) rather than being attempted.
  A name already at PATH, compared as Windows compares names, is refused,
  never replaced. Every refusal is decided on a read-only open, with the
  rename rehearsed in full, so a refused command leaves the image
  byte-identical. Windows reads every renamed file back under its new name
  and `chkdsk` finds the volume clean (#645).

- **A directory whose `$Bitmap:$I30` is non-resident grows and shrinks.**
  Windows moves the index bitmap out of a full directory record. Adding names
  that need new index blocks, and removing names so blocks are freed, now
  writes the bitmap in its own clusters instead of refusing with "growing a
  non-resident `$Bitmap:$I30` is not supported". The new blocks are marked in
  use before anything routes to them, and replaced blocks are freed only after
  the routing has landed. A bitmap split over several records, or one that
  would need more clusters than it has, is still refused unchanged.

- **`fs_ntfs::quota` reads `$Extend\$Quota:$Q`.** `entries_io` returns each
  owner's entry, with its usage, warning limit, hard limit and exceeded time,
  and the quota control entry, whose `tracking_enabled` and
  `enforcement_enabled` say whether the volume tracks and enforces quotas.

- `fs.ntfs TARGET read --stream NAME PATH` reads one named data stream using
  Windows case-insensitive name lookup, the existing chunked reader and
  `-o FILE` atomic output. A missing stream fails without stdout; plain
  `read` still reads unnamed data, and colon suffixes never select streams
  (#758, part of #657).

- **The C ABI repairs a volume in place, with progress and cancellation callbacks (#957).** `fs_ntfs_repair_apply_in_place` applies a saved plan file to a device through a new external journal, as `fsck.ntfs --apply PLAN --in-place --journal FILE` does, and `fs_ntfs_repair_resume_in_place` continues one from the journal it left. Both take an `fs_ntfs_repair_progress_fn`, told the units and bytes applied of the plan's total, and an `fs_ntfs_repair_cancel_fn`, asked before each unit begins whether to stop, over the library's `ApplyObserver`. A cancelled repair returns `FS_NTFS_REPAIR_CANCELLED` with every unit it began applied and its journal resumable. They are Unix only and behind the `plan-file` feature.

- **`fsck.ntfs --apply PLAN --to TARGET` copy-repairs a volume into a new target (#910).** It loads the plan file and applies it through `repair_plan::copy_repair`: the volume is opened read-only and checked against the plan, and only then is TARGET created, the volume copied into it and the plan applied there. `--to` naming the volume itself (by path, or the same device and inode), `--to` naming a file that exists, `--apply` without `--to`, and `--apply` beside `-y`, `-p` or `--dry-run` are each refused with a message naming the reason, before anything is created.

- **`fsck.ntfs --apply PLAN --in-place --journal FILE` repairs a volume in place through an external journal (#922).** FILE is checked with `repair_journal::check_journal_location`, the volume opened with `PathIo::open_exclusive` and checked against the plan with `repair_plan::check_plan_source`, and only then is FILE created and the plan applied through `repair_journal::apply_in_place`. In-place is never the default: `--in-place` without `--journal`, `--journal` without `--in-place`, `--in-place` beside `--to`, `--dry-run` or `-y`, a refused journal location, a volume another process holds and a volume the plan does not fit are each refused with a message naming the reason, before anything is created or written.

- **An in-place repair writes each unit only after its preimage and redo are durable in the journal, and marks it applied only after reading it back (#919).** `repair_journal::apply_in_place` applies a plan to the device it was made from through an external journal: each unit is checked on the device, its intent record is appended, flushed and read back, its writes go to the device and are flushed and read back, and only then is its applied record appended and flushed. A device that reads a unit back different from its redo stops the apply, naming the unit and byte range, with that unit not marked applied. The result is byte for byte the target copy-repair makes from the same plan. It is behind the `plan-file` feature.

- **An in-place repair reports its progress and is cancelled only at a unit boundary (#956).** `repair_journal::apply_in_place_observed` and `resume_in_place_observed` take an `ApplyObserver`, which is told the units and bytes applied of the plan's total before the first unit and after each unit is marked applied, and asked before each unit begins whether to stop. A stop asked for while a unit is being written is honoured once that unit is written, read back and marked applied, so the apply returns `InPlaceError::Cancelled` with no unit open and its journal always resumes. A stop asked for during the last unit finds nothing left to stop, and the apply returns `Ok`. `apply_in_place` and `resume_in_place` are the same calls with nobody watching. It is behind the `plan-file` feature.

- **`fsck.ntfs --dry-run` reports every write a repair would make, and makes none (#709).** It opens the target read-only and runs the library's own repair over an overlay that records each write instead of making it, so the plan is the repair rather than a copy of it. The plan is a list of units, each the writes made between two flushes, each write by offset, length and the SHA-256 of the bytes before and after it; `--clear-dirty` plans that too. A repair the library refuses is refused by the dry run in the same words. The library entry point is `repair_plan::plan_fsck_io`, whose plan carries the before- and after-images themselves.

- **An in-place repair refuses a journal location that is missing or on the device being repaired, before anything is written (#921).** `repair_journal::check_journal_location(journal, target)` refuses, naming the reason, a journal whose directory does not exist, a journal that is the target by path or as a hard link or symlink to it, a journal whose directory is on a filesystem the target device holds (its `st_dev` is the device's `st_rdev`), and a journal path where something already exists. Nothing is created at the journal path and nothing is written to the target either way.

- **A repair journal read back reports which units an in-place apply marked applied and which it left open (#926).** `repair_journal::progress` reads a journal against its plan and returns the units marked applied and the unit whose intent has no applied record, the point a resume starts from. An intent record whose writes are not exactly its plan unit's is refused, naming the unit and write. It is behind the `plan-file` feature.

- **A resumed in-place repair redoes a unit whose device write was torn in the middle (#928).** `repair_journal::resume_in_place` now redoes the open unit when a write's range holds part of its new bytes and part of its old ones, in any order, as a power cut during the write leaves it: a range counts as torn when every byte equals the same byte of the preimage or of what the unit leaves there. It is behind the `plan-file` feature.

- **A stopped in-place repair resumes from its journal (#927).** `repair_journal::resume_in_place` continues an in-place apply on the same device and journal: units the journal marks applied are read back and skipped, never rewritten; the open unit is redone from its redo when each of its ranges holds its whole preimage or redo, without a second intent record; and every later unit is applied as before. A torn final record is dropped, and a journal holding no whole record starts again from its header. It is behind the `plan-file` feature.

- **Repair journal records encode an append-only external journal (#918).** Behind `plan-file`, the record encoders bind a header to a plan and source, record each unit's preimages and redo, and mark applied units. The version 2 format verifies each frame's length before identifying a torn tail (#1251), then verifies the complete record's SHA-256 and ordering. The caller owns file placement, appending, torn-tail truncation, flushing and syncing; the encoders themselves provide no durability guarantee. See `docs/repair-journal-file.md`.

- **An in-place repair opens its device exclusively, and a device another process holds is refused with nothing written (#920).** `block_io::PathIo::open_exclusive` opens a device or image read-write and holds an exclusive, non-blocking lock on it (`flock(LOCK_EX | LOCK_NB)` through `File::try_lock`) for as long as the handle lives; on Linux a block device is also opened with `O_EXCL`. A device another holder has locked is refused at once with an error saying it is held by another process. Only the in-place repair path of the standalone fsck CLI uses it; `open_rw` and `open_ro` are unchanged.

- **Applying a repair plan re-checks every unit on the target immediately before writing it (#914).** `repair_plan::apply_plan_units`, and so `repair_plan::copy_repair`, checks each unit with `repair_plan::check_unit_on_device` at its turn; a unit whose ranges no longer hold their before-images stops the apply before it with `CopyRepairError::Target`, naming the unit, the write and its byte range, and every earlier unit stays written and flushed. It is behind the `plan-file` feature.

- **A repair plan is applied by copy-repair, never writing its source (#909).** `repair_plan::copy_repair` opens the source read-only, checks it against the plan, and only then creates the target (refusing a path that already exists), copies the source into it and applies the plan's units there with `repair_plan::apply_plan_units`, which flushes after every unit and never inside one. A source the check refuses leaves no target behind; a failure once the target exists leaves it at its path, which is not a repaired volume. It is behind the `plan-file` feature.

- **A repair plan saves to a file of its own and loads back only when intact (#905).** `repair_plan::save_plan` writes a plan as a versioned file bound to its source's size and boot-sector volume serial number, with the SHA-256 of every unit's before-image and a SHA-256 over the whole file; `repair_plan::load_plan` refuses a file that is truncated, longer than it says, of a newer format version, or changed anywhere, naming why. Both are behind the `plan-file` feature, which `cli` turns on. The format, and what a reader must refuse, is `docs/repair-plan-file.md`.

- **A repair plan made for an in-place apply opens with units that set the dirty flag (#939).** `repair_plan::plan_in_place_io` plans what `plan_fsck_io` plans, preceded by the writes `fsck::set_dirty_io` makes -- `$Volume`'s flags, then its `$MFTMirr` copy -- each a unit of its own, flushed before the repair's first write; a volume whose flag is already set gains nothing. Because the flag is set by units of the plan, an in-place apply journals, checks and resumes them like any other, so a repair cut at any unit leaves a volume Windows checks at its next mount. `plan_fsck_io`, and so copy-repair, is unchanged.

- **A loaded repair plan is checked against its source before it is applied (#908).** `repair_plan::check_plan_source` reads the source and refuses it when its size or boot-sector volume serial number is not the plan's, or when it does not hold a write's before-image at that write's turn (the source's bytes under the plan's earlier writes), naming the unit and write. Nothing is written. It is behind the `plan-file` feature.

- **Applying a repair plan checks the written device's size and serial before the first unit (#915).** `repair_plan::apply_plan_units`, and so `repair_plan::copy_repair`, checks the target with the new `repair_plan::check_device_identity` before anything is written: a target whose size in bytes or boot-sector volume serial is not the plan's source's is refused with `CopyRepairError::Target`, naming the size or serial, and no unit reaches it. It is behind the `plan-file` feature.

- **A repair plan unit is checked on the device about to receive it (#913).** `repair_plan::check_unit_on_device` reads the device as it stands at that unit's turn, the plan's earlier units already written, lays only the unit's own earlier writes over it, and refuses the unit when a write's range does not hold its before-image, naming the unit, the write and its byte range. Nothing is written. It is behind the `plan-file` feature.

- **A read-only rescue scan archives what a failing source can still give.**
  `fs_ntfs::rescue::scan` and `scan_to_path` copy every readable byte of a
  source into a new, append-only external archive of CRC-32-checked records.
  A bulk read that fails with a media error is retried one sector at a time,
  so a bad sector costs only itself, and every unreadable span is recorded
  explicitly with no payload rather than filled in. The source is never
  written, an existing file is never taken as the archive, and each record is
  flushed before the scan reads past it. The layout is in
  `docs/rescue-archive.md`.

- **`fs.ntfs SOURCE rescue ARCHIVE` runs the rescue scan from the command
  line.** It creates a new rescue archive of the source, or with `--resume`
  carries on an interrupted one after checking the archived sectors still
  read the same. `--offset` rescues a partition inside a whole-disk source and
  `--sector-size` sets the retry unit. The JSON report gives the bytes
  archived, the unreadable bytes and spans, the split by metadata, allocated
  and free space, and whether the archive is complete. The exit status is 0
  for a complete archive, 5 when some spans are still unreadable, and 1 when
  the rescue failed or was refused; an existing archive is refused without
  `--resume`, with the source and the archive unchanged.

- **An incomplete rescue export leaves the NTFS volume dirty.** When
  `fs_ntfs::rescue::export_with` writes an image with missing spans, it sets
  `VOLUME_IS_DIRTY` in the image's `$Volume` `$VOLUME_INFORMATION`, mirrored
  into `$MFTMirr`, so Windows checks the volume before trusting it. The
  report's `dirty_flag` and the error manifest say whether the flag was set;
  a `$Volume` record lost to a missing span is never fabricated, and the
  manifest says why the flag is not set. A complete export never touches the
  flag.

- **An incomplete rescue archive exports on explicit request.**
  `fs_ntfs::rescue::export_with` with `ExportOptions { allow_incomplete:
  true }` exports an archive that lacks some source bytes, writing every
  missing span as zeros and checking it reads back as zeros. An error
  manifest beside the image (`export_manifest_path`) lists each span by
  byte offset and length, and lands before the image does. The report names
  the spans and `is_complete()` is false. Without the request the archive is
  refused as before, and an existing manifest is refused like an existing
  image.

- **A complete rescue archive exports to a new image, and an incomplete one
  is refused.** `fs_ntfs::rescue::export_to_path` refuses an archive with any
  source byte no data record holds, naming the first missing span, before
  anything is created. Otherwise it writes a temporary file beside the
  destination, flushes it, reads every data record's span back, and only
  then renames it into place, reporting the image's byte count and SHA-256.
  An existing destination is refused, and the archive is only read.

- An incomplete rescue export's error manifest names, beside each missing
  span, the MFT records whose bytes the span covers (`records=N,...`), and
  `ExportReport::mft_records` reports them. A span outside the `$MFT`, or
  any span when the `$MFT` record itself is missing, names no owner (#1145).

- **A rescue archive reads back to its last whole record.**
  `fs_ntfs::rescue::read_archive` checks the header and every record's
  CRC-32 and returns the whole records with where each starts in the archive.
  A record an interruption cut short at the end of the file is left out and
  its bytes reported, so a resumed scan knows where to append; a whole record
  with a bad checksum, kind, class or length is refused as damage, naming its
  archive byte.

- **An interrupted rescue scan resumes in place.** `fs_ntfs::rescue::resume`
  cuts the torn trailing record from an archive and reads again only the
  ranges no data record holds, including the spans the earlier pass recorded
  as unreadable. A span that reads now gains a data record; the earlier
  unreadable record stays as history, and no whole record is rewritten.

- **Resuming a rescue archive refuses a source whose retained bytes changed.**
  `fs_ntfs::rescue::resume` reads each archived data record's span from the
  source again before it cuts or appends anything. A sector that still reads
  and differs refuses the resume, naming that sector's offset, with the
  archive unchanged; another NTFS volume is refused the same way. A sector
  that no longer reads is not a difference.

- **Free clusters can be retired into `$BadClus`.**
  `fs_ntfs::repair_plan::plan_retire_clusters_io` plans the writes that map
  each free cluster at its own LCN in `$BadClus:$Bad`, merged with the runs
  already there, and mark it in use in `$Bitmap`; nothing is written to the
  volume it is planned from, so copy-repair applies it to a new target. A
  cluster `$BadClus` already maps plans nothing, and a cluster in use is
  refused, since mapping it would cross-link the attribute that owns it.

- **A salvaged record's names, times and own number are decoded by the driver.** `RecordEvidence` gains `record_number` (read only where the update sequence array starts after it, so the Linux ntfs3 driver's records report none), `file_names()`, `standard_information()`, `has_attribute_list()`, `volume_information()` and `volume_name()`, so a recovery caller no longer decodes `$FILE_NAME` and `$STANDARD_INFORMATION` itself. A name that overruns its attribute is skipped, and an unpaired surrogate is reported as an invalid name. `mft_io::parse_boot_sector` validates the geometry of a boot sector held in memory, such as a saved copy or the backup in the last sector (#1378).

- **`fs.ntfs stat PATH` reports one path in full.** The record number,
  type, link count, size, allocated bytes, a link's target, and the access,
  modification, MFT change and creation times as seconds plus nanoseconds,
  in the shape every `fs.<fs> stat` shares. NTFS's own fields are under
  `ntfs`: the sequence number, the named attributes (unknown bits kept as
  hex), the security ID, the reparse tag, the object ID, the counts of named
  streams and EAs, and every `$FILE_NAME` with its parent, namespace and
  four times. NTFS keeps no POSIX owner, so `uid` and `gid` are null. A
  symlink or junction is reported rather than followed. Every field Windows
  reports is checked against Windows itself on a volume it wrote (#642).

- `fs.ntfs TARGET streams PATH` lists named data streams with their logical
  and allocated sizes, residency, sparse and compression flags, as JSON or
  `--text`. It includes directory streams and streams in extension records,
  excludes unnamed data, and opens the image read-only (#757, part of #657).

- Separate Rust FileAPI, PrimitiveAPI, and VolumeAPI interfaces sharing the existing NTFS readers, writers, and device transport, while retaining the existing C ABI and facade.
- Persistent normal filesystem handles with volume-instance and MFT-sequence validation, read-only capability enforcement, and explicit writable mount checks.
- Raw FILE-record evidence and bounded extraction from resident or complete uncompressed, unencrypted non-resident streams without requiring a working namespace; torn fixups and unresolved attribute extents remain explicit limitations.

- `fs.ntfs TARGET truncate PATH SIZE` changes a regular file's length in bytes, shrinking resident or non-resident data and zero-filling growth. Unsupported shapes and predictable failures are refused before a writable open, leaving the image byte-identical.

- Reparse points and object ids can be inserted into their `$Extend` view indexes after the indexes spill into INDX blocks, with full roots promoted and full leaves split under `COLLATION_NTOFS_ULONGS` (#571).
- Object id uniqueness is checked across the whole index, including entries in INDX blocks.

- **`fs.ntfs write --at BYTES PATH` patches an existing regular file.** The
  driver's positioned writer preserves the prefix and suffix, grows past EOF
  with a zero-filled gap, and leaves the file unchanged for empty input.
  Predictable refusals are rehearsed before a writable open; `--offset`
  remains the device offset. Reports include path, position, bytes and size.

- **A file's Linux owner, group and mode persist in WSL's `$LXUID`,
  `$LXGID` and `$LXMOD` attributes (#1195, part of #599).**
  `write::set_unix_metadata` and `write::read_unix_metadata`, and
  `Filesystem::set_unix_metadata` and `Filesystem::unix_metadata`, store
  and read them beside the native security descriptor, which is left
  untouched; Linux's ntfs3 reads what is written and is read back. A mode
  naming another kind of file, a device, FIFO, socket or symbolic link, or
  any mode on a reparse point is refused, with nothing written.

- `fs.ntfs TARGET xattr PATH` lists native NTFS extended attributes with
  stored names, value lengths and NEED_EA flags. Adding NAME reads its raw
  bytes to stdout or `-o FILE`; inspection opens the source read-only (#658).

- **`fs_ntfs::rescue::scan_to_new_archive`** scans any `RescueSource` into a
  new archive whose directory entry is durable before the scan starts.

- **`fs_ntfs::quota` reads `$Extend\$Quota`'s two indexes (#1085).** `tables_io` returns every `$O` entry (owner SID to owner id) and every `$Q` record (flags, bytes used, change time, limits and SID), `QuotaRecord::parse` and `sid_string` decode them, and `charge_io` reads the owner id and charge in one file's `$STANDARD_INFORMATION`. `examples/quota_dump.rs` prints all of it.

- A Windows matrix scenario grades directories with an `$ATTRIBUTE_LIST`, EAs and named streams after index growth and fold-back, checking every surviving name and metadata value (#818).

- Windows CI grades the three corrupted attribute-list extension records
  and untouched control with read-only `chkdsk`, retaining raw reports,
  checker findings, image hashes, and explicit disagreements (#826).

- A test proves a compressed stream whose run list is split into extents
  named in the `$ATTRIBUTE_LIST` is read through every extent: raw,
  LZNT1-compressed and deallocated units, including a unit whose hole
  crosses an extent boundary, by whole and ranged reads (#1073).

- **`rust-ntfs times` sets the four `$STANDARD_INFORMATION` times of a file
  or directory, and `rust-ntfs security-id` points one at a descriptor
  already in `$Secure` (#1065).** Each time is a decimal FILETIME, or `-` to
  leave it as it is; a security id that names no descriptor is refused.
- **The native `$LogFile` writer records a change whose record runs across
  log pages.** `logfile_write::append_resident_update` no longer refuses a
  record longer than what is left of its log page: the record continues on
  the pages after it, flagged and headed as Windows writes them, and both
  this crate's reader and an independent decoder read it whole. A record
  that would wrap past the log's end is still refused.
- **The native `$LogFile` writer can roll a change back before its
  transaction ends.** `logfile_write::append_abandoned_resident_update`
  records a resident change, then the compensation record that writes the
  old bytes back, then the record that ends the transaction. The
  compensation is laid out as Windows lays out every compensation record in
  a Windows-made log, and a restart leaves the change undone, with nothing
  left to undo twice.

- **A salvage plan states a stream's data and initialized sizes.**
  `NtfsAdapter::plan` rebuilds a candidate's stream from its walk, with the
  name and times `plan_metadata` gives. When the walk is complete, the plan's
  final length is the data size and its valid length the initialized size, so
  a consumer can tell the bytes the file holds from the zeros NTFS reads past
  what was ever written. An incomplete walk's plan states neither.

- Adding a security descriptor to `$Secure:$SDS` can now be planned before anything is written,
  the way Windows does it: byte-identical descriptors reuse the stored security id; anything else
  gets the next id, a 16-byte aligned place that never crosses its 256 KiB region, its mirror copy,
  and its `$SII` and `$SDH` keys. An invalid descriptor, a damaged stream, or an entry whose hash,
  offset or mirror does not verify is refused, and nothing is planned beside it.
- A security descriptor can now be added to a volume's `$Secure` in one step. A byte-identical
  descriptor already stored gives back its id and writes nothing. Anything else is appended to `$SDS`
  with its mirror, and indexed in `$SII` and `$SDH`, so a file can be given the new id. Everything
  that can refuse is checked before the first byte is written: an invalid descriptor, a damaged
  stream, a `$SDS` this writer cannot place the entry in, no free run for the space it grows by,
  and both index inserts. A step that fails after writing has begun puts back the steps before it,
  byte for byte, also when `$SII` and `$SDH` have spilled into index blocks.
- `$SDS` now grows as Windows grows it: an entry that does not fit the allocation extends the stream
  by the 256 KiB region pair it starts in, primary and mirror, in one contiguous run of new clusters.
  Earlier entries keep their offsets, and `$SII` and `$SDH` index every entry.
- `rust-ntfs security-id <image> <path> sd:<hex>` gives a file a security descriptor written out in
  hexadecimal. `$Secure` reuses the id of an identical descriptor it already holds, or adds this one,
  and the file takes that id.

- `sds::SiiEntry` reads a `$Secure:$SII` entry's data: the hash, security
  id, `$SDS` offset and size of the descriptor it points at.
  `sds::descriptor_for_sii` reads that descriptor as Windows does: the
  primary copy at the offset `$SII` names, when its header is byte for byte
  the `$SII` value and its hash holds, else its mirror 256 KiB on. A copy
  that disagrees with `$SII`, or an offset in a mirror region, is refused
  with the offset named (#1586).

- `access_check::access_check(sd, token, desired, mapping)` decides a request
  as Windows' `AccessCheck` does, for an explicit token: its user, its groups
  with their enabled and deny-only attributes, and its enabled
  `SeSecurityPrivilege` and `SeTakeOwnershipPrivilege`. Generic rights are
  mapped first, ACEs are read in order, inherit-only ACEs are skipped, a null
  DACL grants everything and an empty one nothing, and the owner may read and
  write the DACL unless an OWNER RIGHTS ACE says otherwise. `MAXIMUM_ALLOWED`
  is supported. The host's own identity conveys nothing. A descriptor holding
  a policy that is not evaluated (a callback or unknown DACL ACE, or a
  mandatory label, resource attribute or scoped policy in the SACL) is
  refused with the ACE's index, never guessed (#1586).

- **A security descriptor is edited as Windows edits it, keeping every byte the edit does not name (part of #1586, ACCESS-04).** `descriptor_edit::plan` sets the owner, the group or DACL protection, and inserts an access-allowed or access-denied ACE at an index or removes one. Everything else is kept exactly: the SACL, every other ACE (object, callback and unknown kinds included), the other control bits, the layout and the tail. The plan is a preview: `EditPlan::after` holds the bytes it writes, the result is read back before it is offered, and `EditPlan::apply` refuses as stale when the bytes re-read just before writing are not the ones it was planned against. An edit it does not support, a null or absent DACL, an index out of range, a malformed SID or a result too large is refused by name, and the input is left unchanged. Windows grades five edits on descriptors it made: its own `AddAce`, `DeleteAce`, `SetSecurityDescriptor*` and `MakeSelfRelativeSD` produce the same ACE bytes and the same SDDL.
- **A supplied token is authorized for a descriptor edit as Windows authorizes it (part of #1586, ACCESS-04).** `descriptor_edit::required_access` names the rights an edit list needs (`WRITE_OWNER` for an owner or group, `WRITE_DAC` for the DACL or its protection), and `descriptor_edit::authorize` asks them of `access_check` against the descriptor being edited, so deny ACEs, the owner's implicit rights and refused policies decide as they do for any other access. A new owner must be the token's user or one of its groups marked `SE_GROUP_OWNER` that is not deny-only. A refusal names the rights required and those granted, or the edit whose owner cannot be assigned.
- **The effective policy behind an access decision is explained right by right (part of #1586, ACCESS-04).** `access_check::explain` names, for each right asked for (or every file right, for `MAXIMUM_ALLOWED`), what decides it for the token: the access-allowed or access-denied ACE by its DACL index, the owner's implicit `READ_CONTROL` and `WRITE_DAC`, a privilege, a null DACL, or nothing. A right is granted exactly when `access_check` grants it, and a policy that `access_check` refuses is refused here too. Windows grades it: on DACLs Windows builds, the allow named for each right grants it once that ACE is included and not before, the deny named refuses it ahead of an allow-all, and an unmatched right is granted once an allow-all is appended.
- **The MFT inventory lists each record's names and the folders they are in
  (#1588).** Every inventory entry, and every `fs.ntfs inventory` record line,
  now carries each `$FILE_NAME` in the record: the parent folder's file
  reference with its sequence number, the namespace, and the name. The name's
  UTF-16 code units are kept as they are on disk, so a name that is not valid
  UTF-16 is not lost. A record whose attributes do not parse to their end is
  flagged as damaged instead of being skipped or failing the batch.

### Changed

- **Pull requests run the quick checks; the merge queue runs the full pipeline.** Every pull request, each layer of a stack included, and every push to main run the unit, script, lint and semver checks on Linux. The merge queue, tags, manual dispatches and any unexpected event run every tier: the ARM64 and macOS legs, the Windows fixtures and their readers, the Windows format gate when format-relevant code changes, and the kernel oracle. `ci-ok` refuses a run whose depth decision is missing or invalid, and on a quick run excuses only the full jobs' skips.

- **The Windows native fixture builder names the phase it is in.** Each
  fixture prints one timestamped line per lifecycle boundary (image, init,
  mount, format, populate, sync, cleanup), names the failing phase on error,
  and reports whether its owned VHD is still attached after cleanup.

- `NtfsCandidate` has four new fields (`stream`, `recordOffset`, `carved`,
  `extensions`); serialized candidates without them still read. A scan's
  candidates come in the order they lie on the source, and a stopped scan
  resumes one byte past the last candidate it streamed.

- **An in-place plan asked to clear the dirty flag ends with marked clear-dirty units (#1132).** `plan_in_place_io` with `FsckOptions::clear_dirty` keeps the flag set through the repair's own units and ends the plan with `clear_dirty_io`'s writes, which `RepairPlan::clear_dirty_from` and `SavedPlan::clear_dirty_from` name; without it the plan clears nothing. The plan file is now format version 2, carrying that mark after the volume serial number; version 1 files still load, with no clear-dirty units.

- **`fsck.ntfs --apply PLAN --in-place` reports the audit of the repaired volume (#1136, part of #943).** The report now carries an `audit` object with the dirty flag, `$LogFile`'s state and every finding `check_io` makes of the volume once the last unit is applied, with or without `--resume`. The dirty flag the in-place repair leaves set is expected and the exit status stays 0; any other finding exits 4, fsck(8)'s "errors left uncorrected".

- Writable mounts admit 4Kn volumes with 1 KiB FILE records, whose update
  sequence arrays use the verified 512-byte stride. Windows' `chkdsk`,
  listing and hashes accept the files and directories created, written,
  renamed and removed on such a volume. Other volumes
  with records smaller than their sectors are still read only.

- **`evidence::walk_logfile` reads `$LogFile` a page at a time (#1588).**
  It read the whole log into memory before walking it, so inspecting a
  device cost as much memory as its log was long. It now holds only the
  restart and tail-copy pages and reads each record page when a record needs
  it, never more than one log page in a single read, and walks the same
  records with the same refusals as before.

- **An in-place repair audits the whole repaired volume after its last unit (#941).** `apply_in_place` and `resume_in_place` (and their `_observed` forms) now return the `fsck::check_io` report of the device as it reads after the last unit, instead of `()`. The audit writes nothing, so the dirty flag the repair set stays set and the report shows it; any other finding is one the repair left. The audit's scope is `check_io`'s, not a structural check of the whole volume.

- `read_salvage_stream_at` decodes an LZNT1-compressed stream held in one record instead of refusing it, and its refusal of a record with an `$ATTRIBUTE_LIST` names `resolve_salvage_record`. `AttributeEvidence` gains `attribute_id`, `last_vcn` and `compression_unit` (#1379).

- rust-fs-core is required as 0.5 with its `layers` feature.
- The driver's own traits are `NtfsVolumeAPI`, `NtfsPrimitiveAPI` and `NtfsFileAPI`, holding what is NTFS's own: records, streams, `$MFTMirr`, the allocation rebuilt from the records, and the writable surface. Their old names, `VolumeAPI`, `PrimitiveAPI` and `FileAPI`, remain for one release as deprecated traits that forward to them (#1385).

- A writable mount of a volume whose file records are smaller than its sectors is refused by name, and a write of such a record is refused, because the writers build update sequence arrays with the sector stride (#1384).

- **A dry run refuses what formatting would refuse.** `mkfs.ntfs --dry-run` (and `rust-ntfs format -n`) used to accept a geometry the formatter then refused, such as a 3000-byte cluster or a volume too small for the layout; it now exits 1 with the formatter's reason and writes nothing.
- **`format_filesystem` refuses a label longer than 32 UTF-16 code units**, which `$VOLUME_NAME` cannot hold, instead of writing it. The command line already refused one.
- **4K and larger formats initialize `$Quota`'s default policy control**, which Slate requires and Windows may not create on first mount. Smaller cluster sizes retain the initialized quota record required by `chkdsk`.

- `fsck.ntfs --apply --in-place` holds its journal exclusively for the whole
  apply or resume, so a second resume of a journal another one holds is
  refused, naming the journal, before anything is written (#936).

- **A resumed in-place repair names the bytes changed while it was stopped (#929).** When something else changed the device while an in-place apply was stopped, `repair_journal::resume_in_place` refuses before writing anything to the device or the journal, and its `OpenUnitRange` or `DeviceReadBack` refusal now names the unit, the write and the bytes that changed, from the first to the last, rather than the write's whole range. It is behind the `plan-file` feature.

- **A resumed in-place repair accepts a torn final journal record only as the start of the record the plan expects next (#934).** `repair_journal::resume_in_place` used to treat any final record running past the end of the journal as a torn append, so a record whose length field was raised with its frame checksum to match, or a torn tail with a byte changed, was overwritten and the resume carried on. It now refuses such a tail with `JournalFault::TornTailDiffers`, naming the record, before writing anything to the device or the journal; a true prefix of the expected record still resumes. It is behind the `plan-file` feature.

- **Rescue archive records name the class of space their span was in.** The
  archive layout is now version 2: each record header carries a class
  (unclassified, NTFS metadata, allocated, free, or the tail past the last
  cluster) before its CRC-32, and `ScanReport::class` counts archived and
  unreadable bytes per class. A linear scan marks every record unclassified.
  The layout is in `docs/rescue-archive.md`.

- **A cluster in use is left alone, not refused, when retiring clusters, and
  its owning file is named.** `fs_ntfs::repair_plan::plan_retire_clusters_io`
  still retires every free cluster it is asked for; a cluster `$Bitmap` marks
  in use is no longer an error for the whole plan but is reported in
  `RetirePlan::in_use` with the MFT record number and path of the file whose
  attribute maps it, so an unreadable sector inside a file is traced to that
  file instead of being cross-linked into `$BadClus`.

- **The rescue scan archives an NTFS source metadata first.** When the boot
  sector parses and `$Bitmap` reads in full, the scan reads the boot sector
  and its backup, `$MFT` and `$MFTMirr` first, then the clusters `$Bitmap`
  marks allocated, then the free ones, then the tail, so the bytes that
  matter most are copied before a failing medium gets worse. A source with no
  readable layout is still scanned linearly with every record unclassified.

- **The rescue scan works in the source's own sector size.** A failed bulk
  read is retried in the bytes per sector the NTFS boot sector names, 4096
  included, so an unreadable span is a whole number of the volume's sectors,
  and the archive records that size. A caller-given sector size that
  disagrees with the boot sector is refused, as is resuming an archive
  against a source of another sector size. `ScanOptions::sector_size` is now
  an `Option`, `None` by default.

- **`fs.ntfs`'s namespace verbs exit 4 when the volume's state refuses them
  (#1182).** `rm`, `rmdir`, `mv`, `ln`, `mkdir`, `truncate` and
  `write --at` return `refused`, exit 4, with `"code": 4` in the JSON error,
  when they meet a directory that is not empty, a name already there, a
  missing target or a part of the path that is not a directory. They
  returned 1 before. Every other failure keeps its status, as the CLI
  contract has it.
- **Built on rust-fs-core 0.3.17**, for `CliError::refused_by_state`.

- **`fs.ntfs streams`, `xattr` and `acl show` report a missing path with
  the `not_found` error kind (#1194).** Given a path that is not there, or
  one whose parent is not there, they still exit 1 and now carry
  `"kind": "not_found"` in the JSON error, as `ls`, `stat`, `read` and
  `export` do. A missing EA keeps its own error and no kind.

- A `$LogFile` replay refused for a shape no capture has held yet names the open issue tracking that shape, instead of #137: `WriteEndOfFileRecordSegment` (#650), `DeleteDirtyClusters` (#651), `UpdateRelativeDataInIndex` and `UpdateRelativeDataInIndex2` (#652), `HotFix` (#1158), a prepared or committed transaction not forgotten (#653), a checkpoint dirty-page entry of no clusters (#654), and an LFS 1.x log (#1159).

- **`fs.ntfs` reports a missing path with the `not_found` error kind
  (#1191).** `ls`, `ls -R`, `stat`, `read` and `export` given a path that is
  not there, or one whose parent is not there, still exit 1 and now carry
  `"kind": "not_found"` beside `code` and `error` in the JSON error. A
  script can match that across drivers, whatever the message says. Only
  path resolution is reported this way, so metadata missing part-way
  through a read is still an ordinary failure.
- **Built on rust-fs-core 0.4.2**, for `CliError::not_found`.

- **A copy-repair leaves the source's empty space empty.** `fsck --apply PLAN --to TARGET` and `repair_plan::copy_repair` wrote and flushed every byte of the source, so a 133 MB image holding 4 MB of data cost 133 MB of writes. Blocks of zeroes are now holes in the target. Blocks the plan writes are still written, so applying the plan fills no hole.

### Fixed

- **A record whose update sequence array is misplaced is refused.** An array lying over the 8-byte record header, or reaching the last word of the first stride, is now refused by name for FILE records, index blocks and log pages. Such an array overlapped the bytes it protects (#1392).
- `truncate_by_record_number` resizes a resident unnamed `$DATA`: it cuts, zero-extends and promotes it, and refuses a compressed, encrypted or sparse one (#1398).
- **A resumed in-place repair refuses a volume the plan was not made from (#1397).** `resume_in_place`, `fs_ntfs_repair_resume_in_place` and `fsck.ntfs --apply --in-place --resume` compared only the bytes in the plan's ranges, so another volume holding the same bytes was written. The device's size and volume serial number are now checked before anything is written, by a new apply too; the C ABI answers `EINVAL`.
- **A new in-place apply refuses a journal that already holds bytes (#1397).** `apply_in_place` wrote its header over an earlier journal, which could hold the only copy of that apply's preimages. It now returns `InPlaceError::JournalNotEmpty`.
- **The C ABI in-place repair holds its journal exclusively (#1397).** A journal another holder had was opened and written; it is now refused with nothing written, as the CLI already did.
- **A rescue of a block device works in the device's logical sector size.** On Linux and Android block devices and macOS disk devices, a zero or unreadable boot sector no longer drops a 4096-byte device to 512-byte sectors. A boot sector, a `--sector-size` or an archive that disagrees with the device is refused, naming both sizes. `fs.ntfs rescue --offset` must be a whole number of device sectors. `RescueSource` gains `logical_sector_size`, which defaults to `None`.

- **A reparse or size change reaches every directory entry of a file with
  many names (#1491).** A name the `$ATTRIBUTE_LIST` puts in an extension
  record was missed: its directory entry kept the old reparse tag, packed
  EA size or file size while the change reported success. `read_file_names`
  left such names out, and now gives them too.

- Removing or renaming the last name of a directory index leaf no longer
  leaves the leaf empty in the index, which Windows' `chkdsk` reports as an
  error in the directory.
- Renaming a file whose name a large directory's index holds above a leaf no
  longer writes a damaged index block.
- Renaming a file to a name of another length no longer makes Windows list it
  as empty.

- **`fs.ntfs export` never writes over the image it reads.** A destination
  that is the backing image, by its own name or another link to it, is
  refused before anything is staged, even with `--replace`, which used to
  publish the exported file over the volume. `fs.ntfs import` uses the same
  check for its source, which now also covers Windows and a second device
  node for the same disk.

- Path-based readonly changes update only the addressed directory index key's readonly bit, preserving the lazy MFT `$FILE_NAME` copy and other names. Exact-head full-suite and Windows chkdsk validation remain pending.

- `fs.ntfs acl show` looks a file's security id up through the checked
  catalog. It used to take the first entry carrying the id, whether or not
  that copy's hash and offset held, so a torn primary was reported instead
  of its intact mirror (#606).

- Complete leaf terminal headers in index slack are consumed before scanning resumes, preventing their length and flags from being reported as a file reference.

- The Windows test harness lets Windows detach a scenario's VHD before copying the volume back into the scenario image from the wrapper file, with no forced dismount and no offline/online cycle, and a detach that fails fails the copy instead of producing an image (#609).

- **Renaming a name of a file with an `$ATTRIBUTE_LIST` rewrites its
  `$FILE_NAME` wherever it lives (#780, part of #662).** `rename` looked for
  the `$FILE_NAME` in the base record alone, so a name held in an extension
  record, as Windows lays names out, was renamed in the directory and left as
  it was in the file. The name is now rewritten in the record that holds it,
  and one that no longer fits there once renamed moves through the list,
  with its list entry.

- On-disk `$EA` entries retain their aligned length in the last entry too,
  matching Windows-authored bytes instead of copying the API buffer's zero
  terminator; chkdsk reported corrupt EA information after attribute-list EA
  writes (#745).

- Interrupted-capture classification distinguishes a refused replay from a replay that leaves damage, reports its redo count and remaining findings, and preserves the classification artifact when grading fails (#1231).
- A `$LogFile` replay that rewrites `$Volume`'s own record keeps the volume's dirty flag set. The log puts back the flags Windows logged, so an in-place repair of a capture whose log touched `$Volume` (the `freed` capture) cleared the flag before its audit; `fsck` now clears it only when asked (#519, #716).

- **`fs.ntfs write --at` and `fs.ntfs truncate` accept a file whose unnamed
  `$DATA` lives only in an extension record (#1328).** A base record full
  of named streams and EAs moves the whole `$DATA` attribute out when it
  goes non-resident. The driver writes and resizes such a stream through
  the `$ATTRIBUTE_LIST`, but both verbs read the attribute's flags from the
  base record alone and refused the file with "no unnamed $DATA in the base
  record". They now read the flags from the record the list names for the
  stream's first extent.
- **A write into a file with an `$ATTRIBUTE_LIST` no longer needs free
  space the size of the whole file (#1347).** A write at an offset, a whole
  rewrite or a truncate of an unnamed `$DATA` reached through the list
  copied the stream into new clusters before it freed the old ones, so
  patching a few bytes of a large, fragmented file failed with "no N free
  clusters" on a volume with less than the file's size free. The stream is
  now rewritten in the clusters it already has; only the clusters it grows
  by are allocated, and those past a shorter end are freed.
- **`fs.ntfs write` replaces a file whose unnamed `$DATA` lives only in an
  extension record (#1347).** The whole-file replacement looked for the
  stream in the base record alone and refused such a file with "has no
  unnamed $DATA". A file with an `$ATTRIBUTE_LIST` is now replaced through
  the list, as the library's whole rewrite already was.

- New files and directories reuse a parent's defined nonzero security ID
  instead of dropping its catalog reference. An undefined nonzero parent ID
  is refused before allocating a record.

- Added hard-link names use the Windows-observed namespace in both their
  file record and directory index, instead of creating another combined
  DOS name for a short link. Existing names retain their namespace.

- **A hard link to a file already at 1024 links is refused, as Windows
  refuses it.** The library's `link` did not check the count, and added a
  name past it whenever the file's record had room (#646).

- Deleting names from a deep directory index rebalances an empty leaf even
  when its immediate parent has no separator keys.

- **A file or directory created on a volume that tracks quotas is charged
  to an owner (#848, part of #676).** `create_file` and `mkdir` left a new
  record's `owner_id` and `quota_charged` at 0, so on a volume with quota
  tracking on it was charged to nobody and its owner's usage in
  `$Extend\$Quota:$Q` did not count it. A record created in a directory
  charged to an owner now takes that owner, is charged its MFT record as
  Windows charges a new file, and the owner's `$Q` usage grows by the
  charge. The owner is the parent directory's until it follows the new
  file's security descriptor (#849).

- **A create finds `$Secure:$SII` when `$ATTRIBUTE_LIST` moved its attributes.**
  The index reader followed `$ATTRIBUTE_LIST` only for `$I30`, so creating a file
  on a volume whose `$SII` had moved failed with `$INDEX_ALLOCATION:$SII not found`.

- Formatting an 8 MiB NTFS volume no longer fails when metadata extends past
  the midpoint. The MFT mirror moves past that metadata when needed, while
  the existing overlap and backup-boot bounds remain enforced (#1290).

- **An `fs.ntfs import` killed before its rename no longer leaves a staging file nothing removes (#1078).** The staging name is one per destination, `.dj-import-<hash>.partial` beside PATH, and the next import of the same PATH removes the file a killed one left there before it stages again. A directory at that name is refused rather than removed.

- **A zero-length `write_at` to a path that does not exist is refused**
  (#1168). It returned `Ok(0)` before the path was looked up, so writing
  nothing to a missing file succeeded. The path now resolves first, and a
  write of nothing to a file that exists is still a no-op that leaves the
  image untouched.

- **A `$LogFile` replay that rewrites a non-resident attribute's header
  keeps the record whole** (#1231). Windows logs `UpdateResidentValue` over
  the 72-byte header of a compressed file's non-resident `$DATA`; the replay
  read that header's lowest VCN as a resident value's offset and length,
  took the write for a value growing to 72 bytes and shrank the attribute by
  8. `fsck -y` and `mount_rw_replaying_log` then left the records they
  rebuilt with no end marker, or no `FILE` signature, on every volume
  Windows was writing compressed files to when it stopped. The header is
  now overwritten in place, as Windows' restart does.
- **A compressed file reads as zeros past its initialized size** (#1238).
  Its compressed units were decompressed to the end of its data, so a file
  Windows was still writing when it stopped read back bytes Windows reads
  as zeros. Uncompressed files already read that way.

- **A fragmented write no longer stops when its mapping pairs outgrow their
  attribute (#1240).** The non-resident attribute now grows into the room the
  record has, moving the attributes after it. Only a record with no room left
  still refuses.

- **`chore staticlib` stages the library cargo built when `CARGO_TARGET_DIR` is set.** It copied from `target/` regardless, so with the variable set it shipped a stale `libfs_ntfs.a` left there earlier, or failed when none was. It now copies from `$CARGO_TARGET_DIR`, and from `target/` when the variable is unset.

- Change-journal reads refuse zeroed bytes that are not the padding Windows leaves at the end of a 4096-byte page, with `JournalReadError::ZeroGap`, instead of skipping them and returning a shorter or empty batch (#1421). Zeroed records at the end of a page remain indistinguishable from padding when the next page starts with a record longer than all the zeros before it.

- **A namespace verb's missing path keeps the `not_found` kind.**
  `fs.ntfs rm`, `rmdir`, `mv` and `ln` on a path that is not there still
  exit 4, and their JSON error now carries `"kind": "not_found"` as every
  reading verb's does, so a script can match a missing path the same way on
  every verb.

- **The release tarball carries its attribution.** It now ships `NOTICE`,
  which names the Windows data the binary embeds, and
  `THIRD-PARTY-LICENSES.md`, the licence and notice files of every crate the
  command-line tools link, beside `LICENSE-APACHE` and `LICENSE-MIT`. Before,
  it shipped only this crate's own licences.

- **Renaming a hard link no longer renames the file's name in another
  directory (#1495).** A file linked as `/same` and `/d/same` holds two
  `$FILE_NAME`s called `same`. A rename looked its name up by spelling
  alone, so renaming one link renamed the other directory's `$FILE_NAME`
  too, and a rename to a name of another length also wrote the renamed
  link's directory over the other's parent. The other directory still
  listed `same`, but the file no longer had that name. A rename now changes
  only the `$FILE_NAME` whose parent is the directory in the path.

- **A regular file named like `$Extend` in another case no longer stands in for the system directory.** A volume written by a case-sensitive driver can hold a root file such as `$EXTEND` beside `$Extend`. `fsck.ntfs -n` reported such a healthy volume's quota unreadable and exited 4, and reading the change journal or quota table, setting or removing a reparse point or object ID, and creating a file in a directory charged to a quota owner each failed with "is not a directory". `$Extend` is now found as MFT record 11, so all of these work, and the regular file can still be reached by its own spelling.

- **No committed NTFS image carries formatter boot code (#487).** The two
  mkntfs-made fuzz volumes, their boot-sector seeds and the fragmented-INDX
  fixture keep their BPBs and signatures with the boot code zeroed, and the
  fuzz-corpus builder zeroes it before writing a seed. CI now checks every
  tracked NTFS image, every boot-sector seed and the data files the crate
  embeds.

- **Windows interrupted-write fixtures contain no formatter bootstrap code (#619).** All 26 partitions retain their BPBs, boot signatures, filesystem state and Windows recovery expectations. Primary and backup boot code and `$Boot` sectors 1–15 are zeroed, and the capture builder scrubs both captured and recovered VHDs before publication. CI checks every registered partition and tests the scrub's preservation and refusal behavior. Other fixture families and builders remain tracked by #487.

- **A replayed `UpdateFileNameRoot` or `UpdateFileNameAllocation` leaves
  the block's LSN where Windows' restart leaves it** (#643). These
  operations refresh the copy of a file's `$FILE_NAME` that an index entry
  holds. `fsck` and every read-write mount that replays stamped the MFT
  record or index block with the redo's LSN. Windows' restart keeps the LSN
  of the block's newest other change. On every captured Windows volume in
  `test-disks/`, each replayed MFT record and index block now carries the
  LSN that Windows' restart left. The only exception is a block that undo
  rolls back.

- **A `$LogFile` record that wraps onto the first page of the record area is
  read from that page** (#654). The replay took the first page found at its
  own home for the start of the record area. When a record wrapped past the
  log's end and left only its continuation on the first page, that page
  named the log's last page, so the continuation was read from the page
  after it, and the records written there were read as dirty page table
  entries: `fsck -y` refused the volume with "a dirty page of no clusters".
  The record area now starts after the two restart pages and the 32
  tail-copy pages.

- **A replay leaves `$LogFile` as a clean Windows dismount does (#762).**
  It filled the log with `0xFF`, and Windows, mounting the volume
  afterwards, could start its own log at LSNs at or below those the replay
  left in MFT records and index blocks, which its next restart would then
  skip. The replay now leaves two clean restart pages and a checkpoint with
  empty tables, naming a current LSN one wrap past the last it replayed.
  `fsck.ntfs` reports such a log as `clean` rather than `empty`.

- **A rename of a name held in an extension record keeps that name's
  namespace in the rebuilt index entry (#785, part of #662).** A rename to a
  name of another length rebuilds the parent's index entry, and took the
  old name's namespace from the base record alone. A name held in an
  extension record, such as the WIN32 half of a WIN32 + DOS pair, got the
  namespace worked out from the new name instead, so the directory and the
  file disagreed. The namespace is now read from whichever record holds the
  name.

- **A reparse point kept in an extension record is read back (#812, part
  of #665).** Since a reparse point can be written through a file's
  `$ATTRIBUTE_LIST`, it can live in an extension record, but
  `read_reparse_point_io` looked only in the base record and reported none.
  A file with a list now has its `$REPARSE_POINT` found through the list.

- **A freshly formatted volume's `$Secure` passes Slate's checker (#837).**
  `mkfs` now allocates `$Secure:$SDS` as one contiguous run from the primary
  block through the mirror, with no attribute flags, and no longer marks
  `$Secure` sparse, matching what Windows `format` writes. The sparse layout
  it used before was accepted by Windows `chkdsk` but made Slate refuse the
  whole security-descriptor inventory with `InvalidSecurity`.

- **A freshly formatted volume's `$Extend` index agrees with its children (#838).**
  `mkfs` now keys `$Extend`'s `$I30` entries for `$ObjId`, `$Reparse` and
  `$Quota` with each child's own `$FILE_NAME` times, sizes and attributes, as
  Windows `format` writes them. The zeroed keys it wrote before were accepted
  by Windows `chkdsk` but reported by Slate as `index-duplicate-information`.

- Applying a saved repair plan refuses a target that cannot flush its writes to stable storage before any write or flush, including an empty plan, and names the ordering requirement (#518, #1253).

- **A truncate by record number resizes a listed file's unnamed stream
  through the `$ATTRIBUTE_LIST`.** It used to edit the base record alone,
  so a file whose unnamed `$DATA` lives in an extension record was refused
  or had the wrong attribute resized; it now goes through the list, as the
  path-based truncate does.

- **A truncate to zero of a stream reached through the `$ATTRIBUTE_LIST`
  frees every cluster.** The stream used to keep one cluster allocated for
  no bytes; it now stays non-resident with no runs, as a truncate to zero
  leaves a file without a list.

- **A failed copy-repair copy leaves no target.** `repair_plan::copy_repair`
  and `fsck.ntfs --apply PLAN --to TARGET` copy under a hidden name beside the
  target and move the copy to the target path once it is complete and flushed,
  so a copy that fails leaves nothing there and can be run again.

- **Adding a name to an empty folder no longer damages its record, and is no longer wrongly refused.** When the folder's record had no room for the name, eight zero bytes were written past the end of its index. In some folders with an `$ATTRIBUTE_LIST`, the create reported success and saved a record without its end marker. In other folders, the create or mkdir failed with "no 0xFFFFFFFF end marker found", for example for a long name in a new folder that itself has a long name, on a volume with 1 KiB records.

- **A dropped exclusive open releases its device lock.** In-place repair now
  unlocks the device and journal explicitly, so a process the host spawns at
  the same moment cannot keep them reported as held by another process.

- The finished-phases case gives its child 90 seconds instead of 20. It runs
  twenty phases at 30 seconds each, and a busy Windows runner needs seconds to
  start the interpreter and run each phase: run 49426413981 killed the child at
  `124 != 0` with every phase inside its own deadline, so the case reported a
  timeout where the run it exists to prove was normal.

- The fixture-process deadline cases tolerate a busy Windows runner's
  interpreter start. Three runs failed with every check passing: `125 != 124`
  after `the owned fixture process did not exit after termination`, "no ready
  file", and "the descendant never started", in the `blocked dotnet` phase and in
  `test_timeout_kills_descendants_not_just_the_parent`. A 3-second phase and a
  1-second child are below what a scanned Windows runner needs to start Python,
  so the checks moved together with the runner's speed: the child's deadline is
  8 s against the descendant's 15 s marker, and the phase is 20 s against the
  leaf's 40 s marker, so the watchdog still lands after `ready` and before the
  marker in both cases, which is what those tests exist to prove.

- The job memory sampler's `start` removes the previous sampler's pid file
  before it starts its own. The wait for the file to appear therefore waits
  for the sampler it had just made; before, a start after another one returned
  at once on the old file, and `report` then stopped the pid written there — a
  dead process, or, once the kernel reused the number, one that was not the
  sampler — while the sampler this job had started kept running. The family's
  `rust-fs-xfs` run 48951861375 measured it as "the sampler N outlived the
  report" ten seconds after the report, on a pull request that changed nothing
  in the sampler. The check here no longer waits a fixed 0.3 s on `kill -0`
  either: a killed process answers `kill -0` until its parent reaps it, and a
  reused number answers for a process that is not the sampler, so `ps` decides
  and `kill -0` stays the fallback for a host with no `ps`.

- **The job memory report stops its sampler.** The sampler runs under
  `setsid` and waits on its own `sleep`, so a SIGTERM to the shell alone was
  handled only when that sleep returned, and the script guard sometimes found
  the sampler still alive after the report ("not ok the sampler N outlived the
  report"). The report now terminates the sampler's process group, and the
  process on its own where `setsid` made no new group.

- **An in-place repair refuses a journal on a partition of the whole disk it repairs, or on the whole disk holding the partition it repairs (#948).** `repair_journal::check_journal_location` compared only the journal directory's `st_dev` with the target's `st_rdev`, so a journal on `/dev/disk2s1` was accepted while `/dev/disk2` was repaired. It now resolves both devices to their whole disk, through BSD names on macOS (a raw `rdisk` is the same device as its `disk`) and through `/sys/dev/block` on Linux, and refuses the same device, a partition of the target and the disk holding the target, each naming the relationship. The relationship is the pure `repair_journal::device_relation` over `DeviceRecord` values; another disk, or another partition of the target's disk, is still accepted.

- **An in-place repair follows device-mapper and md layers from a journal to the disk it repairs (#952).** `repair_journal::check_journal_location` related the journal's device and the target only directly, so a journal on `/dev/dm-0` or `/dev/md0` built on the disk being repaired was accepted. It now follows each device down through `/sys/class/block/<name>/slaves` on Linux, recursively and a partition of a layered disk through its disk, and refuses when a device at the bottom of one stack is the same as, a partition of, or the disk holding a device at the bottom of the other, naming both devices. The resolution is the pure `repair_journal::layered_refusal` over a lookup of the devices under a device, and `repair_journal::sysfs_lower_devices` reads that lookup from sysfs. APFS containers on macOS are not followed yet (#1139).

- The memory report no longer fails a job whose runner puts no cap on the
  cgroup it samples. Where the runner caps the job at the limit the workflow
  names, the cgroup is the job; where it does not, the cgroup is a parent that
  sums every job inside it, and the figure is not this job's. Five heads failed
  that way — 4165, 4177, 4231 and 4233 MiB with every step passing, on runner
  services whose `memory.max` is `max` — while this job's own work measures
  655 MiB whole, scripts and tests together, on a host with PowerShell and
  PyYAML installed. The figure is still printed, with the reason it is not
  judged, and a job on a capped runner still fails over its limit.

- **A freshly formatted volume's `$Extend\$Quota` holds what Windows
  formats (#862).** mkfs left `$Q` empty at 4K clusters and wrote only
  the quota control entry below that, with an empty `$O`. It now writes
  what two Windows-formatted volumes hold at 4K and 1K clusters: the
  control entry (owner id 1) and the default owner's entry (owner id
  0x100, BUILTIN\Administrators) in `$Q`, and that owner's SID in `$O`,
  with each `$Q` entry's change time set to the format time, and the
  four bytes padding that `$O` entry holding 0x20 as Windows' do. A
  volume with 512-byte records, a size Windows does not format, keeps
  the control entry alone and an empty `$O`, all its record holds. A
  Windows scenario grading these volumes is #1111.

- `fs.ntfs write` reports a missing parent with the CLI contract's `not_found` kind and keeps exit 1 and its message (#1637).

- **A power cut while a directory's index block was splitting no longer hides names that were already there.** The split used to rewrite the full block in place, keeping only its lower half, before the directory pointed at the block holding the upper half; a cut between the two left those names unreachable. Both halves now go to new blocks, and the old block is left whole until the pointer to the new ones has been written. Every release that splits index blocks had the fault, from v0.5.0 through v0.10.2.
- **Listing a directory, finding a name to remove, rename or patch now follow the index from its root, not every allocated block.** A block a cut left allocated after its names moved is no longer listed twice or removed from in place of the live copy. The salvage adapter still reads every allocated block, so it keeps showing such names.

- **A log replay that was stopped and run again now leaves `$MFTMirr` matching the records it replayed.** From 0.8.0 to 0.10.2, the second run found each record already written, changed nothing, and so copied nothing to the mirror before it emptied the log: the records `$MFTMirr` holds (0 to 3, or a whole cluster's worth on large-cluster volumes) could then differ from their mirror copies. A record the log names and finds already written is now copied to the mirror when its copy there differs, and is first checked against where this volume's `$MFT` has it, so a log that is not this volume's is refused before anything is written.

- **Writing or deleting a named stream moves its file's quota charge (#851,
  part of #677).** `write_named_stream` and `delete_named_stream` changed a
  file's allocation without moving what it is charged, so on a volume with
  quota tracking on its owner's usage in `$Extend\$Quota:$Q` drifted from
  what Windows counts. Both now charge the file its MFT record, a separate
  record-sized amount for each named stream even when resident or empty,
  and the allocated size of each non-resident `$DATA` stream, and move its
  owner's usage by the difference. The resident-only named-stream writer
  uses the same accounting. Windows measurements with 1024- and 4096-byte
  file records establish the per-stream charge.

- **Rewriting, truncating or extending a file on a volume that tracks
  quotas moves its charge (#675, part of #510).** With quota tracking on,
  Windows charges each file its MFT record plus the allocated size of its
  non-resident `$DATA`, and keeps each owner's usage in
  `$Extend\$Quota:$Q`. `write_file_contents`, `write_at` and `truncate`
  changed a charged file's allocation and left both alone, so the owner's
  usage drifted from what its files held. Each now sets the file's
  `quota_charged` to its record and data allocation, and moves its owner's
  `$Q` usage by the difference, in the index root or in an index block. A
  file with an `$ATTRIBUTE_LIST` keeps its charge for now.

- **A write to a file with an `$ATTRIBUTE_LIST` moves its quota charge
  (#1092, part of #853).** The recharge after a write left any file with
  extension records at its old charge, so a stream whose first extent sits
  in an extension record could grow or shrink without its owner's
  `$Extend\$Quota:$Q` usage following. The recharge now reads each
  stream's first extent through the list, wherever it sits. Extension
  records themselves are not charged until what Windows charges for them
  is measured (#1093).

- **A write whose quota recharge cannot succeed is refused before any of
  its data lands (#1081, part of #847).** On a volume that tracks quotas,
  `write_file_contents`, `write_at` and `truncate` moved a charged file's
  charge only after its data was written, so a file whose owner had no
  `$Extend\$Quota:$Q` entry, or was charged less than the file, got an
  error back with its data already changed. The owner's `$Q` entry is now
  checked first, and such a write is refused with the file and `$Q`
  exactly as they were.

- **A file deleted on a volume that tracks quotas gives its charge back
  to its owner (#674, part of #510).** With quota tracking on, Windows
  charges each file to an owner, and `$Extend\$Quota:$Q` holds each
  owner's usage. Unlinking a file's last name, removing a directory and
  renaming over a file freed the record and left the owner charged for a
  file that was gone, which `chkdsk` reports. Each now takes the file's
  `quota_charged` off its owner's `$Q` usage, in the index root or in an
  index block. An owner with no `$Q` entry, or one charged less than the
  file, refuses the delete with nothing written. Creates do not yet
  charge a file (#676).

- Path-based readonly changes update only the addressed directory index key's readonly bit, preserving the lazy MFT `$FILE_NAME` copy and other names. Exact-head full-suite and Windows chkdsk validation remain pending.

- `fsck` and a mount that replays `$LogFile` plan the replay first, and look for Windows' hibernation on the volume both as it is and as the replay leaves it, before they write anything. A replay cut short could lose a block of the root folder, and both then refused a volume its log could repair. A `hiberfil.sys` that only the log held was not seen, and the volume was written.
- `fsck.ntfs -y` refuses a volume Windows is hibernated on whose `$LogFile` holds work, and writes nothing. It replayed the log.
- A volume is taken as not hibernated only when that is shown: the way to `hiberfil.sys` through the root folder's index was read and there is none, or its header is all zeros or begins `wake`. A folder that could not be searched read as one without it, and any header but `hibr` and `HIBR` as not hibernated.
- A saved repair plan is not applied or resumed on a volume Windows is hibernated on. `replay_logfile`, `reset_logfile`, setting or clearing the dirty flag and the other calls that write to a volume by its path, the C functions and `fs.ntfs set dirty` included, refuse one too. The `_io` building blocks below them still make no check, except `replay_logfile_io` and `reset_logfile_io`: call the new `refuse_hibernated_io` before them. `apply_plan_units` is for a new copy only, and refuses a volume that reads as hibernated.
- `fsck.ntfs -y` says on stderr, before it replays a log, that Windows hibernated on another drive cannot be seen. It asks nothing, and the report and exit status are the same.
- A folder of several index blocks on a volume whose clusters are larger than those blocks (over 4 KiB) can be read: a look-up in one failed, so every write to a volume with such a root folder was refused. Writing to a block past the first is still refused.
- A volume whose root folder is damaged where `hiberfil.sys` would be listed is not refused when `$MFT`, read whole, shows there is no such file. A refusal says what can be done. A saved plan cut while it wrote that block, or after a unit that left it unreadable, can be resumed.

- **`fs.ntfs SOURCE rescue ARCHIVE` syncs a new archive's parent directory
  before it reports success.** It reported an archive a power cut could still
  lose. A rescue whose directory cannot be synced now fails and leaves no
  archive, and so does `fs_ntfs::rescue::scan_to_path`, which left an empty
  file behind.
- **A rescue refused for its sector size creates no archive.** The command
  line left an empty file that blocked the corrected command.

- **A rescue export never replaces a destination created after its check.**
  `fs_ntfs::rescue::export_to_path` moves its finished image into place with
  `renameat2(RENAME_NOREPLACE)` on Linux, `renamex_np(RENAME_EXCL)` on macOS,
  or a hard link where neither is available, instead of a rename that
  replaces whatever is at the destination by then. A file created there
  during the export is left byte-for-byte unchanged, the export fails naming
  the destination, and no `.partial` file is left behind; where none of
  those moves works the export fails rather than replacing. The error
  manifest beside an incomplete export moves into place the same way.

- Slate's offline checker and copy-only writer no longer consume later case-table rows when they read standard input.

- **Windows lists a written symlink as a link.** Writing or removing a
  reparse point now sets or clears the reparse bit and tag in every
  directory entry of the file, as Windows does for its own symlinks.
  Before this, Windows listed a symlink this crate wrote as a plain file,
  and opening that file followed the link (#1357).

- **A write no longer leaves a change journal that does not record it
  (#479).** On a volume with an active change journal (`$Extend\$UsnJrnl`),
  this crate's writes were never appended to `$UsnJrnl:$J`, and the journal
  kept its id and its next USN, so a reader carrying on from its last USN
  (Windows Search, backup, DFS-R, antivirus) missed them with no way to
  tell. Before its first write the crate now sets `$Volume`'s `0x0008`
  flag, the mark of a writer that does not keep the journal, and Windows
  answers it on its next mount by giving the journal a new id, which tells
  every reader to scan the volume again. The journal stays active, at the
  size it was created with. A journal that cannot be retired refuses the
  write. The writes themselves are not yet recorded in the journal.

- **A Windows native fixture that stalls or fails cleans up after itself.**
  Each lifecycle phase now fails on its own once it runs past
  `FIXTURE_PHASE_TIMEOUT_SECONDS` (600 s by default), naming the phase; a
  native command that exits nonzero while populating fails the fixture; and
  on any failure the builder detaches the VHD and removes that run's partial
  image and scratch VHD, while a finished image is kept for its consumers.
  Cleanup and one recovery attempt each have their own
  `FIXTURE_CLEANUP_TIMEOUT_SECONDS` deadline (30 s by default); cleanup
  failure invalidates the image and never removes an attached scratch VHD.

- **The formatter writes the 512-byte MFT records its planner accepts.**
  `format_with_plan` failed with "system record 9 too small" for every
  plan with 512-byte records. `$Secure`'s streams now move to extension
  records through an attribute list, and `$Extend` and the root directory
  index into allocated blocks when their entries do not fit a record
  (#1295).
- **`$Extend`'s children survive a mirror of more than sixteen records.**
  With 1024-byte records at 32 KiB or 64 KiB clusters, and 512-byte
  records at 16 KiB clusters or more, the formatter overwrote
  `$ObjId`, `$Reparse` and `$Quota` with free records (#1297).

- Newly created files and directories inherit a valid descriptor from `$Secure:$SII`.
- `fs.ntfs acl show` resolves a file's security id through `$Secure:$SII`.
  It used to take the first verified `$SDS` entry carrying the id, so when
  `$SDS` held two entries with one id it could show a descriptor Windows
  does not apply, and it showed one for an id `$SII` has no entry for,
  which Windows treats as no descriptor (#1586).

- **`access_check::explain` names no privilege right for `MAXIMUM_ALLOWED` unless the request asked for it explicitly (#1586).** Windows `AccessCheck` leaves `SeTakeOwnershipPrivilege` and `SeSecurityPrivilege` out of `MAXIMUM_ALLOWED`, so the explanation of `WRITE_OWNER` and `ACCESS_SYSTEM_SECURITY` now follows the DACL, the owner rule or says unmatched, matching the decision.

- **A full `$MFT` grows on a volume whose free space is fragmented.** Growing `$MFT` for 64 more records took only one contiguous free run, so a volume with enough free clusters, none of them in one run that long, refused every new file once `$MFT` was full. Growth now takes as many runs as the free space has, zeroes each before record zero's run list names it, and gives every cluster back when it is refused. With fewer free clusters than the growth needs, the refusal is "no N free clusters for $MFT growth", reported as no space, and changes nothing.
- **An interrupted `$MFT` update preserves cluster ownership.** Growth flushes the initialized record bitmap before publishing record zero. After a primary sync or mirror failure, growth restores record zero before releasing prospective clusters. If restoring record zero fails, the clusters stay allocated and the error reports why.

### Security

- **A copy-repair target is private.** On Unix a target is created with mode
  0600 whatever its source's mode, so a copy of a volume cannot be read by
  users who could not read the source.

- **`serde_json` moves to 1.0.157, which closes two advisories.**
  RUSTSEC-2026-0649 (a `RawValue` deserialized from a `Map` skipped
  validation) and RUSTSEC-2026-0650 (a maliciously crafted `Value` could
  overflow the stack) both land on 1.0.151, which `criterion` pulls in as a
  dev-dependency, so `cargo deny --all-features check` failed every run.
  1.0.157 fixes both, and `criterion`'s `1.0` requirement already allows it.

## [0.10.2] — 2026-10-14

### Fixed

- **Reparse points and object ids are entered in their `$Extend` indexes
  (#478).** Writing a reparse point or a symlink, or an object id, never
  touched `$Extend\$Reparse:$R` or `$Extend\$ObjId:$O`, the indexes Windows
  enumerates them through and chkdsk keeps in step with them. Each write
  now adds the file's entry, a retag or a new id moves it, and removing the
  attribute, unlinking the file's last name or removing the directory takes
  it out. A second file is refused an object id another already has, as
  Windows refuses it. Only an index that still fits its `$INDEX_ROOT` is
  changed: one that has spilled into INDX blocks is refused before anything
  is written.

- **A file whose object id or reparse point sits past its index's root can
  be unlinked (#571).** Once Windows grows `$Extend\$ObjId:$O` or
  `$Extend\$Reparse:$R` past its root into INDX blocks, as it does on a
  volume with more than a handful of object ids, unlinking such a file,
  removing such a directory, or removing the attribute was refused. The
  entry now comes out wherever it sits: cut from a leaf, or, in an interior
  node, replaced by its neighbour as a directory's entries are. Putting a
  new entry into an index that has spilled is still refused, before
  anything is written.

## [0.10.1] — 2026-10-13

### Fixed

- **Unlinking a file's last name frees its extension records and their
  clusters (#565).** When ntfs-3g or Windows had spread a file's attributes
  over extension records behind an `$ATTRIBUTE_LIST`, unlinking it retired
  only the base record and freed only the clusters the base record mapped.
  The extension records stayed in use with no base, and their attributes'
  clusters stayed allocated, which chkdsk reports as orphaned segments.
  Every record the list names is now checked, retired and freed with the
  base record, and every cluster any of them maps is freed; a list naming
  a free record or another file's is refused before anything is written.

### Notes

- **0.10.0 was tagged and never published.** Its release run passed the
  whole suite and then exceeded the suite tier's output budget, so the job
  that gates `cargo publish` failed (#568). 0.10.1 is the first release to
  carry everything the 0.10.0 section lists.

## [0.10.0] — 2026-10-13

### Added

- **`chore test:cli:host`: the Windows matrix's cli steps that run on this
  machine, without the VM** (#546). Every step a `cli` scenario runs here
  before its first Windows step (`scripts/cli-oracle.sh`) used to run only in
  the Windows job, so a break in our own half first showed ten minutes into
  it. The commands and expected exits are read from
  `fs-windows-test-harness.toml` and `test-matrix.json`, so a new scenario is
  covered unedited; CI's `cli` job and `chore test` run it.

- **Linux's ntfs3 is an oracle: `chore test:kernel`** (#486). The kernel's
  own NTFS driver, a third implementation beside Windows and ntfs-3g, mounts
  volumes this crate wrote in the `fs-linux-test-harness` VM, and every path,
  size, SHA-256 and link target must match what was written, with nothing in
  ntfs3's kernel log. ntfs3 also writes a tree of its own, which this crate
  must read back byte for byte. A changed data byte must fail the
  comparison, and a dirty volume's kernel log line must reach it, so neither
  check can pass by checking nothing. The guest runs bookworm-backports'
  kernel, since Debian 12's own is built without ntfs3, and CI runs the tier
  on an x86_64 runner with KVM. The harness's tasks are `chore linux:*`.

- **A volume ntfs-3g populated, read back and written (#485).**
  `test-disks/build-ntfs-feature-images.sh populated` fills a 256 MiB
  volume at 512-byte and 4 KiB clusters the way a user's would be: a
  directory of 600 names, a compressed directory, one file with sixty long
  names, one with forty-one named streams, a sparse file, two fragmented
  files and names across UTF-16. It writes a manifest of what the mount
  reported beside each. `tests/ntfs3g_populated.rs` reads every directory,
  file and stream back against it and runs `check_io`. It then writes to a
  copy, and has ntfs-3g's `ntfscat` and `ntfs-3g.probe` read back what was
  written.

- **`fs.ntfs rm` and `fs.ntfs rmdir`** (#550). The namespace verbs the CLI
  design names, removing a file and an empty directory. A matrix scenario
  in CI's Windows job fills two directories past one index level, empties
  them with these verbs, and has Windows read the survivors back and
  `chkdsk` find the volume clean.
- **`docs/features.md`, a features page kept current by every pull request.**
  Each feature's state, the release it shipped in, its tracking issue and the
  test that checks it. The README's status, feature, "What works", "What
  doesn't work" and roadmap sections, which still called LZNT1 reads,
  attribute lists and overflowed-directory writes missing, are a short
  summary pointing to it.
- **A `$LogFile` holding `UpdateRecordDataRoot` redo is replayed** (#137).
  With quota tracking on, NTFS charges every allocation to the owner's
  `$Quota` entry in place and logs it as this operation. `fsck` and every
  read-write mount refused any log holding one; they now overwrite the
  entry's data, and leave the record's LSN where it was, as Windows does.
  A volume Windows left mid-write with quotas on, new in `test-disks/`,
  replays to what Windows' own restart produced from it.
- **The `$LogFile` capture has a workload that touches the view indexes.**
  `logfile-oracle.yml`'s `mix: views` turns quota tracking on and gives
  every file its own security descriptor, some an object id or a junction,
  and truncates some, so captures can hold the redo operations replay still
  refuses because no capture has held them (#137).

### Changed

- **fsck leaves the dirty flag set unless asked to clear it** (#519).
  `VOLUME_IS_DIRTY` asks for a check of the whole volume, which Windows'
  chkdsk makes at the next mount and this crate does not. Clearing it told
  Windows that check had been made. `fsck`, `fsck_io`, `fsck.ntfs -y` and
  the `fs_ntfs_fsck*` C functions still replay a `$LogFile` that holds
  work, but now leave the flag set; `FsckReport::dirty` says so, and
  `fsck.ntfs` exits 4 and names `--clear-dirty`. Clearing it is asked for
  with `fsck_with` / `fsck_io_with` and `FsckOptions { clear_dirty: true }`,
  `fsck.ntfs -y --clear-dirty` (`-d`, as ntfs-3g's `ntfsfix -d`), or
  `FS_NTFS_FSCK_CLEAR_DIRTY`. **Breaking:** the three `fs_ntfs_fsck*` C
  functions take a new last argument, `uint32_t flags`, and an unknown bit
  is EINVAL; `FsckReport` gains `dirty`.

- **The Windows test VM is fs-windows-test-harness's QEMU guest, and the
  VMware driver is gone.** `HARNESS_REF` moves to v4.4.0, whose persistent
  Windows ARM64 guest runs under QEMU on Linux ARM64 (KVM, a Raspberry Pi 5
  among them) and on Apple Silicon (HVF). `chore vm:up`, `vm:status` and
  `vm:down` run the harness's `scripts/local-vm.py` in place, `chore
  vm:setup` provisions the guest, and every task that reaches it runs inside
  `scripts/vm.sh exec`, where `ssh` and `scp` are the guest's and no other
  run can use it at the same time. `vmrun`, the trove password and SSH
  agent, `VM_VMX`, `VM_STATIC_IP`, `vm:address` and `vm:network` are
  removed. `.test-env` names `VM_HOST=fswth-local`, an empty `SSH_KEY`, and
  `VM_STATE` for a guest outside the harness's default state directory.
- **`chore vm:setup` provisions the QEMU guest end to end.** Measured on it,
  `scripts/setup-windows-vm.ps1` needed five changes:
  - The guest's Windows 11 IoT Enterprise LTSC has no Microsoft Store, so
    no winget. It is installed from winget-cli v1.29.380's release, every
    file pinned by SHA-256. winget's catalogue is provisioned the same way,
    because over SSH winget's own per-user install of it fails with
    `0x80073D19` ("a user was logged off").
  - Git, which clones `rust-img-vhd`, comes through winget too.
  - The test work paths are excluded from Defender's real-time scanning:
    with them scanned, LLVM-MinGW's ~9,000 files unpacked at 1.6 a second,
    against 18 a second without.
  - `rust-img-vhd` is built at `IMG_VHD_REF`, as CI builds it, with
    `--locked`, and with rustup's default host set to gnullvm, so its
    `rust-toolchain.toml` does not pick MSVC. It used to build the default
    branch, which needed a `rust-fs-core` checkout beside it that was never
    there.
  - A failed clone or `cargo install` stops the setup. It printed "Setup
    complete" over both.
- **`cargo install` puts only `rust-fs-ntfs` on PATH.** `rust-ntfs`, the
  Windows test matrix's driver, is built only with the test-only `harness`
  feature, so neither `cargo install rust-fs-ntfs` nor `--features cli`
  installs it beside the tools. The matrix, the test tiers and clippy build
  with the feature, and `tests/one_binary_on_path.rs` holds the manifest to
  one installed binary (#452).
- **The family's scripts run in place from rust-fs-core, and this repository
  keeps no copy.** `scripts/core.sh` and `scripts/tier.sh` are gone; CI and
  chores run `../rust-fs-core/scripts/NAME.sh` at the pinned version
  (rust-fs-core 0.3.3, #212).
- **The Windows jobs build the VHD writer from its own checkout, at
  rust-img-vhd v0.6.1, with `--locked`.** No `rust-fs-core` is cloned beside it
  any more, so the writer is built against the core it was tested with, not
  the one this repository pins (#462).
- **The tier budgets are a data file.** The measured table that lived inside
  the old `scripts/tier.sh` is `scripts/tier-budgets.txt`, with its
  measurements, and rust-fs-core's runner reads it (`tier.sh --refuse-skips
  TIER -- COMMAND`).
- **A release's notes are its CHANGELOG section**, and a tag the CHANGELOG
  does not describe stops before anything is published (rust-fs-core#209).

### Fixed

- **A volume Windows is hibernated on is refused for writing** (#137).
  Hibernation and Fast Startup save the running kernel, NTFS's cached
  metadata included, in `hiberfil.sys`, and the next boot resumes from it,
  so Windows would not see anything written in between. Nothing read the
  file, and since the log cannot tell this case from a crash, a read-write
  mount or `fsck` replayed the log and wrote to the volume. Both now refuse,
  with nothing written, when `hiberfil.sys` begins `hibr` or `HIBR` or is
  too short to hold its header, as ntfs-3g does.

- **A read-write mount replays a log holding work only when asked** (#137).
  Windows leaves a `$LogFile` holding work after a Fast Startup shutdown or
  a hibernation as well as after a crash, and in the first case it resumes
  from what it cached and does not see a replay's changes. Only
  `hiberfil.sys` tells them apart, and only on the volume Windows boots
  from. So `Filesystem::mount_rw`, `fs_ntfs_mount`, the writable
  `fs_ntfs_mount_with_callbacks`, `fs_ntfs_mount_rw_with_fs_core_device`,
  the path-based writers and `fs.ntfs` refuse such a log, with nothing
  written, and name `fsck.ntfs -y`. The replay is asked for with `fsck`,
  `Filesystem::mount_rw_replaying_log`, or the `_replaying_log` variant of
  each C ABI mount.

- **A replay stopped after any write is safe to run again** (#137). An
  undo applied twice is not undone once: undo stamped a block with the
  undone record's older LSN, so a rerun rolled it back again, and on a
  volume Windows left mid-write a stop from the 70th write on left an index
  block with a name entered twice. Undone blocks now carry one past the
  log's last LSN, which a rerun leaves alone. And emptying the log erased
  its restart pages first: a stop after that left records no replay could
  read, and the volume could no longer be written. The restart pages are
  now marked clean first, as Windows marks them on a clean dismount, then
  the records are erased, and the restart pages last.

- **`$MFTMirr` on large clusters is what Windows writes (#481).** When a
  cluster holds more than four MFT records, the mirror now declares and
  holds a whole cluster of them, as Windows' formatter does: 64 records at
  64 KiB clusters, where it held four. The records it covers past the
  sixteen system ones are formatted as free records rather than left as
  zeros, every write to a record the mirror holds updates the mirror, and
  `fsck.ntfs` compares as many records as the mirror declares. ntfs-3g no
  longer warns about zero records reading such a volume.

- **A replay through callbacks that cannot flush is refused** (#518). A
  `$LogFile` replay is safe only if the replayed metadata reaches the disk
  before the log says it is clean. The read/write callback pair
  (`FsNtfsBlockdevCfg`) has no flush callback, so
  `fs_ntfs_mount_with_callbacks_replaying_log` and
  `fs_ntfs_fsck_with_callbacks` now refuse a log holding work, and the
  latter a dirty-flag repair, with nothing written, and name the route that
  can flush: an fs-core device from `fs_core_device_from_callbacks` with a
  flush callback. `BlockIo::can_sync` says which backends reach stable
  storage.

- **Unlinking one of a file's names no longer breaks its attribute list.**
  A file with several names, whose record carries an `$ATTRIBUTE_LIST`
  (ntfs-3g and Windows add one once the names outgrow the record), lost the
  `$FILE_NAME` from its base record while the list still named it, and the
  unlink returned `Ok`. It is now refused before anything is written, as
  adding or removing any other attribute of such a record already was
  (#468).

- **A change to a directory whose index root is in an extension record is
  refused for the attribute list.** ntfs-3g leaves a large directory's
  `$INDEX_ROOT` in an extension record behind an `$ATTRIBUTE_LIST`. The
  readers follow the list (#471), but creating, unlinking or renaming in
  such a directory failed with "no $INDEX_ROOT on parent". It is now
  refused before anything is written, saying the record carries an
  `$ATTRIBUTE_LIST` this crate does not maintain, as every other change to
  such a record is (#468).

- **`check_io` finds a record whose attributes are malformed** (#515). It
  read each in-use record's header and stopped there, so a resident value
  past its attribute, attributes out of type order, an id the header never
  handed out, a chain not ending where the header says, or a run list that
  disagrees with its VCNs was reported clean while this crate's own reader
  and ntfs-3g refused the file. It now walks each record's attributes and
  reports a bad record; the volumes Windows wrote stay clean.
- **A name is created exactly when Windows would create it** (#498).
  `NUL`, in any case, was created as a file, and a Win32 program then opens
  the NUL device under that name. Create, mkdir and rename now refuse it
  with `EINVAL`. The rule follows Windows rather than Microsoft's naming
  page: measured on Windows 10.0.26100, `CON`, `COM1`, `LPT1` and `nul.txt`
  become files through a full path, so they stay allowed. CI measures the
  running Windows' verdicts and grades the crate against them.
- **An EA name is stored as Windows stores it** (#482). `write_ea` kept the
  caller's case, and NTFS stores a name set through Windows' `NtSetEaFile`
  upper-cased: Windows, given `user.a`, stores `USER.A`. Names are now
  stored upper-cased, so `list_eas` and `fs_ntfs_list_ea_keys` report
  `USER.A` for an EA written as `user.a`; lookups were and stay
  case-insensitive. A Windows-authored fixture grades it.
- **A rename whose new name sorts into another slot of the directory index
  moves the entry there** (#466). A same-length rename wrote the new name
  over the old one in place, so `d` renamed to `a` beside `b` and `c` sat
  after `c`, where no lookup -- this crate's, ntfs-3g's or the kernel's --
  looks: the rename returned `Ok` and the file could no longer be found by
  name. The entry is now taken out and inserted again, keeping its times,
  sizes and flags, and each step is undone if a later one fails. An entry
  in an interior node of the index is refused instead, as an unlink of one
  is (#495), with nothing written.
- **Stream names and file attributes Windows refuses are refused.** A named
  stream's name passes the same checks as a file name, so `a:b`, `x:$DATA`, a
  NUL inside, or a trailing space or period is refused rather than written
  where no Windows API can reach it (#497). `set_file_attributes` changes
  only the bits `SetFileAttributes` can, and refuses DIRECTORY, SPARSE_FILE,
  REPARSE_POINT, COMPRESSED, ENCRYPTED and the reserved bits (#502).
- **A `$DATA` run list split across MFT records is read** (#473). A file
  whose mapping pairs continue in an extension record -- a heavily
  fragmented file on a long-lived Windows volume -- was refused by every
  read and by `stat`. Its segments are now stitched together in VCN order,
  and segments that leave a gap or end short of the allocated size are
  still refused.
- **`fsck.ntfs` accounts for every cluster** (#517). `check_io` never
  compared `$Bitmap` with the clusters files use, so a volume with leaked
  clusters, clusters a file holds marked free, two files sharing a run, or a
  run past the volume's end was reported clean. It now collects the run
  list of every non-resident attribute in every in-use MFT record and
  reports each of the four by kind, with `cluster_allocation` among the
  report's `checks` and the clusters compared under `scanned`. Over a log
  that holds work the comparison waits for the replay, since `$Bitmap` and
  the run lists disagree until then. The features page no longer says
  `check_io` checks every index: it checks none (#515). `CheckFinding` has
  six new variants and `CheckReport` a `clusters_scanned` field.
- **A write with no read-write mount before it replays the log first, or
  is refused** (#137). `Filesystem::mount` followed by a mutator,
  `write::create_file` and every other path-based mutator in `write`, and
  `fs_ntfs_create_file` and the other C ABI functions that take an image
  path, wrote without the check a read-write mount runs. On a volume
  Windows left mid-write, the new file took an MFT record Windows' restart
  gives to a file of its own, so when Windows later replayed its log one of
  the two was lost. Each now replays a log holding work first, and refuses
  a dirty volume or a log it cannot replay in full, with nothing written.
- **Every write to a metafile is refused before anything is touched (#499).**
  Records 0 to 23 other than the root, and `$Extend`'s children, are refused
  with `EPERM` by every mutating entry point: unlink, remove, rename (as
  source or as the name replaced), truncate, grow, every content, stream,
  EA, reparse, object id, attribute, time and security write, link, and a
  create or mkdir into `$Extend`. `$Volume` and `$BadClus` could be
  unlinked, `$UpCase` truncated and every metafile renamed, and an unlink
  of `$MFT` was refused only after the record and index had changed.
- **A host's directory listing leaves the NTFS metafiles out** (#499).
  `Filesystem::read_dir` and `fs_ntfs_dir_open` listed `$MFT`, `$LogFile`,
  `$Volume` and the rest, which Windows does not enumerate and ntfs-3g
  hides. Both now leave records 0 to 15 out, as the CLI's `ls` does; a
  metafile is still found by name.
- **A new file is never given one of the reserved records 16 to 23.** The
  search for a free record wrapped round to 0 once every record from 24 up
  was in use, so on a volume whose `$MFT:$Bitmap` leaves them clear, as
  Windows' does, a file landed in record 16. It now grows `$MFT` instead,
  as Windows and ntfs-3g do.
- **Named streams are matched by name under `$UpCase`** (#494). Writing
  `s1` to a file holding `S1` made a second stream, where Windows treats
  the two as one. Writes, deletes and reads now address the stream whose
  stored name collates equal, and keep its spelling.
- **Every write to a metafile is refused before anything is touched (#499).**
  Records 0 to 23 other than the root, and `$Extend`'s children, are refused
  with `EPERM` by every mutating entry point: unlink, remove, rename (as
  source or as the name replaced), truncate, grow, every content, stream,
  EA, reparse, object id, attribute, time and security write, link, and a
  create or mkdir into `$Extend`. `$Volume` and `$BadClus` could be
  unlinked, `$UpCase` truncated and every metafile renamed, and an unlink
  of `$MFT` was refused only after the record and index had changed.
- **Writes advance the times of what they change** (#493). No write
  touched `$STANDARD_INFORMATION`'s times, so a rewritten file, or a
  directory a file was created in, looked unchanged to backup and sync
  tools. Path-based writes now stamp the file's modified and change times,
  entry changes stamp the directory's, and a rename or link stamps the
  file's change time; the record-number primitives leave times to the host.
- **Three on-disk fields are multiplied only by checked arithmetic.** A
  boot sector's `total_sectors` (#475), `$MFT:$Bitmap`'s value length
  (#476) and a log record's `target_vcn` in replay (#507) were multiplied
  raw: a panic in a debug build, and in release a wrapped product that sized
  the volume wrongly, let `$MFT` hand out a record in use, or named the wrong
  record for a replayed block. Each overflow is now a refusal, and
  `$MFT:$Bitmap`'s length is first bounded by the clusters its runs hold.
- **A directory whose `$INDEX_ROOT` is in an extension record can be read**
  (#471). The directory readers took `$INDEX_ROOT` from the base record
  only, so a directory whose attributes outgrew it -- one long name, or
  many hard links -- answered "$INDEX_ROOT:$I30 not found" to a listing and
  to every lookup inside it. They now take the index attributes from
  wherever `$ATTRIBUTE_LIST` puts them.
- **A directory entry carries the size of the file it names** (#506). Every
  `$I30` entry duplicates the file's data size and allocated size, and
  Windows lists a directory from that copy. It was written at create time
  and never again, so every file this crate wrote listed on Windows as 0
  bytes. Each path-based write that changes a file's size now refreshes the
  entry for every name the file has. A host writing by record number calls
  the new `refresh_directory_entry_sizes_io` when it is done with the file,
  as Windows refreshes on the last close.
- **Positional writes start, grow and extend a file** (#500). `write_at`
  and `fs_ntfs_write_file` took only a non-resident `$DATA` inside its
  length, so the first write to every new file, every write to a small one
  and every append failed, and `truncate` and `grow` refused resident
  files. A resident value is now spliced and written back, promoted when it
  outgrows the record, and a non-resident one grown to the write's end,
  leaving any gap as zeros.
- **A path that differs in case from the stored name renames the stored
  name** (#491). Rename looked the record's `$FILE_NAME` up by the caller's
  spelling, so renaming `FILE.TXT` through `/d/file.txt` left the record
  saying `FILE.TXT` under a renamed index entry, a file the Linux kernel
  cannot open. A case-only rename spelled like its target did nothing. The
  name as stored is used throughout.
- **A refusal names the operation that was refused** (#501). `rmdir`,
  `unlink` and `remove` of the root said "cannot rename root", and
  unlinking a directory said rmdir was not implemented. Each now names its
  own operation, and the unlink refusal points at `rmdir` as it is.
- **A directory past one index level can be emptied and removed** (#495).
  An entry of an interior index node could not be unlinked, and rmdir
  refused any directory with `$INDEX_ALLOCATION`, so such a directory could
  never be emptied nor removed. An interior entry is now replaced by its
  in-order neighbour, as a B-tree does, and rmdir removes a directory whose
  every index block is empty and gives their clusters back.
- **Header fields other fields depend on are checked before they are
  trusted.** An MFT record whose `bytes_allocated` is not the record size is
  refused, as ntfs-3g refuses it, rather than served (#509). A boot sector
  whose index block size is not a power of two between one sector and 64 KiB
  is refused, so `mkdir` no longer builds directories this crate cannot read
  back (#508). An INDX insert bounds every entry by the header's
  `index_length`, and refuses rather than slicing past it (#477).
- **Named streams are inserted in collation order (#467).** Within a type, a
  new attribute goes where its name sorts, case-insensitively under the
  volume's `$UpCase` and then case-sensitively, rather than after every other
  of its type. ntfs-3g and Windows stop looking once they pass an attribute's
  slot, so a stream written after one that sorts later was one they could
  not find.
- **A record with an `$ATTRIBUTE_LIST` gets no attribute added or removed**
  (#468). The list names every attribute a file has and where, and this
  driver does not maintain it: a stream added to such a file went into the
  base record with no list entry, unreadable by ntfs-3g, while the write
  returned `Ok`. Adding or removing an attribute on such a record is now
  refused with `EPERM` before anything is written; a rewrite in place still
  works.
- **A symlink is written in Windows path syntax and read back in POSIX
  syntax** (#505). Targets were stored verbatim, with `/` separators and a
  POSIX absolute path marked absolute, which neither Windows nor ntfs-3g
  can resolve; and a Windows link's relative target came back with `\`
  separators. Targets are written as Windows writes them -- `\??\X:\…`
  for a drive, relative otherwise, a `/`-rooted target as a path from the
  link's volume root -- and a relative target reads back with `/`.
- **A transient HTTP 5xx from the chore release download no longer fails a CI
  job.** Every chore download in `ci.yml`, `fuzz.yml` and `release.yml`
  retries up to five times on any error.
- **A rename gives the new name the namespace create would** (#492). A
  rename kept the old name's `$FILE_NAME` namespace, so `file.txt` renamed
  to `longer_name.txt` stayed `WIN32_AND_DOS`, which chkdsk rejects on a
  name that does not fit 8.3. The record and the index entry now both take
  POSIX, or WIN32_AND_DOS for an 8.3 name; one half of a WIN32 + DOS pair
  keeps its namespace.
- **A file's contents can be replaced again once they are non-resident**
  (#470). `write_file_contents` promoted a file that outgrew its record,
  and then refused every later rewrite of it with "$DATA is already
  non-resident": the second save of any file over about 700 bytes failed.
  A non-resident file is now resized in place and written over.
- **A `$LogFile` whose checkpoint names no start is replayed** (#137). The
  first checkpoint NTFS writes after its log was emptied (by `chkdsk /L`,
  say) has nothing before it to start from: its start of checkpoint is 0
  and it dumps no tables. Replay read that 0 as an LSN and refused the log;
  analysis now starts at the checkpoint itself, as Windows' restart does on
  the volume new in `test-disks/`.
- **A refused named-stream rewrite leaves the stream as it was** (#469).
  When the new contents had to go non-resident, the existing stream was
  deleted first, so a rewrite refused for want of record space or of free
  clusters returned `Err` with the stream already gone. The stream is now
  replaced in place, and its old clusters are freed only after the new
  attribute is written.
- **Listing a file's named streams follows its `$ATTRIBUTE_LIST`** (#472).
  Only the base record was walked, so a file whose streams spilled into
  extension records listed some of them, with no error. The listing now
  names every stream the attribute list holds, each once.
- **`chore test:scripts` passes under a developer's own `.test-env`.**
  chore exports that file into every task, and `run-matrix-test-env.sh`
  passed its `HOST_IMAGE_DIR` (the README suggests `/tmp`) on to the
  sandboxed run, which failed the case that names none. The test clears the
  developer's settings, and checks that nothing reaches them.
- **A rename to another length works in a directory with INDX blocks**
  (#474). It was refused whenever the parent had `$INDEX_ALLOCATION`, which
  the root of every new volume has. The entry is now taken out of the index
  and the new one inserted where it sorts, each step undone if a later one
  fails.
- **`set_security_id` refuses an id with no descriptor in `$Secure:$SII`**
  (#503). Any 32-bit value was written, and Windows applies no descriptor
  to a file whose id `$SII` does not hold. Such an id is now refused with
  `InvalidInput`, before anything is written.

### Breaking

This release is **0.10.0**, not 0.9.1: the change below, and the C ABI's
new `flags` argument to the `fs_ntfs_fsck*` functions (#519, under
Changed), break code written against 0.9.0.

- **`fsck::CheckFinding` has six new variants, and `fsck::CheckReport` a
  new public field, `clusters_scanned`** (#517): what `check_io` finds when
  it accounts for every cluster against `$Bitmap`. A `match` on
  `CheckFinding` without a wildcard arm, or a `CheckReport` literal naming
  every field, no longer compiles.

## [0.9.0] — 2026-10-06

### Changed

- **Published as `rust-fs-ntfs`, the repository's name.** The crate was `am-fs-ntfs`
  until its last version, which stays on crates.io pointing here. A
  dependent changes one line in `Cargo.toml`; the import (`fs_ntfs`) and the C symbols are unchanged.
- **Depends on `rust-fs-core` 0.3.0**, the same library under its new name.

## [0.8.0] — 2026-10-06

### Renamed

- **The last version published as `am-fs-ntfs`.** The crate is renamed to
  `rust-fs-ntfs`, the repository's name; every later version is published under
  that name only, starting at 0.9.0. The description and the README say where
  the crate went. The import is unchanged: `use fs_ntfs::...` keeps working.


### Breaking

The next release is **0.8.0**, not 0.7.1: the change below breaks code
written against 0.7.0, and `chore check:semver` refuses it otherwise.

- **`mft_bitmap::MftBitmap` has a new public field, `records`** (#415):
  how many records `$MFT`'s `$DATA` holds. A struct literal naming every
  field no longer compiles. Free-record search and counting stop at
  `MftBitmap::record_limit()`, the smaller of that and the bitmap's
  length, because Windows sizes `$MFT:$Bitmap` far ahead of `$MFT`.
  `fs.ntfs info`'s `mft_total_records` reports the same limit, so it
  moves when `$MFT` grows and agrees with `mft_free_records`.

### Changed

- **The release tarball is packaged by rust-fs-core's `release-cli`
  workflow** (#428), the family's one copy, in place of this repository's
  `scripts/package-cli.sh` and its own package and attach jobs. The
  tarballs keep their names and layout. Their build-provenance attestation
  is now signed by core's workflow, so a download is checked with
  `gh attestation verify <tarball> --repo christhomas/rust-fs-ntfs
  --signer-workflow antimatter-studios/rust-fs-core/.github/workflows/release-cli.yml`.

### Fixed

- **A transaction the checkpoint lists as open is rolled back too, and
  `InitializeFileRecordSegment` leaves the bytes past its data alone**
  (#137). A checkpoint whose transaction table listed an open transaction
  was refused. Such a transaction is now open from the start of analysis,
  with its last LSN taken from the table, and is undone with the rest.
  Undoing a deallocation, Windows' restart logs a 24-byte
  `InitializeFileRecordSegment` that rewrites only the record's header.
  Replay used to zero the whole record first, which left the record with
  no attributes. Now it overwrites only what the data covers, and zeroes a
  block only when that block never read as a record. The new fixture
  `test-disks/windows-interrupted-open-at-checkpoint*` (logfile oracle run
  37173622839, snapshot 4) is replayed by `fsck` and by
  `Filesystem::mount_rw` to Windows' own recovery, record 2559 included.
- **A transaction the log ends inside is rolled back, as Windows does**
  (#137). Replay refused any volume whose `$LogFile` stopped before a
  transaction's `ForgetTransaction` ("undoing it is not implemented").
  Each such transaction's records are now undone after redo, newest first
  along their undo-next chain, whether or not their changes reached the
  disk. The new fixture `test-disks/windows-interrupted-undo*` (logfile
  oracle run 37077655517, snapshot 3) is replayed by `fsck` and by
  `Filesystem::mount_rw` to Windows' own recovery. The record the
  rollback rewrites holds what Windows' recovered log says it held after
  restart. Windows' compensation records there carry, byte for byte, the
  undo data replay applies.
- **A tail copy of the page a record ends on is read as that page**
  (#137). A tail copy names its home through its last LSN, the record
  that ends on it; when that record started on the page before, replay
  filed the copy under the earlier page. It then either clashed with that
  page's own tail copy ("two different tail copies ... are equally new")
  or left the record's end unread ("no valid copy ... holds LSN"), and
  refused volumes Windows recovers. Such a copy is now placed on the page
  the record ends on, found from the record's length. The new fixture
  `test-disks/windows-interrupted-tail-continuation*` (logfile oracle run
  37161976800, snapshot 6) is replayed by `fsck` and by
  `Filesystem::mount_rw` to Windows' own recovery. Every snapshot of runs
  37161976800 (4 KiB clusters) and 37161978435 (1 KiB) that holds work now
  replays.
- **A `$LogFile` written on clusters smaller than a page is replayed**
  (#137). On 512-byte to 2 KiB clusters NTFS still logs 4 KiB pages, so
  a dirty page names several clusters, and replay refused every such log
  ("a dirty page spanning more than one cluster"). The checkpoint's dirty
  page table now carries an LCN per cluster, with 0 for one not yet
  mapped; a record's own LCNs, which run only as far as it writes, must
  agree with it; and each cluster of a page is looked up by its own VCN,
  because a record names the VCN of the 1 KiB MFT record or index block
  it changes, which may sit in the middle of its page. A block that would
  span clusters that do not follow each other on disk is refused. The new
  fixture `test-disks/windows-interrupted-small-cluster*` (logfile oracle
  run 37077655517, snapshot 8, 1 KiB clusters) is replayed by `fsck` and
  by `Filesystem::mount_rw` to Windows' own recovery: every file, MFT
  record, index block and bitmap. Of that run's eight snapshots, seven now
  replay; the eighth holds an open transaction, which needs undo.
- **`format_filesystem` formats volumes with 1024-byte MFT records**
  (#436), the size Windows formats with. The root directory's twelve
  system entries do not fit a resident `$INDEX_ROOT` in a record that
  small, so the format was refused with "system record 5 too small".
  When they do not fit, the root now carries one LAST entry routing to an
  `INDX` block at VCN 0 that holds them, with `$INDEX_ALLOCATION:$I30`
  and `$BITMAP:$I30` beside it and the block's clusters allocated in
  `$Bitmap`, as Windows lays it out. Records that hold the resident root,
  4096 bytes included, are formatted exactly as before.

- **A `$LogFile` holding `SetIndexEntryVcnAllocation` redo is replayed**
  (#137). The operation points an entry inside an index block at another
  child block; replay refused any log holding one, which was the first
  refusal on most snapshots the logfile oracle captured once directories
  grew past a few index blocks. It now writes the child VCN into the
  entry's last 8 bytes, as `SetIndexEntryVcnRoot` does in the root. A
  volume Windows left mid-write with such a log, new in `test-disks/`,
  replays to exactly what Windows' own restart produced from it.
  That volume also settled one more redo semantic: an
  `UpdateResidentValue` whose redo is shorter than the bytes it replaces
  at the value's end shrinks the value, as when a directory's index root
  drops its child VCN.

- **A directory keeps taking names after its index root fills** (#432).
  Once a directory's index had split into index blocks, each leaf split
  added a routing entry to the resident `$INDEX_ROOT`, and when the MFT
  record could hold no more of them the next create failed with
  "exceeds record capacity" — after about 119 names on a volume with
  Windows' 1024-byte records. A full root now hands its entries down to a
  new index block and keeps one entry routing there, and a full interior
  index block splits like a leaf, so the index gains levels as NTFS's own
  does. The ceiling is now the directory's resident `$Bitmap:$I30`, 64
  index blocks.

- **A `$LogFile` that wrapped is replayed** (#137). When the log's writer
  passed its last page and went on at the first page of its record area
  between the last checkpoint and the stop, the replay refused the log;
  it now follows the log across its end. Three volumes Windows left
  mid-write with wrapped logs, new in `test-disks/`, replay to exactly
  what Windows' own restart produced from them. Making them settled three
  more of Windows' redo semantics:
  - `DeallocateFileRecordSegment` also increments the record's sequence
    number.
  - `DeleteIndexEntryAllocation` leaves the bytes past the block's new
    end as they were, rather than zeroing them.
  - A log that grows `$MFT` names records past the `$MFT` on disk. They
    are checked against `$MFT` as the replay leaves it, where they used
    to be refused as "not mapped".

- **`fs.ntfs`'s writing verbs no longer write over a `$LogFile` holding
  work.** They checked only the dirty flag, which Windows 8 and later leave
  clear after an unclean shutdown, so `fs.ntfs write` on such a volume
  wrote on metadata missing changes the log had committed, and left the
  log to be replayed over the result (#137). They now replay it first.

### Added

- **`$LogFile` is replayed** (#137). `fsck` (and `fsck.ntfs -y`) no longer
  refuses every log that holds work: it runs NTFS's restart -- analysis
  from the last checkpoint, then redo from the oldest dirty page to the
  log's last record -- writes the result, mirrors any of the first four
  MFT records it changed, and only then empties the log, which the volume
  no longer needs. `fsck::replay_logfile` / `replay_logfile_io` do the
  same alone. The whole replay is planned in memory first; a log it
  cannot replay in full is refused with nothing written. Checked against
  Windows itself: on both volumes Windows left mid-write
  (`test-disks/windows-interrupted-{1,6}`), every MFT record, every index
  block and `$MFT`'s bitmap match what Windows' own restart produced from
  the same image, every file Windows listed afterwards reads back at its
  size and hash, and the Windows job's `cli` matrix runs chkdsk on the
  replayed images. Not yet: undo of unfinished transactions, operations
  those logs did not hold, and logs that wrap during replay -- each
  refused.
- **A read-write mount replays `$LogFile`** (#137), as Windows does when
  it mounts a volume, where it used to refuse a log holding work and send
  the caller to `fsck`. Every read-write entry point -- `fs_ntfs_mount`,
  `fs_ntfs_mount_with_callbacks` with a write callback,
  `fs_ntfs_mount_rw_with_fs_core_device`, `Filesystem::mount_rw` and
  `fs.ntfs`'s writing verbs -- runs the same replay `fsck` does, through
  the new `fsck::prepare_rw_mount_io`, before anything else is written. A
  log that cannot be replayed in full is still refused with nothing
  written, and so is a dirty volume, which is not replayed first. On both
  volumes Windows left mid-write, each entry point reaches the metadata
  Windows' own restart did; two new `cli` matrix scenarios have Windows
  grade a volume replayed at mount and then written to.
- `fsck.ntfs` reports a log holding work as a problem (`"kind":
  "logfile"`, exit 4), and `-y` replays it. It used to exit 0 over such a
  log whenever the dirty flag was clear.

## [0.7.0] — 2026-10-02

### Breaking

This is **0.7.0**, not 0.6.1: each change below breaks code written
against 0.6.0, and `chore check:semver` now refuses a pull request whose
public-API break the version does not declare (#399).

- **`fsck` decides from `$LogFile` on every volume and never writes it**
  (#376). It used to overwrite the log with `0xFF` on any volume whose
  dirty flag was clear, whatever the log held -- discarding the record of
  an unclean shutdown on a volume hibernated or shut down with Fast
  Startup, which leaves the flag clear. Now a log that may hold
  transactions is refused before anything is written, dirty or not; an
  empty or clean log is left as it is; and the dirty flag is cleared if
  set. `fsck::reset_logfile` stays, for a volume made consistent by other
  means. What that changes for callers:
  - **C ABI:** `fs_ntfs_fsck`, `fs_ntfs_fsck_with_callbacks` and
    `fs_ntfs_fsck_with_fs_core_device` lose their `uint64_t
    *out_logfile_bytes` parameter -- the count would always be 0.
    `fs_ntfs_fsck(path, out_dirty_cleared)`; the other two end
    `(..., progress_ctx, out_dirty_cleared)`. A caller built against the
    old header fails to compile rather than passing its pointers one slot
    off.
  - **Progress phases:** `reset_logfile` is no longer emitted by fsck.
    The phases are `check_logfile` (0/1, 1/1) then `clear_dirty` (0/1,
    1/1).
  - **Return value:** fsck on a volume whose flag is clear but whose log
    records work now fails (`-1`, `Err`) instead of succeeding.
  - **Rust:** `FsckReport.logfile_bytes: u64` is replaced by
    `FsckReport.logfile: LogfileState` (`Empty` or `Clean`), and
    `FsckReport` is no longer `Copy`.
- **The Rust API's errors are `fs_ntfs::error::Error`, not `String`**
  (#382). Every function in `read`, `write`, `fsck`, `mkfs`, `index_io`,
  `mft_io` and the other modules that returned `Result<_, String>` returns
  `Result<_, Error>`: the message, character for character as before, and a
  `Kind` saying what went wrong. `Error` derefs to `str`, compares equal to a
  `&str`, and converts into a `String`, so code that reads the message
  mostly reads it unchanged. The `BlockIo` trait still speaks `String`, and
  a `String` error converts to `Kind::Io`. The facade's `Error` is
  unchanged.

### Fixed

- **A read-write mount refuses a volume whose `$LogFile` may hold
  transactions, dirty flag or not** (#137). `Filesystem::mount_rw`,
  `fs_ntfs_mount`, `fs_ntfs_mount_with_callbacks` with a `write` callback
  and `fs_ntfs_mount_rw_with_fs_core_device` checked only the dirty flag,
  which Windows 8 and later leave clear after an unclean shutdown, recording
  it in the log alone. Both volumes Windows left mid-write
  (`test-disks/windows-interrupted-{1,6}`) were opened for writing, and the
  mount's version upgrade wrote over metadata whose committed changes were
  still only in the log. They are now refused before anything is written;
  a read-only mount is still allowed.
- **The errno is decided where the error is raised, not read out of its
  message** (#382). `fs_ntfs_last_errno` used to be inferred by searching
  the message for "not found", "already exists", "full", "invalid" and the
  like, and many messages quote a name the caller chose, so the name decided
  the errno: creating `x` under a regular file called `already exists`
  reported EEXIST, `full` ENOSPC and `invalid` EINVAL, not ENOTDIR, and a
  lookup through a regular file reported whatever the next component's name
  suggested. Every raise site now names its kind, so the name no longer
  counts; each site keeps the errno its own wording used to give it. Words
  in a function's name no longer count either: `fs_ntfs_read_si_full`'s NULL
  arguments were ENOSPC and are EINVAL.
- **Errnos that followed their message's wording follow the failure**
  (#394). A full volume ("no contiguous free run of N clusters") is ENOSPC,
  not EIO. Hard-linking a directory and renaming the root are EPERM, not
  EIO; the first says "refusing", which the old search for "refuse"
  missed. A volume missing metadata every file or directory has --
  `$STANDARD_INFORMATION`, `$INDEX_ROOT:$I30`, `$INDEX_ALLOCATION:$I30`,
  `$Bitmap:$I30`, or a VCN or record its run list does not map -- is EIO,
  not ENOENT, which said the name did not exist. A corrupt run list, LZNT1 chunk, EA list or index node is
  EIO, not EINVAL, which blamed the caller's arguments.
- **ENOTEMPTY is the platform's** (#382). It was hard-coded to 66, macOS's
  value; Linux's is 39, so a Linux caller never saw ENOTEMPTY. Every errno
  now comes from `libc` for the platform the crate is built for.
- **`fs_ntfs_last_errno` is 0 after a successful call** (#381). Every entry
  point resets it on entry, so a clean end of directory reads as errno 0
  even on a thread where an earlier lookup failed; before, the errno of the
  thread's last failure stayed until the next one. The message is kept until
  the next failure. The calls that returned their failure sentinel without
  recording anything -- a NULL argument or a non-UTF-8 path to
  `fs_ntfs_stat`, `fs_ntfs_dir_open` and `fs_ntfs_read_file`, a NULL
  argument to `fs_ntfs_get_volume_info{,_v2}`, a NULL iterator to
  `fs_ntfs_dir_next` and `fs_ntfs_dir_skipped` -- now record EINVAL, as does
  a `fs_ntfs_read_file` length past `isize::MAX`, which read as EIO.

## [0.6.0] — 2026-09-30

### Added

- **The command-line tools are one multi-call binary, `rust-fs-ntfs`,
  behind a new `cli` cargo feature.** It dispatches on the name it was
  started under: `mkfs.ntfs ...` and `rust-fs-ntfs mkfs ...` are the same
  program, and the repository-named form is the one nothing else on PATH
  can shadow. The static library gains no dependency: the target has
  `required-features = ["cli"]`, and clap (MIT/Apache-2.0) is optional.
  `mkfs.ntfs` reports what it wrote as JSON on stdout, read back from the
  volume (`--text` prints nothing there, as before); failures are
  `{"error": "...", "code": N}` on stderr, with `N` the exit status (1
  failed, 2 wrong command line). Every flag it took is still taken, `-n`
  gains `--dry-run`, and `--size` is the shared spelling of `--create-size`,
  which stays. `rust-fs-ntfs doctor` says, for every dotted name on PATH,
  whether the program found is ours, and if not what wins and the fix.
- **`fs.ntfs <target> ls|read|get|info` works on an image or device
  without mounting it.** `ls` lists name, type, size, mode, mtime, MFT
  record, attributes and a link's target as JSON, leaving the metafiles
  (records 0 to 15) out unless `--all` asks. `read` streams a file's bytes
  to stdout, or to `-o FILE` through `FILE.partial`. `get` and `info` report
  the shared envelope (`fs`, `label`, `total_bytes`, `free_bytes`,
  `block_size`, `dirty`) with the volume info and stats nested under
  `ntfs`, or one key of it, `--text` giving the bare value. `--offset`
  addresses a volume inside a whole-disk image. `resize` answers `not
  implemented` (exit 3): the library cannot resize a volume.
- **`fsck.ntfs` checks the dirty flag, `$LogFile`, `$MFTMirr` and every
  in-use MFT record, with fsck(8)'s exit statuses** (0 clean, 1 corrected,
  4 left uncorrected, 8 operational, 16 usage). Its JSON report lists what
  it checked and says it is not a full structural check, so nobody reads 0
  as "chkdsk would agree". `-y` clears the dirty flag only when `$LogFile`
  is empty; a log holding records may hold transactions this library
  cannot replay (#137), so that is refused and reported, and nothing is
  written. Nothing else is repaired. `fs.ntfs set dirty true|false` sets
  and clears the flag by hand.
- **`fs_ntfs::fsck::check_io`**, a read-only check behind `fsck.ntfs`:
  the dirty flag, whether `$LogFile` is empty, `$MFTMirr` against `$MFT`
  byte for byte, and each in-use MFT record's signature, update sequence
  and header lengths. **`repair_dirty_io`** clears the flag only over an
  empty log. The Windows matrix grades both: a `cli` group of scenarios
  (a mirror that disagrees, a destroyed record signature, a dirty flag set
  by `fs.ntfs`) must be found by `fsck.ntfs` and by Windows (`chkdsk`,
  `fsutil dirty query`), and `fsck.ntfs` must find nothing wrong with the
  volumes Windows wrote.
- **`fs.ntfs <target> write <path>` and `mkdir <path>`, and `set label`.**
  `write` reads stdin whole before opening the image, then creates the
  file or replaces its content (its parent must exist); `mkdir` makes one
  directory; `set label` takes at most 32 UTF-16 code units and `""`
  removes the label. A dirty volume is refused before anything is written,
  as the C ABI's read-write mount refuses it. Windows grades the result: a
  `cli-populate` matrix scenario writes every size that changes how NTFS
  stores a file, replacements shorter and longer, directories and a label,
  and Windows must read each file back with the same `Get-FileHash`, see
  the directories and the label, and find the volume clean under chkdsk.
  On Linux, ntfs-3g's `ntfscat`, `ntfsls` and `ntfslabel` read the same
  writes back, and refuse a volume `set dirty true` marked.
- **`fs_ntfs::write::replace_file_contents_io`** replaces a file's content
  whatever it holds: resident content through `write_file_contents_io`,
  non-resident content shrunk or grown in place and then written.
  `write_file_contents_io` refused a non-resident file outright.
- **The tools write their own man pages and shell completions.**
  `rust-fs-ntfs generate man SHARE` and `generate completions SHARE` render
  them from the clap commands the tools parse with (`clap_mangen`,
  `clap_complete`, both MIT/Apache-2.0 and behind `cli`), so they cannot
  describe a flag a tool does not take: section 8 for `mkfs.ntfs` and
  `fsck.ntfs`, section 1 for `fs.ntfs`, `rust-fs-ntfs` and a page per
  subcommand, and zsh, bash and fish completions for every name. The
  release tarball and `chore cli:install` lay them out under `share/`,
  where Homebrew links them from, and `scripts/package-cli.sh` refuses a
  tarball missing any name's page or completions. `tests/cli/test-docs.sh`
  finds each page with `man -w` from PATH and checks it names every
  subcommand, and that every subcommand's `--help` has an example.
- **`fs_ntfs::reparse_link_target`** decodes a symlink's or mount point's
  target from a `$REPARSE_POINT` value, as `fs_ntfs_readlink` reports it.
- **`chore test:cli:oracle`** reads volumes Windows formatted and wrote --
  a new `ntfs-cli-read.img` fixture whose files Windows hashed with
  `Get-FileHash`, the compressed fixture and the symlink fixture -- with the
  installed `fs.ntfs`, and compares bytes and link targets with what
  Windows reported. CI's `cli` job runs it with the Windows job's fixtures.
- **A release publishes the command-line tools as prebuilt tarballs.** A
  version tag builds them on macOS (arm64) and Linux (x86_64), once the
  full suite and Windows `chkdsk` have passed, and attaches
  `am-fs-ntfs-<version>-<platform>.tar.gz` to the tag's GitHub release.
  Each tarball is laid out as an install prefix and holds nothing else:
  `bin/rust-fs-ntfs`, `bin/mkfs.ntfs`, `bin/fsck.ntfs` and `bin/fs.ntfs` as
  relative symlinks to it, the man pages and completions under `share/`,
  `share/rust-fs-ntfs/CAVEATS` (from `packaging/CAVEATS`, at most four
  lines an installer shows) and the two licence files. `rust-ntfs` is not
  shipped. `scripts/package-cli.sh` builds and checks each tarball, the
  pull-request `cli` job runs it too, and `tests/scripts/package-cli.sh`
  tests that script. The release job attests each tarball's build
  provenance, checkable with `gh attestation verify <tarball> --repo
  christhomas/rust-fs-ntfs --signer-workflow
  christhomas/rust-fs-ntfs/.github/workflows/release.yml`.
- **A `cli` test tier tests the tools as installed.** `chore cli:install`
  stages them in `tmp/cli` and `chore test:cli` runs `rust-fs-ntfs doctor`
  first and then `tests/cli/*.sh` against whatever PATH finds, failing
  (never skipping) when a tool or `jq` is missing, with a measured output
  budget and an executed-check floor. `chore test` runs both.
- **`mkfs.ntfs --version` (and `-V`) prints the tool name and crate
  version**, e.g. `mkfs.ntfs (am-fs-ntfs) 0.5.0`. It was rejected as an
  unknown flag. `rust-ntfs format --version` answers the same way.

### Fixed

- **`fsck` clears the dirty flag on a volume whose `$LogFile` records
  nothing to replay, and keeps the log** (#375). It used to refuse any
  log that was not all `0xFF`, including the one `mkfs` writes. The new
  `logfile` module reads the restart area: a log marked clean
  (`RESTART_VOLUME_IS_CLEAN`), one with no client open, or one whose last
  record is a checkpoint with no open transaction and no dirty page holds
  nothing to redo or undo. Any other log is still refused before anything
  is written (#137). Checked against the `$LogFile` Windows left on a
  cleanly detached volume (`test-disks/windows-clean-logfile.bin.gz`) and
  against ntfs-3g. `CheckReport` gains `logfile: LogfileState`, and
  `fsck.ntfs` reports `"logfile": "clean"` and a dirty volume over a clean
  log as repairable.
- **A volume `mkfs` makes is one ntfs-3g mounts read-write** (#377). Its
  `$LogFile` restart pages said LFS 2.0 with a client open and the clean
  flag clear -- a volume still mounted, captured from format.com mid-run
  -- which ntfs-3g refuses as an unclean shutdown and as metadata kept in
  Windows' cache. The log head is now laid out as Windows lays out a log it
  dismounted cleanly: both restart pages LFS 1.1 with
  `RESTART_VOLUME_IS_CLEAN`, one update sequence number apart; the
  checkpoint page at its home, where its LSN resolves; and pages 2 and 3
  as tail copies naming that home. LFS 1.1 without the home copy made
  Windows log event 55 on mount and `chkdsk /scan` exit 13.
- **`$LogFile`'s state is read from every record page, tail copies
  included** (#375). A log Windows was still writing when it was captured
  had three pages ending past its last checkpoint while its restart area
  agreed with itself -- LFS 2.0 rewrites the restart area only at a
  checkpoint -- and was read as clean. Checked against two such logs
  captured on `windows-latest` (`test-disks/windows-interrupted-logfile-*`).

### Removed

- **The `mkfs_ntfs` cargo target.** The formatter is the `mkfs` tool of the
  `rust-fs-ntfs` binary (`cargo install am-fs-ntfs --features cli`). It was
  never in a release under that name.

## [0.5.0] — 2026-09-27

### Breaking

- **`fs_ntfs_readlink` follows the readlink contract shared by every driver
  in the family.** Success returns the target's length in bytes, not
  counting the NUL, as Linux `readlink(2)` does, and writes the target plus
  a NUL. A buffer smaller than `length + 1` now returns -1 with
  `fs_ntfs_last_errno() == ERANGE`, and the message names the size needed.
  Before this change it reported `EIO`. Nothing is written into the buffer,
  so the target is never silently truncated. A path that is not a symlink
  or mount point, or that is not UTF-8, now reports `EINVAL` where it
  reported `EIO`, and a NULL argument reports `EINVAL` explicitly. The
  header now states the contract. It had never said what the return value
  was, so callers that test `== 0` for success must switch to `>= 0`.
  Windows grades the target through a Windows-authored symlink fixture that
  also records the target Windows reports for each link:
  `ntfs-symlink.img` and `ntfs-symlink.targets.tsv`. (#358)

### Added

- **Budgeted test tiers resolve the canonical wrapper from `rust-fs-core`.**
  A full development checkout uses the sibling core directly; a standalone
  checkout uses the packaged Cargo source. The wrapper is verified by API
  version and SHA-256 before it runs, and a missing or stale source fails with
  an actionable error. The Windows harness receives only a transient staged
  copy for a test run; it does not own a second implementation.

- **The fuzz harness runs, and covers more than three decoders.** Three
  `cargo-fuzz` targets were added on 2026-05-03 and no workflow ever ran
  them. They had also never *compiled*: `fuzz/Cargo.toml` named the
  dependency `fs-ntfs` where the package is `am-fs-ntfs`. And
  `fuzz/.gitignore` ignored `corpus`, so even had they built and run,
  they would have started from nothing every time. A harness nothing runs
  is indistinguishable from one that runs and finds nothing.

  Fixed, plus four new targets — `image`, `boot_sector`, `index_block`
  and `decompress_unit` — a nightly workflow that runs all seven on a
  bounded budget, and `tests/fuzz_decoders.rs`, a deterministic gate that
  replays and mutates the same corpus on the stable toolchain: 92,544
  cases in under three seconds.

  The corpus is two volumes `mkntfs` wrote, at 4 KiB and 512-byte
  clusters — the cluster size is the unit every run list is measured in,
  so a smaller one makes the lists longer and the numbers smaller.
  `decode_runs`, `decode_eas`, `iter_attributes` and `decompress_unit`
  share the MFT-record corpus rather than each keeping a copy, because
  all four take a fragment of a record rather than a structure of their
  own (#296).

### Fixed

- `$ObjId`, `$Reparse`, and `$Quota` now use the measured POSIX namespace in
  both their in-record `$FILE_NAME` attributes and their `$Extend` index
  entries. Previously all six namespace bytes were stamped `WIN32_DOS` even
  though the formatter's own Windows byte measurement documented POSIX. (#182)

- Sparse mkfs system streams carry valid extended non-resident headers.
  `$BadClus:$Bad` and `$Secure:$SDS` now set the SPARSE flag, preserve their
  names ahead of the mapping pairs, and report their real allocated bytes.

- A variable-length rename distinguishes directory entries, not only the MFT
  record they reference. Two hard links in one directory have the same record
  number; treating both as the source entry allowed one name to be renamed
  onto the other and wrote a duplicate `$I30` collation key. The
  variable-length path now uses the entry offset, as the same-length path
  already does.
- A volume-label change refreshes `$MFTMirr`. The label writer committed
  record 3 (`$Volume`) only in `$MFT`, leaving its recovery copy with the old
  `$VOLUME_NAME` while reporting success. Label insertion and removal now
  synchronize the mirrored record after the primary commit.
- One file-reference encoder, not two. `encode_file_reference` was defined
  twice — public in `record_build`, private in `mkfs` — with its own tests
  on each copy, and mkfs used its own. Two copies of a packing rule is how
  they stop agreeing. The release job's VHD writer also moved from
  `am-img-vhd` v0.2.0, three releases back and predating that crate's own
  hardening, to v0.3.5. (#127, missing from this list until #240 counted
  the commits.)

- The sparse writer's header comes from its run list, like the two
  promotion paths. `write_sparse_file` wrote `HighestVcn` as
  `total_clusters - 1` and `AllocatedLength` as `total_clusters *
  cluster_size` while the mapping pairs four lines above came from the
  runs — the third site of the defect fixed at the other two, and correct
  only by coincidence of two independent derivations agreeing. The count
  is gone rather than corrected, so there is one expression behind both
  fields; a record whose `HighestVcn` disagrees with its mapping pairs is
  one `ntfs.sys` rejects with STATUS_FILE_CORRUPT_ERROR.
- The index header is read inside the attribute value that holds it.
  `find_index_entry` and `collect_entries` read `first_entry_offset`
  and `total_size` bounded by the whole MFT record, so a resident
  `$INDEX_ROOT` value shorter than 32 bytes took them from the next
  attribute; the entry end then clamped below the entry start and the
  walk answered `Ok(None)` / no entries. A directory with entries
  listed as empty, and the four collision checks in `write.rs` read
  that as "the name is free". `index_root_flags` had the same bound
  and returned a flags byte belonging to another attribute; it now
  answers `None`, and `read_dir_entries` treats that as an error
  rather than as "no subnodes". `collect_index_root_entries` also names
  a non-resident `$INDEX_ROOT` as the reason it refuses one, instead of
  reporting `no value_offset` from a field the iterator happens to
  leave unset — the other two `$INDEX_ROOT` readers already did.
- A read offset is checked against the volume before anything is read.
  The three per-cluster sites in `read.rs` multiplied a disk-supplied
  LCN by the cluster size raw; a run past the end of the filesystem but
  inside the device returned its bytes as the file's contents, and an
  LCN near 2^52 wrapped the product to a low offset in a release build.
- `$ATTRIBUTE_LIST` is consulted before the base record, not after. A
  run list split across records has its VCN-0 segment in the base, so
  the guard that promised to refuse a split attribute sat behind the
  only path that reached it and a fragmented file read back its first
  segment with `Ok`.
- A write past `initialized_length` moves it, so the bytes are
  readable. Growing a file and writing into the region grown reported
  success and then read back as zeros, with the data on the platter and
  unreachable. A write that starts past the field zero-fills the gap
  first rather than publishing whatever the clusters held before.
- The index lookups collate the way the index is ordered. Entries go
  into `$I30` under `COLLATION_FILE_NAME` and were looked up by exact
  UTF-16 equality, so `Foo.txt` passed the collision check beside
  `foo.txt` and a duplicate collation key was written; `unlink` could
  not find an entry path resolution had just found. A case-only rename
  stays allowed.
- The write guards catch the flags they say they catch. `write_at`,
  `truncate` and `grow` masked `0x00FF` — the compression-unit field —
  while claiming to refuse sparse (`0x8000`) and encrypted (`0x4000`)
  attributes, so both were written to. One shared predicate now, with
  the mask beside the offset it is read from.
- `sectors_per_cluster` has a second encoding above `0x80`, and volumes
  use it. Read as a literal, a 128 KiB-cluster volume decoded to a
  126976-byte "cluster" and every offset the driver computed was wrong
  by that factor without anything failing.
- `$MFTMirr` declares the four records it holds rather than the cluster
  it fills. At 32 KiB clusters and above the mirror said it held eight
  or sixteen records and held four followed by zeros, which a recovery
  would have written over live system records.
- An allocation the volume cannot honour fails before it is written.
  `$Bitmap`'s declared bit count is now bounded by the volume's cluster
  count, and the two promotion paths and the sparse writer route their
  offsets through the checked helper the rest of the write path uses.
- The index ends where the attribute holding it ends, on the read side
  too. An `$INDEX_ROOT` whose `total_size` exceeded its own value had
  `readdir` decoding the bytes after the attribute as entries, and
  `rmdir` deleted a directory whose index header it could not read.
- A WOF-compressed file is refused by both front doors. The C ABI
  detected `IO_REPARSE_TAG_WOF` and failed loudly; the Rust API did not,
  and returned the right number of zero bytes for every file `compact
  /exe` or Compact OS had touched.
- The `$INDEX_ROOT` insert splices at an entry boundary, and both root
  mutators require a value long enough for the header they read. The
  insert accepted any `first_entry_offset` up to `total_size` as the
  start of its entry walk, so an offset inside an existing entry became
  the splice point and that record was written back — the defect its own
  comment describes. Its INDX twin has had the rule since it was
  written; `find_index_entry`, which the write paths run first as their
  collision check, now has it too. Separately, both mutators refused only
  a value shorter than the 16 bytes before the index header, so a 16-to-31
  byte value passed and `first_entry_offset` and `total_size` were read
  from the attribute that follows: with those bytes saying "no entries",
  the insert spliced a new entry outside the value it was given.
- A name that does not parse is reported rather than matched as an empty
  one. Both index walks read an entry's name with
  `entry_name(...).unwrap_or_default()`, so a name field running past its
  own entry became `[]` and was then compared against the wanted name as
  though the entry were legitimately unnamed — a lookup for the empty
  name matched it, and the corrupt entry was never reported.
- A failure after a cluster allocation gives the clusters back, once, and
  says so when it cannot. `grow` and both non-resident promotions took
  clusters out of `$Bitmap` and then had error paths that returned through
  `?` — `encode_runs` in all three, and in `grow` the MFT-record commit
  itself. Every error inside that commit (a `$DATA` that moved under the
  re-read, a record whose IN_USE bit is clear, the fixup, the write-back,
  the fsync) left the clusters marked in use with no record naming them:
  nothing allocates them again and no `unlink` frees them, so only
  `chkdsk /f` reclaims them and a driver retrying against a flaky device
  burns free space on every attempt. The fallible work now lives in an
  inner function using `?` throughout and the rollback happens at one
  site, which is the shape the sparse writer already had. A rollback that
  itself fails is reported in the error rather than discarded by
  `let _ = free_io(...)`, which is the only way a caller can learn the
  clusters really did leak.
- The grow path checks that the clusters it allocated are on the volume
  before it commits them. The three sites with a data write were given
  that check; `grow` writes no data — its new clusters are uninitialised
  by design — so it had no check anywhere, and a free bit on a cluster the
  volume cannot address produced a committed, permanently allocated,
  unreadable extent reported as a successful grow. Reachable through a
  foreign, truncated or corrupt `$Bitmap`: the allocator's capacity
  includes a final partial cluster that every transfer bound rejects.
- An index block that leaves its run is refused rather than transferred
  anyway. On a volume with clusters smaller than the 4096-byte index
  block, a block landing across a run boundary took its tail from — and
  wrote its tail over — the next file's clusters.
- A run's end is computed with checked arithmetic, so a long run is
  refused instead of unbounding the write. The non-resident write chopped
  the caller's data at `starting_vcn + length` times the cluster size,
  all three operations bare. `decode_runs` bounds the accumulated VCN it
  emits but not a single run's length, so one run of 2^52 clusters at a
  4 KiB cluster size made the product exactly 2^64: a panic in debug, and
  in the shipped release profile a wrap to zero that left the loop
  writing nothing and never advancing — a hang on a volume that mounts.
  One cluster further out it wrapped to a value below the write position
  instead, and the underflowed count stopped bounding the write to the
  run at all.
- A write of no bytes is a no-op at every entry point. `write_at` and
  `write_at_io` guarded `data.is_empty()` and documented it; the two
  by-record-number entry points did not, and everything converges on the
  deepest of them. An empty write above `initialized_length` zero-filled
  the clusters below it and then advanced the field, so a write of
  nothing rewrote metadata and could zero gigabytes. It also removes two
  underflows that need exactly that precondition: `(end - 1) /
  cluster_size` for an empty write at offset 0, and `vcn_last -
  vcn_first` for one at any cluster-aligned offset.
- `data_runs::range_has_hole_or_past_end` answers rather than wrapping.
  The function is `pub` and added `vcn_start + n_clusters` bare, so a
  consumer calling it with `u64::MAX` panicked in debug and in release
  got an answer about a range the walk never examined. A range whose end
  does not fit in a `u64` is now answered "not fully mapped", and the
  per-run end saturates.

### Changed

- **Breaking (Rust API):** `idx_block::vcn_to_disk_offset` takes a third
  required argument, `device_bytes`. It was added to remove a `u64::MAX`
  device bound that let a VCN resolve past the end of the device; a
  two-argument wrapper would re-expose exactly that, so there is no
  compatibility shim. Every caller is in-crate, and the known downstream
  consumer links the C ABI rather than the Rust API, so nothing outside has to
  change — the version is 0.5.0 and this is the entry that says why. (#236)
- The CI workflows build their test images with the same VHD writer. The
  release workflow's copy had moved to `am-img-vhd` v0.3.5 while this
  one stayed at v0.2.0, so two jobs exercised the same tool at versions
  three releases apart. (#128)
- The reproducible-release guard checks the lock against the version the
  workflows pin, in the one case it used to skip: an external path
  dependency. Bumping a sibling in its own checkout and then running any
  cargo command in a consumer rewrites the consumer's lock, and CI —
  cloning the sibling at the tag in the workflow — then fails several
  minutes in with "cannot update the lock file ... because --locked was
  passed". (#129)
- `tests/read_path_cost.rs` records what a read costs in calls to the
  device: 86 reads / 1.97 MB for fourteen `stat`s, 144 reads / 4.00 MB for
  fourteen file reads, identical whether one handle is held across the
  calls or each call opens its own. Holding the handle saves the `open`
  and nothing else, because the driver keeps no state between calls. (#138)
- The test tiers print a verdict, not a transcript. `chore test` runs
  every `cargo test` selection CI runs (`test:unit`, `test:unit:debug`,
  `test:mkfs`, `test:suite`) and `chore lint` runs clippy, each through
  `scripts/tier.sh`: one line per tier naming its log in `tmp/logs/`, the
  log's tail on a failure, and exit status 65 when a passing tier printed
  more than its measured budget. `-- --verbose` or `FWTH_VERBOSE=1`
  streams the run as well. CI runs the same lines, keeps its
  executed-test floors (they now read the tier logs), and uploads the logs
  as `test-logs-*` artifacts. `tests/ci_profile.rs` reads a run through
  `scripts/tier.sh TIER --` and still refuses every other prefix.
  `test:suite` checks for the `test-disks/ntfs-*.img` fixtures first.
- The Windows test VM is started and stopped by chore: `chore vm:status`,
  `vm:up` (start headless if needed, wait for SSH) and `vm:down` (clean
  shutdown), through VMware Fusion's `vmrun`. The VM's encryption password
  is read from trove when it is needed. `.test-env` gains `VM_VMX`, the
  `.vmx` path. The README's matrix section sends VM setup to
  fs-windows-test-harness's `docs/vm-setup.md`.

- **BREAKING.** `index_io::IndexEntryLocation` gains a required public
  field, `sequence: u16`, and is now `#[non_exhaustive]`. Code that
  built one with a struct literal no longer compiles; code that reads
  the fields is unaffected, which is every use inside this crate and
  the only use the type was designed for -- it is returned by
  `find_index_entry` and `find_entry_in_indx_block`, not constructed by
  callers.

  There is no version of this that is not a break. The field carries
  the high 16 bits of the `$INDEX_ROOT` entry's file reference, which
  the decode sites used to mask off and throw away; a reference's
  sequence number is what distinguishes a live entry from one left
  behind by an interrupted delete, and a value that is discarded before
  anyone sees it cannot be checked by anything. Adding
  `#[non_exhaustive]` on its own would have broken the same literals,
  so it arrives in the same release rather than costing a second one.

  Callers that constructed the type -- most likely in a test -- should
  take one from `find_index_entry` instead.

- The shared `am-fs-core` sibling checkout moves to v0.2.10, in
  `Cargo.toml`, `chores.yml` and both workflows' Windows clone.

- The Windows test harness is `fs-windows-test-harness` now
  (<https://github.com/antimatter-studios/fs-windows-test-harness>).
  `chore siblings` and both workflows' Windows clone check it out at
  `../fs-windows-test-harness`, pinned to v4.1.0 (v4.0.0 is the release that
  reads only the new names; v4.1.0 adds `scripts/output-budget.sh`). In lockstep, the consumer config is
  `fs-windows-test-harness.toml` and the VM-side PowerShell ops live in
  `scripts/fs-windows-test-harness/`. An existing checkout at the old
  sibling path is not moved, so re-run `chore siblings`.

## [0.4.0] — 2026-09-06

### Fixed

- An index edit stays inside the index it is editing. For an
  $INDEX_ROOT the buffer is the whole MFT record and the index lives in
  one attribute's resident value; the shift and the zero-fill were
  bounded by the record, so they ranged over every other attribute and
  the shredded record was written back reporting success.
- Removing or inserting an index entry consults IE_FLAG_HAS_SUBNODE. An
  entry may carry a child VCN, and shifting it away orphaned the whole
  subtree -- invisible to this crate's own reader, which scans rather
  than descends, and visible to chkdsk.
- A file's runs may not free the volume's own clusters. unlink and
  truncate pushed every run into the bitmap bounded only by $Bitmap's
  size, so a record whose runs overlap $MFT freed live system clusters.
- A write offset is checked against the volume before anything is
  written.
- The driver is bounded against the bytes it is handed at the trust
  boundary: MFT record validation, on-disk lengths used as allocation
  sizes, an unclamped $LogFile fill, index-entry name walks, and two
  bitmap walks that could fail to terminate.

## [0.3.5] — 2026-09-04

### Changed

- **This crate no longer uses git submodules.** `am-fs-core` resolves
  from the sibling checkout at `../rust-fs-core` and the Windows test
  harness from `../fs-test-harness`, pinned by `chore siblings` — which
  is how the other thirteen crates in the family have always worked.
  This repo was the last one out of step.

  A submodule pins a copy per consumer, so drift is silent: measured
  across the workspace, `rust-fs-core` existed as five checkouts at four
  different versions and nothing reported it. A shared sibling has one
  copy, which makes that class of drift unrepresentable rather than
  merely detectable.

- **The lockfile moves `am-fs-core` 0.2.2 → 0.2.4.** It had been pinning
  a version two releases behind the rest of the family — exactly the
  drift the submodule made invisible.

- `chore build` and `chore test` now verify the siblings are at their
  pinned tags before compiling, and fail with both versions named if
  they are not.

### Fixes

- **The create rollback is covered.** `undo_new_record_io` was used at
  six sites but had no test: disabling either half — clearing `IN_USE`,
  or freeing the `$MFT:$Bitmap` bit — left the whole suite green. Four
  tests now cover it. Without the rollback a failed create leaves an MFT
  record allocated and marked in use that no directory names, which is
  the orphan record chkdsk reports.

- `clear_in_use: bool` became `NewRecordState::{BitmapOnly, RecordWritten}`.
  The distinction is not obvious from a boolean: between taking the
  bitmap bit and writing the record there is a window where the record
  on disk is still whatever was there before, and clearing `IN_USE` in
  it would be editing a record this create never wrote.

## [0.3.4] — 2026-08-29

### Fixed

- **A resident `$MFT:$Bitmap` now reads back what it just wrote, so the
  MFT allocator's rollback works.** The resident layout served reads
  from a copy of the bitmap taken when the attribute was located, while
  writes patched `$MFT`'s record on disk — so a bit set by `allocate_io`
  was invisible to the next read. `create_file`/`mkdir` set the bit
  before writing the new record and free it again if a later step fails;
  that free re-read the stale copy, reported `MFT record N already free`
  and cleared nothing, leaking the record. The resident value is no
  longer cached at all: both layouts read through the same path their
  writes take. The create/mkdir rollbacks also stop discarding their own
  errors — the original failure is still what the caller receives, with
  a failed rollback appended to it rather than swallowed.

## [0.3.0] — 2026-06-02

### Fixed

- **Delete now frees the clusters of *every* non-resident attribute**,
  not just the unnamed `$DATA`. A file owning named non-resident
  `$DATA` streams — or any attribute promoted to non-resident —
  previously leaked their runs in `$Bitmap` on last-link `unlink` and
  on rename-replace over such a file. `remove_file_record_io` now walks
  the base record and reclaims all of them. (Attributes living in
  `$ATTRIBUTE_LIST` extension records remain a tracked follow-up.)

### Changed

- **`ntfs` crate demoted to a `dev-dependency`.** The native read layer
  now backs every production path (`resolve_path`, attribute reads,
  `read_stat`, directory enumeration, volume info, the fsck
  `$Volume`/`$LogFile` locators); the upstream crate survives **only**
  as the test oracle those decoders are cross-checked against.
  `cargo tree -e no-dev -i ntfs` is empty — no production code links it.

- **Test-matrix disk hygiene (tooling).** The harness runner
  (fs-test-harness ≥ v3.11.0) stamps an `owner.pid` into each staged
  image dir and reaps dirs whose owner pid is no longer alive, and
  `scripts/run-matrix.sh` self-heals a stale per-filter lock left by a
  killed run. Cancelled matrix runs no longer pile up tens of GiB of
  staged images.

- `$VOLUME_INFORMATION` upgrade-on-mount now fires across **every**
  RW entry point, not just `fs_ntfs_mount_rw_with_fs_core_device`.
  Newly wired:
  - `fs_ntfs_mount` (path-based; the path-mount is RW-capable since
    mutators re-open RW per call).
  - `fs_ntfs_mount_with_callbacks` when the caller supplied a `write`
    callback (skipped otherwise — the mount is effectively RO).
  - `Filesystem::mount_rw()` — new facade entry point that wraps
    `mount` + `upgrade_volume_version`. The `rust-ntfs` CLI's
    mutating commands (`touch`, `mkdir`, `rm`, `rmdir`, `write`)
    switched to this; `ls` stays on `mount` since it's read-only.

  All upgrade attempts remain best-effort: failure is logged at
  `warn` and never fails the mount.

### Added

- **Atomic rename-with-replace.** `fs_ntfs_rename2_h(fs, old_path,
  new_basename, flags)` plus the `FS_NTFS_RENAME_REPLACE` (`0x01`) flag
  atomically overwrite an existing destination (POSIX `rename(2)`
  semantics): file→file frees the old record + clusters,
  empty-dir→empty-dir overwrites, and crossing the file/directory
  boundary or targeting a non-empty directory fails with
  EISDIR / ENOTDIR / ENOTEMPTY. Unknown flag bits are rejected with
  EINVAL; plain `fs_ntfs_rename_h` keeps reject-existing semantics.
  Core: `write::rename_replace_io`. Lets in-place editors (write-temp,
  rename-over-original) succeed without a non-atomic unlink-first.

#### Diagnostic-helper read APIs (2026-05-23 / 2026-05-24)

A family of read-only inspection helpers for byte-diff investigations
and external tooling. All have C ABI wrappers. See
[`docs/future-features.md` §3.11](docs/future-features.md) for the
full per-API table.

- `read_attributes` / `describe_attributes` — every attribute on a
  file's MFT record (type code + name + dimensions).
- `read_file_names` — every `$FILE_NAME` on a file (multi-namespace
  files surface as multiple records).
- `read_security_id` — `$STANDARD_INFORMATION.security_id` (`None`
  for the 48-byte v1.x form, `Some(id)` for 72-byte v3.x).
- `read_object_id_extended` — full 64-byte `$OBJECT_ID` (object_id
  + Birth GUIDs) when present.
- `read_volume_label` — `$VOLUME_NAME` decoded to UTF-8.
- `fs_ntfs_get_volume_info_v2` — v2 extension carrying
  `volume_flags` / `is_dirty` / `mft_record_size` / `bytes_per_sector`
  on top of v1.
- `read_reparse_point` — raw `(reparse_tag, data)` payload for any
  reparse type, complement to `fs_ntfs_readlink` (symlink-only).
- `list_named_streams` — names of every named `$DATA` attribute
  (ADS), excluding the unnamed primary.
- `list_ea_keys` — EA names only (cheap enumeration; skips values
  up to 64KB each).
- `read_si_full` — every MS-FSCC §2.4.2 `$STANDARD_INFORMATION`
  field including the optional NTFS 3.x trailer (owner_id,
  security_id, quota, usn).

#### Writer-side additions (2026-05-23 / 2026-05-24)

- `set_security_id` — point a file at an existing `$Secure:$SDS`
  entry. Adding new SD entries is separate, larger work.
- `write_object_id` — runtime 16-byte `$OBJECT_ID` writer.
- `write_object_id_extended` — 64-byte form carrying the mandatory
  object_id plus the three DLT Birth GUIDs (MS-FSCC §2.4.6).
  `fs_ntfs_set_object_id_extended_h` is the handle-based sibling
  for callers holding an open filesystem handle.
- `set_volume_label` / `read_volume_label` — rename / clear the
  volume `$VOLUME_NAME`. Empty label removes the attribute.
- `compare_names_ordinal` — case-sensitive collation primitive
  (foundation for `CASE_SENSITIVE_DIR` work, kept off-by-default).

#### Volume-version handling (2026-05-21)

- `fsck::upgrade_volume_version` (path + `FsckIo` variants) and
  `Filesystem::upgrade_volume_version()` — mimic `ntfs.sys`'s
  "upgrade on mount" transition: rewrite `$VOLUME_INFORMATION` from
  `major=1, minor=2 + UPGRADE_ON_MOUNT` (the fresh-format state
  Microsoft `format.com` and our `mkfs` produce) to `major=3,
  minor=1` with the flag cleared. Idempotent; returns `Ok(true)` on
  upgrade, `Ok(false)` if the volume didn't match the pattern.
- `fs_ntfs_mount_rw_with_fs_core_device` now invokes the upgrade
  best-effort on every RW mount, so volumes touched by our driver
  look "already upgraded" when they later reach Windows — parallel
  to what `ntfs.sys` would do on first RW mount. Upgrade errors are
  logged at `warn` and don't fail the mount.

#### Test infrastructure

- Seal-by-binary-hash matrix discipline:
  `scripts/matrix-baseline.sh` (run full 42-scenario matrix and
  write `test-diagnostics/matrix-results.json`) +
  `scripts/matrix-verify.sh` (quickly check whether the working
  tree's binary is sealed by the committed JSON). Uses
  `--remap-path-prefix` so `binary_sha256` is path-stable across
  worktrees / machines and survives rebase / squash-merge.
- 42/42 sealed matrix runs recorded for both PR #49 staging tip
  (`30fcdd6`, 11369s) and staging-2 tip (`d9595c7`, 13794s).

### Build / packaging

- `am-fs-core` is now vendored as a git submodule at
  `vendor/rust-fs-core` instead of an unmanaged `../rust-fs-core`
  sibling path. A fresh `git clone --recurse-submodules` (or
  `git submodule update --init --recursive` in an existing checkout)
  is now sufficient to build — no manual side-by-side checkout
  required. Cargo.toml's path dep now points at `vendor/rust-fs-core`.

### Fixed

#### PR #49 review feedback (2026-05-24)

CodeRabbit + greptile flagged 24 inline issues on PR #49; 23 fixed
in commit `d28e200` ("fix(pr49): address CodeRabbit + greptile review
feedback"), 1 (record_build preflight) deferred to its own focused PR.

- `fn_namespace_for` (`src/record_build.rs`):
  - Reject empty stems (`.foo`, `.env`, `.rc`) — chkdsk rejects
    WIN32_AND_DOS on an empty 8.3 stem.
  - Reject trailing-dot names (`foo.`) — same rule.
  - Validate every character against the canonical DOS 8.3 alphabet
    (ASCII alphanumerics plus `$ % ' - _ @ ~ \` ! ( ) { } ^ # &`).
    Names with spaces, Unicode, control chars, or reserved
    punctuation now classify as POSIX (Bug 12/13 regression risk
    closed).
- `read_volume_label` (`src/write.rs`): odd `val_len` now returns
  `Err("$VOLUME_NAME has odd byte length: N (must be multiple of 2
  for UTF-16)")` instead of `Ok(String::new())`. Corruption is no
  longer indistinguishable from a missing label.
- `read_object_id_extended_io` (`src/write.rs`): rejects any
  `val_len` other than 16 or 64 with a descriptive error. Was
  silently accepting `val_len >= 16` and dropping extras.
- `remove_attribute_at` helper (`src/write.rs`): extracted from
  five identical `copy_within(loc.attr_offset + old_len..bytes_used,
  ...)` call sites and added explicit bounds validation
  (`attr_length > 0`, `bytes_used <= record.len()`,
  `attr_offset + attr_length <= bytes_used`) before touching memory.
  Malformed on-disk records now return `Err` instead of panicking
  inside `copy_within`.
- `fs_ntfs_get_volume_info_v2` (`src/lib.rs`): zero-init
  `ntfs_version_major` / `ntfs_version_minor` before the
  `if let Ok(vol_info) = ...` block, so the fields are defined on
  early-return.
- `FsNtfsVolumeInfoV2._pad` (`src/lib.rs` + `include/fs_ntfs.h`):
  bumped from `[u8; 3]` to `[u8; 5]` so the full gap between
  `is_dirty` (offset 170) and `mft_record_size` (offset 176, u32
  alignment) is explicit. No hidden compiler padding; ABI unchanged
  (the layout was already what the compiler emitted — we just made
  it visible in source).
- `fs_ntfs_get_volume_info_v2` doc (`include/fs_ntfs.h`): removed
  the "at their own risk" language for v1-sized buffers. Callers
  now MUST allocate a `fs_ntfs_volume_info_v2_t`-sized buffer or
  larger.

#### Test-infra / scripts (2026-05-24)

- `scripts/matrix-baseline.sh`:
  - Reject unknown CLI flags with `exit 2` (was silently falling
    through to full-matrix mode).
  - Smoke loop no longer swallows scenario failures via `|| true`;
    now tracks `smoke_failed=1` per failing scenario, continues so
    metadata still gets collected, then `exit 1` after the JSON
    write if any scenario errored. Gate contract is enforced again.
- `scripts/matrix-verify.sh`: SHA fast-path now also requires
  `git diff-index --quiet HEAD --`. A dirty tree falls through to
  the binary-hash check instead of false-positive-sealing.
- `scripts/v2/_lib.ps1` (Sync-VhdToImg): `if ($n -le 0) { break }`
  was silently producing partial `.img` files on short raw-device
  reads. Now `throw` after the loop if `$remaining > 0`.
- `scripts/win/verdict-collect.ps1`: hardcoded
  `C:/Users/chris/dev/rust-fs-ntfs-matrix/diag/v2` replaced with a
  `-Root` parameter defaulting to `$env:USERPROFILE/...` (built
  with `Join-Path`). Was silently producing empty output on any
  other VM/user.
- `scripts/_matrix-build-json.py`: `vm.address` field redacted
  to `"<redacted>"` instead of embedding `$VM_HOST` verbatim. Prior
  committed JSON entry (`chris@192.168.213.147` in
  `test-diagnostics/matrix-results.json`) was also redacted.

#### Hygiene

- `cargo fmt --check` across the workspace (was blocking CI on
  several files: `src/lib.rs`, `src/record_build.rs`, `src/write.rs`,
  `tests/object_id.rs`, `tests/read_file_names.rs`,
  `tests/security_id.rs`, `tests/volume_info_v2.rs`,
  `tests/volume_label.rs`).
- Pre-commit hook (`.githooks/pre-commit`) was already shipped but
  not auto-installed; `core.hooksPath` set to `.githooks` so future
  commits run `cargo fmt --check` + `cargo clippy -- -D warnings`
  locally before push. One-shot install:
  `bash scripts/install-hooks.sh`.

#### Volume-version reader (2026-05-21)

- `Filesystem::volume_info()` now reads `$VOLUME_INFORMATION` off
  disk via upstream `ntfs.volume_info()` instead of returning a
  hardcoded `(major: 3, minor: 1)`. A fresh-format volume produced
  by `mkfs` correctly reads back as 1.2 (matches Microsoft
  `format.com`; `ntfs.sys` upgrades to 3.1 on first RW mount). The
  C ABI path (`fs_ntfs_get_volume_info`) was already reading the
  real bytes; only the Rust facade was lying.

## [0.1.2] — 2026-04-20

### Docs / packaging

- README fully rewritten. New sections: origins, architecture diagram,
  a concrete capability matrix contrasting fs-ntfs with upstream
  `ntfs = "0.4"` (justifying this crate's existence as a read/write
  driver with fsck + stable C ABI), explicit scope / supported vs.
  not-implemented list, and a plain-English at-your-own-risk
  disclaimer restating the MIT/Apache-2.0 no-warranty clauses.
- Framing neutralised: crate is described as a general-purpose FFI
  NTFS driver. A production user is mentioned once, with an explicit
  no-coupling note; no more `Swift` / `FSKit`-specific language in the
  API description.
- `Cargo.toml` description updated to match (`FFI from C/C++/Go/etc.`
  instead of `Swift/C/Go/etc.`) and `version` bumped to `0.1.2` to
  match the new tag (previous releases were tag-only; the manifest
  still read `0.1.0`).
- No code or ABI changes. `libfs_ntfs.a` behavior is unchanged vs.
  0.1.1.

## [0.1.1] — 2026-04-20

### Added — callback-based fsck

New C ABI so FSKit (and other FFI consumers holding a block device
via callbacks rather than a filesystem path) can check the dirty
flag + repair without opening `/dev/diskN` themselves:

- `fs_ntfs_blockdev_cfg_t` gains an optional `write` callback.
- `fs_ntfs_is_dirty_with_callbacks(cfg)` — callback-based dirty check.
- `fs_ntfs_fsck_with_callbacks(cfg, progress_cb, progress_ctx,
  out_logfile_bytes, out_dirty_cleared)` — callback-based repair
  with optional progress emission. Progress callback signature:
  `(context, phase, done, total)` where phases are `"reset_logfile"`
  (per 64 KiB chunk) and `"clear_dirty"` (once at start/end).

Path-based API (`fs_ntfs_fsck`, `fs_ntfs_is_dirty`,
`fs_ntfs_clear_dirty`, `fs_ntfs_reset_logfile`) unchanged. Internal
refactor around an `FsckIo` trait — `PathIo` wraps `std::fs::File`;
`CallbackIo` wraps raw function pointers + context.

## [0.1.0] — unreleased

First public release.

### C ABI — `fs_ntfs_*`

C-ABI wrapper around [ColinFinck/ntfs](https://github.com/ColinFinck/ntfs)
so non-Rust callers can mount and read NTFS volumes.

Surface (see `include/fs_ntfs.h` for full signatures):

- Lifecycle: `fs_ntfs_mount`, `fs_ntfs_mount_with_callbacks`,
  `fs_ntfs_umount`, `fs_ntfs_get_volume_info`.
- Metadata: `fs_ntfs_stat`, `fs_ntfs_last_error`.
- Directories: `fs_ntfs_dir_open`, `fs_ntfs_dir_next`, `fs_ntfs_dir_close`.
- Files: `fs_ntfs_read_file`.

### Scope

Read-only. Writes are not implemented (and the upstream `ntfs` crate
does not provide write support at this time).

### Origin

Extracted from the `ntfsbridge/` crate in
`github.com/christhomas/ext4-fskit` (now archived). Renamed symbols
`ntfs_bridge_*` → `fs_ntfs_*`, lib `libntfsbridge.a` → `libfs_ntfs.a`,
header `ntfs_bridge.h` → `fs_ntfs.h`. Cargo dep on the upstream `ntfs`
crate switched from a path-vendored submodule to the crates.io release.
