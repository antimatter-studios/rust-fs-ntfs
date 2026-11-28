//! Minimum-viable NTFS formatter. Builds a v3.1-flagged volume that
//! mounts cleanly under this crate's existing read path.
//!
//! Layout, in cluster order (`plan_format` computes the positions):
//!   LCN 0           — boot sector and the 8 KiB `$Boot` region
//!   LCN max(4, `$Boot` clusters) — `$MFT` (128 records initially)
//!   then            — `$LogFile` (0x3B0000 bytes, rounded up to a cluster:
//!                     canonical restart and record pages, then 0xFF)
//!   then            — `$Bitmap`, `$UpCase`, `$AttrDef`, `$MFT`'s bitmap,
//!                     `$Secure:$SDS` and the root directory's index block
//!   LCN max(cluster_count/2, past the above) — `$MFTMirr` (at least four
//!                     records, filling whole clusters)
//!   LCN cluster_count-1 — backup boot sector
//!
//! Format evidence: volume geometry and system records observed from
//! Windows `format.com`, compared by the Windows chkdsk matrix. Microsoft's
//! [Master File Table notes] describe the role of the MFT and its attributes.
//!
//! [Master File Table notes]: https://learn.microsoft.com/en-us/windows/win32/devnotes/master-file-table

use crate::block_io::BlockIo;
use crate::data_runs::{encode_runs, DataRun};
use crate::error::Error;
use crate::mft_io::{apply_fixup_on_write, apply_fixup_on_write_magic};
use crate::record_build::{
    align8, build_nonresident_attribute, build_nonresident_data_attribute,
    build_sparse_nonresident_data_attribute, encode_file_reference, nt_time_now, FA_ARCHIVE,
    FA_HIDDEN, FA_NTFS_DIRECTORY, FA_NTFS_VIEW_INDEX, FA_SYSTEM,
};
use crate::upcase;

const FILE_MAGIC: &[u8; 4] = b"FILE";
const NTFS_OEM: &[u8; 8] = b"NTFS    ";

const REC_OFF_USA_OFFSET: usize = 0x04;
const REC_OFF_USA_COUNT: usize = 0x06;
const REC_OFF_LSN: usize = 0x08;
const REC_OFF_SEQ: usize = 0x10;
const REC_OFF_LINK_COUNT: usize = 0x12;
const REC_OFF_ATTRS_OFFSET: usize = 0x14;
const REC_OFF_FLAGS: usize = 0x16;
const REC_OFF_BYTES_USED: usize = 0x18;
const REC_OFF_BYTES_ALLOCATED: usize = 0x1C;
const REC_OFF_BASE_FILE_REF: usize = 0x20;
const REC_OFF_NEXT_ATTR_ID: usize = 0x28;
const REC_OFF_MFT_REC_NUM: usize = 0x2C;
const USA_OFFSET: usize = 0x30;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_VOLUME_NAME: u32 = 0x60;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;
const COLLATION_FILE_NAME: u32 = 0x01;
// $SDH (Security Descriptor Hash) view-index — keyed by
// (hash, security_id). The Linux-NTFS documentation's collation table
// lists this rule, Security Hash, as 0x12:
// `COLLATION_NTOFS_SECURITY_HASH`.
const COLLATION_NTOFS_SECURITY_HASH: u32 = 0x12;
// $SII (Security ID Index) view-index — keyed by security_id.
// `COLLATION_NTOFS_ULONG = 0x10` per the same source. Used by
const COLLATION_NTOFS_ULONG: u32 = 0x10;
// $ObjId:$O and $Reparse:$R view-index — keyed by OBJECT_ID (16-byte
// GUID-like structure) and reparse-tag+MFT-ref respectively.
// `COLLATION_NTOFS_ULONGS = 0x13` per the same table.
const COLLATION_NTOFS_ULONGS: u32 = 0x13;
// $Quota:$O view-index — keyed by Security Identifier (SID).
// `COLLATION_NTOFS_SID = 0x11` per the same table.
const COLLATION_NTOFS_SID: u32 = 0x11;

// ---------------------------------------------------------------------------
// `SD_SYSFILE_RW`: canonical security descriptor stored in $Secure:$SDS
// (security_id = 0x100).  All system records reference this entry via
// their $STD_INFO.SecurityId field; no per-file $SECURITY_DESCRIPTOR
// attribute is emitted in NTFS v3.x mode (S3.1 upgrade, 2026-05-24).
//
// DACL access mask 0x0012009F = FILE_GENERIC_READ | FILE_GENERIC_WRITE
// | FILE_GENERIC_EXECUTE.  SECURITY_DESCRIPTOR_RELATIVE per MS-DTYP
// §2.4.6: Revision=1, Control=0x8004 (SE_DACL_PRESENT|SE_SELF_RELATIVE),
// Owner/Group = BUILTIN\Administrators (S-1-5-32-544), no SACL.
const SD_SYSFILE_RW: &[u8] = &[
    0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
    0x9f, 0x01, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x18, 0x00, 0x9f, 0x01, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
];

// ---------------------------------------------------------------------------
// $LogFile canonical content — first 12 KiB.
//
// Base bytes captured from a Microsoft `format.com /FS:NTFS` reference run on
// a 256 MiB / 4 KiB-cluster volume (diag
// `test-diagnostics/run-20260502-154836/mac-format-label-empty/
// reference-logfile.bin`).
//
// The restart page pair was then patched so that page 0 (cur_lsn=0x104408) is
// the authoritative copy and page 1 is a stale backup (cur_lsn=0x100000).
// Without this patch, NTFS would select page 1 as authoritative (it had a
// higher cur_lsn=0x10634B) and look for log records in the range
// [0x10443C, 0x10634B] — a range not covered by the embedded pages — which
// triggered a full recovery pass on every first mount, causing chkdsk /scan
// to exit 13 during the initialization window.  With the patch, NTFS selects
// page 0 and its active range [0x100000, 0x104408] is fully covered by page 2
// (RCRD, lsn=0x104408), so no recovery is needed and the first online scan
// exits 0.
//
// Layout of the capture's 12 KiB:
//   * page 0 (offset 0x0000)  — authoritative RSTR (cur_lsn=0x104408,
//                               oldest_lsn=0x100000), LFS 2.0, flags 0x0000
//   * page 1 (offset 0x1000)  — stale backup RSTR (cur_lsn=0x100000)
//   * page 2 (offset 0x2000)  — single RCRD record page (lsn=0x104408)
//
// WHAT IS WRITTEN is not that: `logfile_head` rewrites it into the layout of
// a log Windows cleanly dismounted (#377, #378), read off Windows' own
// (`test-disks/windows-clean-logfile.bin.gz`):
//   * pages 0 and 1           — the same LFS 1.1 restart area, flags 0x0002
//                               (clean), one update sequence number apart
//   * pages 2 and 3           — tail copies of the checkpoint page, header
//                               field 0x08 naming its home offset
//   * page 0x22 (0x22000)     — the checkpoint page at its home, where
//                               lsn 0x104408 resolves
//   * everything else         — 0xFF
//
// Format evidence: Windows-authored RSTR/RCRD pages and the retained
// Windows chkdsk and replay matrix results.
//
const LOGFILE_CANONICAL: &[u8] = include_bytes!("logfile-canonical-12k.bin");

/// The first 12 KiB of `$LogFile` as written: [`LOGFILE_CANONICAL`] with
/// both restart pages made to say what Windows writes when it dismounts a
/// volume cleanly (#377).
///
/// The capture was taken while the volume was in use, and says so twice:
///
/// * its restart areas have a client in use and `RESTART_VOLUME_IS_CLEAN`
///   clear -- an unclean shutdown. ntfs-3g refuses such a volume
///   read-write ("The disk contains an unclean file system"), and this
///   crate's own `fsck` cannot tell it from a log holding transactions
///   (#375);
/// * its restart pages are LFS 2.0, the version Windows 8 and later run a
///   mounted log at, and keep on a Fast Startup shutdown with metadata
///   still cached. ntfs-3g refuses any 2.0 log read-write for exactly that
///   reason ("Metadata kept in Windows cache, refused to mount").
///
/// A volume Windows formatted, wrote to and cleanly detached carries LFS
/// 1.1 restart pages with flags `0x0002` and a client still in use -- read
/// off four of them, `test-disks/windows-clean-logfile.bin.gz` among them
/// -- so that is what is written here.
///
/// LFS 1.1 also fixes WHERE the checkpoint record lives, and Windows'
/// chkdsk holds a volume to it: a 1.1 log is read at the checkpoint's home,
/// the page its LSN resolves to, and pages 2 and 3 are tail copies of that
/// page whose header field 0x08 is the home's file offset. format.com's
/// 2.0 capture has the record only at page 2. Written that way under 1.1,
/// Windows logged event 55 ("the exact nature of the corruption is
/// unknown") on mount and `chkdsk /scan` exited 13 (rust-fs-ntfs#378, CI
/// run 36665078584). So [`logfile_checkpoint_home`] also writes the page at
/// its home, and pages 2 and 3 name it -- the layout of Windows' own clean
/// log.
///
/// The version (page offsets 0x1A / 0x1C), the flags (restart-area offset
/// 0x0E) and the tail copies' home offset (page offset 0x08) all sit inside
/// their page's first sector and clear of its last two bytes, so the update
/// sequence array does not cover them and needs no recompute.
fn logfile_head() -> Vec<u8> {
    use crate::logfile::{RESTART_AREA_FLAGS_OFFSET, RESTART_VOLUME_IS_CLEAN};
    let mut head = LOGFILE_CANONICAL.to_vec();
    for page in [0usize, 4096] {
        // LFS 1.1: minor version, then major version.
        head[page + 0x1A..page + 0x1C].copy_from_slice(&1u16.to_le_bytes());
        head[page + 0x1C..page + 0x1E].copy_from_slice(&1u16.to_le_bytes());
        let ra = u16::from_le_bytes([head[page + 0x18], head[page + 0x19]]) as usize;
        let at = page + ra + RESTART_AREA_FLAGS_OFFSET;
        debug_assert!(at % 512 < 510, "restart flags must not sit under the USA");
        let flags = u16::from_le_bytes([head[at], head[at + 1]]) | RESTART_VOLUME_IS_CLEAN;
        head[at..at + 2].copy_from_slice(&flags.to_le_bytes());
    }
    // Page 1: the same restart area as page 0, one update sequence number
    // behind, as Windows writes the pair. format.com's page 1 was an older
    // restart area (current LSN 0x100000), which under LFS 1.1 resolves to
    // offset 0 -- a restart page, not a record. The update sequence number
    // is the only thing that differs, at the USA and each sector's end.
    let (page0, rest) = head.split_at_mut(0x1000);
    let page1 = &mut rest[..0x1000];
    page1.copy_from_slice(page0);
    let usa = u16::from_le_bytes([page0[4], page0[5]]) as usize;
    let usn = u16::from_le_bytes([page0[usa], page0[usa + 1]]);
    let behind = if usn > 1 { usn - 1 } else { 0xFFFF };
    page1[usa..usa + 2].copy_from_slice(&behind.to_le_bytes());
    for sector_end in (512..=0x1000).step_by(512) {
        page1[sector_end - 2..sector_end].copy_from_slice(&behind.to_le_bytes());
    }
    // Pages 2 and 3: both tail copies of the checkpoint page, naming its
    // home. format.com's capture ends after page 2, so page 3 is added.
    let (home, page) = logfile_checkpoint_home();
    head.truncate(0x2000);
    for _ in 0..2 {
        let at = head.len();
        head.extend_from_slice(page);
        head[at + 0x08..at + 0x10].copy_from_slice(&home.to_le_bytes());
    }
    head
}

/// The checkpoint record page of [`LOGFILE_CANONICAL`] and the log offset
/// of its home: the page its LSN resolves to (#378). Pages 2 and 3 of
/// [`logfile_head`] are tail copies naming this offset.
fn logfile_checkpoint_home() -> (u64, &'static [u8]) {
    let page = &LOGFILE_CANONICAL[0x2000..0x3000];
    let lsn = u64::from_le_bytes(page[0x08..0x10].try_into().expect("8 bytes"));
    let ra = u16::from_le_bytes([LOGFILE_CANONICAL[0x18], LOGFILE_CANONICAL[0x19]]) as usize;
    let bits = u32::from_le_bytes(
        LOGFILE_CANONICAL[ra + 0x10..ra + 0x14]
            .try_into()
            .expect("4 bytes"),
    );
    let offset = crate::logfile::lsn_to_offset(lsn, bits).expect("format.com's LSN resolves");
    (offset - offset % 0x1000, page)
}

/// `$FILE_NAME` namespace values (Linux-NTFS documentation; Microsoft's
/// FILE_NAME devnote names the NTFS (0x01) and DOS (0x02) bits).
///
/// * `WIN32_DOS` (3) is used on every name we currently ship: root,
///   the canonical 0..10 system files, and `$Extend` itself. All
///   these names fit DOS 8.3.
/// * `POSIX` (0) is used for every `$Extend` child, in both its in-record
///   `$FILE_NAME` and its `$I30` entry. Iter L's byte truth (2026-05-22,
///   clean Windows-format reference) measured this namespace for every
///   child; chkdsk Stage 2 rejects longer names such as `$RmMetadata` when
///   they are incorrectly stamped `WIN32_DOS`.
const NAMESPACE_POSIX: u8 = 0;
const NAMESPACE_WIN32_DOS: u8 = 3;

/// MFT record numbers + canonical names for the system metafiles we
/// populate. Pair the constants with [`rec::name`] so callers never
/// re-type the magic strings (`"$Secure"` vs `"$Sercure"` would
/// otherwise compile fine and produce a broken volume).
pub mod rec {
    pub const MFT: u32 = 0;
    pub const MFTMIRR: u32 = 1;
    pub const LOGFILE: u32 = 2;
    pub const VOLUME: u32 = 3;
    pub const ATTRDEF: u32 = 4;
    pub const ROOT: u32 = 5;
    pub const BITMAP: u32 = 6;
    pub const BOOT: u32 = 7;
    pub const BADCLUS: u32 = 8;
    pub const SECURE: u32 = 9;
    pub const UPCASE: u32 = 10;
    pub const EXTEND: u32 = 11;
    // Records 12..15 are reserved (no $FILE_NAME, not in root $I30).
    // Microsoft format.com leaves these as in-use 304-byte placeholder
    // records — see build_reserved_placeholder + the loop in
    // format_filesystem.
    //
    // Slots 16..18 are $Extend's children. scan-f-scan experiments
    // (2026-05-24) proved that chkdsk /scan exits 13 unless $ObjId,
    // $Reparse, and $RmMetadata are present under $Extend at format
    // time; chkdsk /f creates them if absent, and scan2 then exits 0.
    // The earlier Iter L warning about TxF Event 136 was based on a
    // broken S4-v1 that omitted VIEW_INDEX (0x0008) from $Reparse.
    // With correct flags all three ship safely.
    pub const OBJID: u32 = 16; // $Extend\$ObjId   VIEW_INDEX
    pub const REPARSE: u32 = 17; // $Extend\$Reparse VIEW_INDEX
    pub const QUOTA: u32 = 18; // $Extend\$Quota   VIEW_INDEX (empty $O/$Q indexes)
                               // $RmMetadata intentionally omitted: chkdsk /scan accepts $ObjId+$Reparse
                               // without $RmMetadata (scan-f-scan 2026-05-24). Including an empty
                               // $RmMetadata causes "corrupt basic file structure" because chkdsk
                               // expects its $I30 to contain $Repair/$TxfLog/$Txf children; shipping
                               // those chains is out of scope.

    /// Canonical NTFS name for each system MFT record (root → "."
    /// per filesystem convention; everything else is `$Name`). This
    /// is the single source of truth — every call site that needs
    /// `"$Secure"` or `"$MFT"` must go through this so a typo cannot
    /// produce a broken-but-compiling volume.
    ///
    /// Returns `Some(&'static str)` for known system MFT records
    /// (0..=11 minus the reserved 5/12..15 placeholders that have
    /// no `$FILE_NAME`) and `None` otherwise.
    ///
    /// # Note on `cluster_size`
    ///
    /// Under NTFS 1.2 (pre-upgrade), rec 9 was named `$Quota` on
    /// small-cluster volumes and chkdsk enforced that convention. With
    /// NTFS 3.1 (our current format), the kernel performs the 1.2→3.1
    /// upgrade (renaming `$Quota`→`$Secure`, among other changes) via
    /// `UPGRADE_ON_MOUNT` when a 1.2 volume is first mounted. Since we
    /// write NTFS 3.1 directly, rec 9 is `$Secure` at every cluster
    /// size. The `cluster_size` parameter is retained for call-site
    /// symmetry (all callers already pass it) but is currently unused.
    pub fn name(rec_num: u32, _cluster_size: u32) -> Option<&'static str> {
        Some(match rec_num {
            MFT => "$MFT",
            MFTMIRR => "$MFTMirr",
            LOGFILE => "$LogFile",
            VOLUME => "$Volume",
            ATTRDEF => "$AttrDef",
            ROOT => ".",
            BITMAP => "$Bitmap",
            BOOT => "$Boot",
            BADCLUS => "$BadClus",
            SECURE => "$Secure",
            UPCASE => "$UpCase",
            EXTEND => "$Extend",
            OBJID => "$ObjId",
            REPARSE => "$Reparse",
            QUOTA => "$Quota",
            _ => return None,
        })
    }
}

/// Named NTFS attribute stream identifiers. These are the **named**
/// `$DATA` / `$INDEX_ROOT` / `$INDEX_ALLOCATION` / `$BITMAP` streams
/// we emit at format time AND read back at runtime. Centralising
/// them here makes the spellings review-able in one place and
/// prevents typos at call sites (both write-path `mkfs` and
/// read-path `index_io` / `idx_block` go through this module).
pub mod stream {
    /// `$BadClus:$Bad` — non-resident sparse $DATA carrying the
    /// volume's bad-cluster bitmap. Empty at fresh format.
    pub const BAD: &str = "$Bad";

    /// `$Secure:$SDS` — non-resident $DATA carrying every security
    /// descriptor on the volume (mirrored at +0x40000).
    pub const SDS: &str = "$SDS";

    /// `$Secure:$SDH` — INDEX_ROOT (+ optional INDEX_ALLOCATION) for
    /// the security-descriptor-by-hash view index.
    pub const SDH: &str = "$SDH";

    /// `$Secure:$SII` — INDEX_ROOT (+ optional INDEX_ALLOCATION) for
    /// the security-descriptor-by-id view index.
    pub const SII: &str = "$SII";

    /// `$UpCase:$Info` — 32-byte resident $DATA carrying the CRC64
    /// of the $UpCase table (Iter M-2 byte truth).
    pub const INFO: &str = "$Info";

    /// `$I30` — every directory's file-name index. Used as both the
    /// INDEX_ROOT attribute name and the INDEX_ALLOCATION /
    /// BITMAP / etc. stream name when the directory grows.
    pub const I30: &str = "$I30";

    /// `$ObjId:$O` / `$Quota:$O` — object-id and quota view indexes.
    pub const O: &str = "$O";

    /// `$Reparse:$R` — reparse-point view index.
    pub const R: &str = "$R";

    /// `$Quota:$Q` — quota table view index (keyed by owner_id).
    pub const Q: &str = "$Q";

    /// UTF-16-LE encoding of a stream name. NTFS attribute headers
    /// store names as raw UTF-16 code units (no NUL); this is the
    /// one place that conversion happens, so a typo upstream can't
    /// produce a malformed-but-compiling name buffer.
    pub fn utf16(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }
}

/// How many MFT records `$MFTMirr` holds: the first four -- `$MFT`,
/// `$MFTMirr`, `$LogFile` and `$Volume` -- or, when a cluster holds more
/// than four records, every record in one cluster, which is what Windows'
/// formatter writes (#481: a 64 KiB-cluster volume's mirror declares and
/// holds 64 records). The mirror's declared `$DATA` length is this many
/// records, and exactly this many records are copied into it -- the two
/// are read together by anything that recovers from the mirror, so they
/// are written from one number. [`crate::mft_io::mirror_records_bound`]
/// is the same rule, read back from a volume's boot sector.
fn mftmirr_records(cluster_size: u32, mft_record_size: u32) -> u64 {
    (u64::from(cluster_size) / u64::from(mft_record_size)).max(4)
}

/// Size of the root directory's index blocks, as the boot sector declares.
const INDEX_BLOCK_SIZE: u32 = 4096;

fn directory_index_block_size(cluster_size: u32, record_size: u32) -> u32 {
    if record_size == 512 && cluster_size < INDEX_BLOCK_SIZE {
        INDEX_BLOCK_SIZE / 2
    } else {
        INDEX_BLOCK_SIZE
    }
}

/// The longest volume label, in UTF-16 code units: `$VOLUME_NAME` holds 64
/// bytes, and Windows' formatter refuses a longer label.
pub const MAX_LABEL_UNITS: usize = 32;

/// What [`format_filesystem`] writes, decided and checked before a byte is:
/// the geometry, where each system file goes, the label and the serial.
///
/// [`plan_format`] makes one, and [`format_with_plan`] writes exactly it,
/// so a dry run that reports a plan and a format that applies one cannot
/// disagree. Every refusal the formatter makes is made while planning,
/// before the target is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FormatPlan {
    /// The size the volume was planned for, in bytes. The volume is the
    /// whole clusters this holds.
    pub size_bytes: u64,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    /// The allocation unit, in bytes.
    pub cluster_size: u32,
    /// Bytes per MFT record (FILE record segment).
    pub mft_record_size: u32,
    /// Bytes per directory index block, as the boot sector declares it.
    pub index_block_size: u32,
    /// Clusters laid out: the volume is `clusters * cluster_size` bytes,
    /// and its last cluster holds the backup boot sector.
    pub clusters: u64,
    /// The boot sector's `NumberSectors`: every sector of the volume but
    /// the last, which holds the backup boot sector.
    pub total_sectors: u64,
    /// `total_sectors` in whole clusters, which is what Windows reports as
    /// the volume's total clusters (`fsutil fsinfo ntfsinfo`).
    pub total_clusters: u64,
    pub mft_lcn: u64,
    pub mft_clusters: u64,
    /// The records `$MFT` holds when the volume is new.
    pub mft_records: u64,
    pub logfile_lcn: u64,
    pub logfile_clusters: u64,
    pub bitmap_lcn: u64,
    pub bitmap_clusters: u64,
    pub upcase_lcn: u64,
    pub upcase_clusters: u64,
    pub attrdef_lcn: u64,
    pub attrdef_clusters: u64,
    /// The cluster holding `$MFT`'s own `$BITMAP`.
    pub mft_bitmap_lcn: u64,
    /// `$Secure:$SDS`'s first cluster. The stream is one contiguous run
    /// covering the primary block through the mirror entry.
    pub sds_lcn: u64,
    /// The root directory's first index block, used only when its system
    /// entries do not fit a resident `$INDEX_ROOT`.
    pub root_index_lcn: u64,
    pub root_index_clusters: u64,
    pub mftmirr_lcn: u64,
    /// The records `$MFTMirr` holds: the first four, or every record in
    /// one cluster when a cluster holds more, as Windows writes it.
    pub mftmirr_records: u64,
    pub mftmirr_clusters: u64,
    pub backup_boot_lcn: u64,
    pub label: String,
    pub serial: u64,
}

impl FormatPlan {
    /// The bytes `$LogFile` occupies.
    pub fn logfile_bytes(&self) -> u64 {
        self.logfile_clusters * u64::from(self.cluster_size)
    }
}

/// Plan an NTFS volume of `size_bytes`, refusing anything the formatter
/// cannot write, and write nothing. `serial` is drawn at random when not
/// given, and the plan carries the one drawn: [`format_with_plan`] then
/// writes that serial.
pub fn plan_format(
    size_bytes: u64,
    cluster_size: u32,
    mft_record_size: u32,
    label: Option<&str>,
    serial: Option<u64>,
) -> Result<FormatPlan, Error> {
    if !cluster_size.is_power_of_two() || !(512..=65536).contains(&cluster_size) {
        return Err(Error::invalid(format!(
            "invalid cluster_size {cluster_size}"
        )));
    }
    if !mft_record_size.is_power_of_two() || !(512..=16384).contains(&mft_record_size) {
        return Err(Error::invalid(format!(
            "invalid mft_record_size {mft_record_size}"
        )));
    }
    let label = label.unwrap_or("");
    let label_units = label.encode_utf16().count();
    if label_units > MAX_LABEL_UNITS {
        return Err(Error::invalid(format!(
            "the label is {label_units} UTF-16 code units, and $VOLUME_NAME holds {MAX_LABEL_UNITS}"
        )));
    }
    let bytes_per_sector: u16 = 512;
    if (cluster_size as u64) < bytes_per_sector as u64 {
        return Err(Error::io("cluster_size < bytes_per_sector"));
    }
    let sectors_per_cluster = cluster_size / bytes_per_sector as u32;
    let cluster_count = size_bytes / cluster_size as u64;
    if cluster_count < 1024 {
        return Err(Error::io(format!(
            "volume too small: {cluster_count} clusters"
        )));
    }

    // Layout planning ------------------------------------------------------
    // mft_lcn must sit past the cluster region $Boot's $DATA claims
    // (8 KiB conventional). At 4 KiB cluster that's 2 clusters and our
    // historic mft_lcn=4 leaves a 2-cluster gap; at 1 KiB cluster the
    // 8 KiB boot spans 8 clusters and a hardcoded 4 puts MFT *inside*
    // $Boot's $DATA mapping — chkdsk reports `Corrupt master file
    // table. CHKDSK aborted` (matrix run-20260503-024058 cluster-1k
    // and cluster-512). Cap to max(4, boot_clusters).
    let boot_clusters_for_layout: u64 = 8192u64.div_ceil(cluster_size as u64);
    let mft_lcn: u64 = boot_clusters_for_layout.max(4);
    // Leave enough initially-addressable records for a directory to cross
    // the resident-root boundary and exercise more than one INDX leaf.
    // Record I/O is still contiguous today, so exhausting a 64-record MFT
    // before that ordinary index shape was reachable made the directory
    // capacity depend on an unrelated allocator ceiling.
    let mft_clusters: u64 = (mft_record_size as u64 * 128)
        .div_ceil(cluster_size as u64)
        .max(1);
    let mft_records_capacity: u64 = mft_clusters * cluster_size as u64 / mft_record_size as u64;
    if mft_records_capacity < 24 {
        return Err(Error::io("MFT initial allocation too small"));
    }

    let logfile_lcn = mft_lcn + mft_clusters;
    // $LogFile sized at 0x3B0000 (3866624 bytes / ~3.78 MiB). The
    // value MUST match the `file_size` field encoded inside the
    // baked LOGFILE_CANONICAL restart pages — ntfs.sys reads
    // restart-area.file_size at mount and chkdsk compares it to
    // the on-disk allocated length. With our previous 1 MiB sizing,
    // chkdsk reported "CHKDSK is adjusting the size of the log file"
    // because the restart area declared 3866624 but the file was
    // 1048576. Aligning the two clears the warning.
    //
    // 0x3B0000 is what Microsoft's format.com produced for our
    // 256 MiB / 4 KiB-cluster reference; for cluster sizes other
    // than 4 KiB the value rounds up to the nearest cluster.
    const LOGFILE_TARGET_BYTES: u64 = 0x3B_0000;
    let logfile_clusters: u64 = LOGFILE_TARGET_BYTES.div_ceil(cluster_size as u64);

    let bitmap_lcn = logfile_lcn + logfile_clusters;
    let bitmap_bytes: u64 = cluster_count.div_ceil(8);
    let bitmap_clusters: u64 = bitmap_bytes.div_ceil(cluster_size as u64);

    let upcase_lcn = bitmap_lcn + bitmap_clusters;
    let upcase_bytes: u64 = 128 * 1024;
    let upcase_clusters: u64 = upcase_bytes.div_ceil(cluster_size as u64);

    // $AttrDef placement was historically computed in the rec 4 block
    // (`attrdef_lcn = upcase_lcn + upcase_clusters`). Moving it into
    // layout planning so $MFT's bitmap can be placed immediately
    // after — otherwise both end up at the same LCN and $AttrDef's
    // write clobbers the $MFT bitmap cluster.
    let attrdef_lcn = upcase_lcn + upcase_clusters;
    let attrdef_clusters: u64 = (16 * 160u64).div_ceil(cluster_size as u64).max(1);

    // $MFT's own $BITMAP attribute is non-resident on Microsoft's
    // reference output (per-record byte-diff: ref ships an attribute
    // header pointing at a single cluster of bitmap data; our previous
    // code shipped a 32-byte resident attribute, leaving the on-disk
    // record 40 bytes shorter than the reference). After fixing
    // $LogFile, ntfs.sys advances past the log read but then trips
    // Event ID 55 ("MFT contains a corrupted file record") while
    // parsing $MFT's record itself. Diag write-smoke-20260502-161433.
    //
    // Allocate one cluster immediately after $AttrDef to hold the
    // bitmap bytes (only mft_records_capacity/8 bytes used; rest of
    // the cluster is zero-padded — same shape as Microsoft's output).
    let mft_bitmap_lcn = attrdef_lcn + attrdef_clusters;

    // $Secure:$SDS data — one contiguous run from the primary block
    // through the mirror at file offset 0x40000, placed immediately
    // after $MFT's $BITMAP cluster. Windows `format` allocates it this
    // way: its 256 MiB volumes carry a single 0x41-cluster run at 4 KiB
    // clusters with attribute flags 0. A sparse middle, which this crate
    // once wrote, is refused by Slate's checker (#837).
    let sds_primary_lcn = mft_bitmap_lcn + MFT_BITMAP_CLUSTERS;
    let sds_mirror_lcn = sds_primary_lcn + sds_clusters(cluster_size) - 1;

    // The mirror holds MFT records 0..3 -- $MFT, $MFTMirr, $LogFile and
    // $Volume, the four a repair needs to reach everything else -- and
    // the rest of their cluster when it holds more, as Windows' does.
    let mftmirr_record_count = mftmirr_records(cluster_size, mft_record_size);
    let mftmirr_bytes: u64 = mftmirr_record_count * mft_record_size as u64;
    // The allocation is cluster-granular, so it rounds up, and the
    // declared length is whole records: a cluster is filled with records,
    // never declared past the ones written -- see the $DATA lengths below.
    let mftmirr_clusters: u64 = mftmirr_bytes.div_ceil(cluster_size as u64);

    let backup_boot_lcn = cluster_count - 1;

    // The root directory's first index block. It is used only when the
    // root's twelve system entries do not fit a resident $INDEX_ROOT in
    // one MFT record -- 1024-byte records, the size Windows formats
    // with (#436). Records large enough to hold them keep the resident
    // root, and this cluster stays free.
    let root_index_lcn = sds_mirror_lcn + 1;
    let index_block_size = directory_index_block_size(cluster_size, mft_record_size);
    let root_index_clusters: u64 = u64::from(index_block_size).div_ceil(cluster_size as u64);

    let last_used_lcn =
        root_index_lcn + u64::from(INDEX_BLOCK_SIZE).div_ceil(u64::from(cluster_size));
    let mftmirr_lcn = (cluster_count / 2).max(last_used_lcn + 1);
    if last_used_lcn >= mftmirr_lcn || mftmirr_lcn + mftmirr_clusters >= backup_boot_lcn {
        return Err(Error::io("volume too small for chosen layout"));
    }

    // The boot sector counts every sector but the last, which holds the
    // backup boot sector (see `build_boot_sector`).
    let total_sectors = cluster_count * u64::from(sectors_per_cluster) - 1;
    Ok(FormatPlan {
        size_bytes,
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        mft_record_size,
        index_block_size,
        clusters: cluster_count,
        total_sectors,
        total_clusters: total_sectors / u64::from(sectors_per_cluster),
        mft_lcn,
        mft_clusters,
        mft_records: mft_records_capacity,
        logfile_lcn,
        logfile_clusters,
        bitmap_lcn,
        bitmap_clusters,
        upcase_lcn,
        upcase_clusters,
        attrdef_lcn,
        attrdef_clusters,
        mft_bitmap_lcn,
        sds_lcn: sds_primary_lcn,
        root_index_lcn,
        root_index_clusters,
        mftmirr_lcn,
        mftmirr_records: mftmirr_record_count,
        mftmirr_clusters,
        backup_boot_lcn,
        label: label.to_string(),
        serial: serial.unwrap_or_else(generate_serial),
    })
}

/// `$MFT`'s own `$BITMAP` takes one cluster.
const MFT_BITMAP_CLUSTERS: u64 = 1;

/// Clusters in `$Secure:$SDS`'s single run: the 256 KiB primary block
/// plus the cluster holding the mirror entry that starts at
/// [`crate::sds::SDS_MIRROR_GAP`].
fn sds_clusters(cluster_size: u32) -> u64 {
    crate::sds::SDS_MIRROR_GAP / cluster_size as u64 + 1
}

/// Format an NTFS volume in place over a [`BlockIo`]: [`plan_format`],
/// then [`format_with_plan`].
pub fn format_filesystem(
    dev: &mut dyn BlockIo,
    size_bytes: u64,
    cluster_size: u32,
    mft_record_size: u32,
    label: Option<&str>,
    serial: Option<u64>,
) -> Result<(), Error> {
    let plan = plan_format(size_bytes, cluster_size, mft_record_size, label, serial)?;
    format_with_plan(dev, &plan)
}

/// Write the volume `plan` describes over a [`BlockIo`].
///
/// The plan is checked again first: one changed after [`plan_format`]
/// made it is refused, so what is written is always a plan the formatter
/// validated.
pub fn format_with_plan(dev: &mut dyn BlockIo, plan: &FormatPlan) -> Result<(), Error> {
    let checked = plan_format(
        plan.size_bytes,
        plan.cluster_size,
        plan.mft_record_size,
        Some(&plan.label),
        Some(plan.serial),
    )?;
    if checked != *plan {
        return Err(Error::invalid(
            "the format plan was changed after plan_format made it; plan again instead",
        ));
    }
    if dev.size() < plan.size_bytes {
        return Err(Error::io(format!(
            "device size {} < requested format size {}",
            dev.size(),
            plan.size_bytes
        )));
    }

    let bytes_per_sector = plan.bytes_per_sector;
    let sectors_per_cluster = plan.sectors_per_cluster;
    let cluster_size = plan.cluster_size;
    let mft_record_size = plan.mft_record_size;
    let cluster_count = plan.clusters;
    let mft_lcn = plan.mft_lcn;
    let mft_clusters = plan.mft_clusters;
    let mft_records_capacity = plan.mft_records;
    let logfile_lcn = plan.logfile_lcn;
    let logfile_clusters = plan.logfile_clusters;
    let bitmap_lcn = plan.bitmap_lcn;
    let bitmap_clusters = plan.bitmap_clusters;
    let upcase_lcn = plan.upcase_lcn;
    let upcase_clusters = plan.upcase_clusters;
    let attrdef_lcn = plan.attrdef_lcn;
    let attrdef_clusters = plan.attrdef_clusters;
    let mft_bitmap_lcn = plan.mft_bitmap_lcn;
    let mft_bitmap_clusters = MFT_BITMAP_CLUSTERS;
    let sds_primary_lcn = plan.sds_lcn;
    let sds_total_clusters = sds_clusters(cluster_size);
    let mftmirr_lcn = plan.mftmirr_lcn;
    let mftmirr_record_count = plan.mftmirr_records;
    let mftmirr_clusters = plan.mftmirr_clusters;
    let root_index_lcn = plan.root_index_lcn;
    let root_index_clusters = plan.root_index_clusters;
    let backup_boot_lcn = plan.backup_boot_lcn;
    let mftmirr_bytes: u64 = mftmirr_record_count * mft_record_size as u64;
    let bitmap_bytes: u64 = cluster_count.div_ceil(8);
    let label = plan.label.as_str();
    let serial = plan.serial;
    let now = nt_time_now();

    // 0. Zero out critical regions ---------------------------------------
    // We only zero what we'll touch (not the entire device — too slow for a
    // 1 GiB+ volume in tests). The MFT region, bitmap region, MFTMirr,
    // upcase region, and backup boot all get explicit writes below.

    // 1. Boot sector + backup --------------------------------------------
    let boot = build_boot_sector(
        bytes_per_sector,
        sectors_per_cluster as u8,
        cluster_count,
        mft_lcn,
        mftmirr_lcn,
        cluster_size,
        mft_record_size,
        serial,
    )?;
    dev.write_all_at(0, &boot)?;
    // Backup boot lives at the LAST 512-byte sector of the volume —
    // byte offset (cluster_count * cluster_size) - bytes_per_sector
    // — matching what publicly documented NTFS layout descriptions
    // say ntfs.sys probes via BPB.NumberSectors. Was previously
    // written at start-of-last-cluster; that was 7 sectors too early
    // for the 4 KiB / 512 default and triggered Event ID 55
    // ("corruption discovered, exact nature unknown") on
    // mac-format-tiny-32mib (diag iter-20260502-054124). Moving it to
    // the last sector cleared Event 55 on tiny (iter-20260502-061249).
    let volume_bytes = cluster_count * cluster_size as u64;
    let backup_boot_byte_offset = volume_bytes - bytes_per_sector as u64;
    dev.write_all_at(backup_boot_byte_offset, &boot)?;

    // 2. $LogFile — write 12 KiB of canonical RSTR + RCRD pages
    // captured byte-for-byte from a Microsoft `format.com` reference
    // run (diag run-20260502-154836). Pages 0/1 are paired log-restart
    // pages (RSTR magic, USA-protected, declaring "log clean / no
    // replay"); page 2 is a single sentinel RCRD record. The remaining
    // 1 MiB - 12 KiB is filled with 0xFF, matching what `format.com`
    // produces on a fresh volume.
    //
    // ntfs.sys reads the restart pages at mount, picks the one with
    // the higher current_lsn, validates the client array, and decides
    // whether the volume needs replay. Without these pages the read
    // fails internally and surfaces as Event ID 55 ("corruption
    // discovered, exact nature unknown") plus ERROR_NO_SYSTEM_RESOURCES
    // on every subsequent write.
    let log_size_bytes = logfile_clusters * cluster_size as u64;
    let logfile_off = logfile_lcn * cluster_size as u64;
    let head = logfile_head();
    dev.write_all_at(logfile_off, &head)?;
    let pad_off = logfile_off + head.len() as u64;
    let pad_len = log_size_bytes - head.len() as u64;
    write_filled(dev, pad_off, pad_len, 0xFF)?;
    // The checkpoint page at its home, which LFS 1.1 reads it from.
    let (home, page) = logfile_checkpoint_home();
    if home + page.len() as u64 > log_size_bytes {
        return Err(Error::io(format!(
            "$LogFile of {log_size_bytes} bytes cannot hold its checkpoint page at {home:#x}"
        )));
    }
    dev.write_all_at(logfile_off + home, page)?;

    // 3. $UpCase data -----------------------------------------------------
    let upcase_data = upcase::generate_upcase_table();
    let upcase_value_bytes = upcase_data.len() as u64; // 128 KiB exact
    dev.write_all_at(upcase_lcn * cluster_size as u64, &upcase_data)?;
    // Zero remainder of last upcase cluster if any.
    let pad = upcase_clusters * cluster_size as u64 - upcase_value_bytes;
    if pad > 0 {
        write_filled(
            dev,
            upcase_lcn * cluster_size as u64 + upcase_value_bytes,
            pad,
            0,
        )?;
    }

    // 4. $Bitmap data -----------------------------------------------------
    let mut bitmap = vec![0u8; (bitmap_clusters * cluster_size as u64) as usize];
    // Mark every cluster we've placed on disk.
    let mut allocate = |start: u64, count: u64| -> Result<(), Error> {
        for c in start..start + count {
            if c >= cluster_count {
                return Err(Error::io(format!(
                    "tried to allocate cluster {c} past volume end {cluster_count}"
                )));
            }
            let byte = (c / 8) as usize;
            let bit = (c % 8) as u8;
            bitmap[byte] |= 1u8 << bit;
        }
        Ok(())
    };
    // $Boot's MFT record claims a 2-cluster $DATA (covering 8192
    // bytes of boot region per Microsoft convention) at LCN 0..1.
    // Both clusters must be marked allocated so chkdsk doesn't
    // report `Found 0x1 clusters allocated to file "$Boot" at
    // offset "0x1" marked as free` (smoke diag run-20260502-174506).
    let boot_clusters_bitmap: u64 = 8192u64.div_ceil(cluster_size as u64);
    allocate(0, boot_clusters_bitmap)?;
    allocate(mft_lcn, mft_clusters)?;
    allocate(logfile_lcn, logfile_clusters)?;
    allocate(bitmap_lcn, bitmap_clusters)?;
    allocate(upcase_lcn, upcase_clusters)?;
    allocate(attrdef_lcn, attrdef_clusters)?;
    allocate(mft_bitmap_lcn, mft_bitmap_clusters)?;
    allocate(sds_primary_lcn, sds_total_clusters)?;
    allocate(mftmirr_lcn, mftmirr_clusters)?;
    allocate(backup_boot_lcn, 1)?;
    // Trailing bits past `cluster_count` (within the final byte) must be
    // set so they are never picked by the allocator.
    if !cluster_count.is_multiple_of(8) {
        let last_byte = (cluster_count / 8) as usize;
        for bit in (cluster_count % 8)..8 {
            bitmap[last_byte] |= 1u8 << bit;
        }
    }
    dev.write_all_at(bitmap_lcn * cluster_size as u64, &bitmap)?;

    // 4b. $Secure:$SDS data ----------------------------------------------
    //
    // Sub-PR S2: one canonical SD entry (`security_id = 0x100`, hash
    // computed via `sds::sdh_hash`) at file offset 0, mirrored
    // byte-identical at file offset 0x40000 (256 KiB) per the public
    // NTFS layout. The whole run is written, zeros included, because
    // it is not sparse: its initialized length covers the gap, so stale
    // device bytes there would be read back as stream content.
    let canonical_sd_entry = crate::sds::SdEntry {
        security_id: 0x100,
        sd: SD_SYSFILE_RW,
    };
    let sds_stream = crate::sds::build_sds(&[canonical_sd_entry]);
    let mut sds_run = vec![0u8; (sds_total_clusters * cluster_size as u64) as usize];
    sds_run[..sds_stream.len()].copy_from_slice(&sds_stream);
    dev.write_all_at(sds_primary_lcn * cluster_size as u64, &sds_run)?;

    // 5. MFT records ------------------------------------------------------
    let rs = mft_record_size as usize;
    let bps = bytes_per_sector;

    let mft_record_layout = MftLayout {
        record_size: rs,
        bytes_per_sector: bps,
        nt_time: now,
    };

    let mut mft_buf = vec![0u8; (mft_clusters * cluster_size as u64) as usize];
    let mut secure_overflow = Vec::new();

    // Collected during rec 0..11 building so root's $I30 can carry an
    // INDEX_ENTRY per system file. Microsoft's reference root $I30
    // contains all 12 system files (incl. `.` itself); chkdsk Stage 2
    // reports them as orphaned ("Detected orphaned file $X (N), should
    // be recovered into directory file 5") when the index is empty.
    // Per-record byte-diff in iter13 (rust-fs-ntfs-diag iter-20260502-024032).
    // Tuple: (rec_num, name, is_dir, data_alloc, data_real).
    let mut sys_entries: Vec<(u32, &'static str, bool, u64, u64)> = Vec::with_capacity(12);

    // record 0: $MFT
    {
        let mft_data_runs = vec![DataRun {
            starting_vcn: 0,
            length: mft_clusters,
            lcn: Some(mft_lcn),
        }];
        let mp = encode_runs(&mft_data_runs)?;
        let data_attr = build_nonresident_data_attribute(
            3,
            mft_clusters * cluster_size as u64,
            mft_clusters * cluster_size as u64,
            mft_clusters * cluster_size as u64,
            (mft_clusters as i64) - 1,
            &mp,
        )?;
        let bitmap_value_size = mft_records_capacity.div_ceil(8) as usize;
        // Slots 0..10: canonical system files; 11: $Extend; 12..15:
        // reserved placeholders; 16..18: $Extend children ($ObjId,
        // $Reparse, $Quota). Slots 19+ left free.
        let mut allocated: Vec<u32> = (0u32..=10u32).collect();
        for slot in 11..mft_records_capacity.min(16) as u32 {
            allocated.push(slot);
        }
        for slot in [rec::OBJID, rec::REPARSE, rec::QUOTA] {
            if (slot as u64) < mft_records_capacity {
                allocated.push(slot);
            }
        }
        let mft_bitmap_value = make_mft_internal_bitmap(bitmap_value_size, &allocated);
        // Reference's $MFT $BITMAP is non-resident: 1 cluster allocated,
        // first N bytes carry the bitmap, rest is zero-padded. Match
        // that shape — see the mft_bitmap_lcn comment up top for why.
        let mft_bitmap_cluster_off = mft_bitmap_lcn * cluster_size as u64;
        let mut bitmap_cluster = vec![0u8; cluster_size as usize];
        bitmap_cluster[..bitmap_value_size].copy_from_slice(&mft_bitmap_value);
        dev.write_all_at(mft_bitmap_cluster_off, &bitmap_cluster)?;
        let bitmap_runs = vec![DataRun {
            starting_vcn: 0,
            length: mft_bitmap_clusters,
            lcn: Some(mft_bitmap_lcn),
        }];
        let bitmap_mp = encode_runs(&bitmap_runs)?;
        let bitmap_attr = build_nonresident_attribute(
            0xB0,
            None,
            4,
            bitmap_value_size as u64,
            mft_bitmap_clusters * cluster_size as u64,
            bitmap_value_size as u64,
            (mft_bitmap_clusters as i64) - 1,
            &bitmap_mp,
        )?;
        // $MFT $FILE_NAME tracks the MFT's $DATA size — the bytes
        // backing the MFT as a file. mft_clusters * cluster_size is
        // exactly what build_nonresident_data_attribute uses above.
        let mft_data_size = mft_clusters * cluster_size as u64;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::MFT,
            rec::name(rec::MFT, cluster_size).expect("known rec_num"),
            false,
            mft_data_size,
            mft_data_size,
            &[data_attr, bitmap_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::MFT, rec_bytes)?;
        sys_entries.push((
            rec::MFT,
            rec::name(rec::MFT, cluster_size).expect("known rec_num"),
            false,
            mft_data_size,
            mft_data_size,
        ));
    }

    // record 1: $MFTMirr  — non-resident $DATA pointing at mftmirr_lcn.
    {
        let runs = vec![DataRun {
            starting_vcn: 0,
            length: mftmirr_clusters,
            lcn: Some(mftmirr_lcn),
        }];
        let mp = encode_runs(&runs)?;
        // allocated is the cluster-rounded extent; data and initialized
        // are the four records that are actually there.
        //
        // These used to be the same rounded number, and a repair tool
        // divides the DATA length by the record size to learn how many
        // of $MFT's records it may recover from the mirror. At 64 KiB
        // clusters with 4 KiB records that said sixteen, and twelve of
        // the sixteen were zeros -- so a recovery would have written
        // zeros over $AttrDef, the root directory, $Bitmap, $Boot,
        // $BadClus, $Secure, $UpCase and $Extend, destroying the volume
        // it was invoked to save.
        let allocated_bytes = mftmirr_clusters * cluster_size as u64;
        let data_attr = build_nonresident_data_attribute(
            3,
            mftmirr_bytes,
            allocated_bytes,
            mftmirr_bytes,
            (mftmirr_clusters as i64) - 1,
            &mp,
        )?;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::MFTMIRR,
            rec::name(rec::MFTMIRR, cluster_size).expect("known rec_num"),
            false,
            allocated_bytes,
            mftmirr_bytes,
            &[data_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::MFTMIRR, rec_bytes)?;
        sys_entries.push((
            rec::MFTMIRR,
            rec::name(rec::MFTMIRR, cluster_size).expect("known rec_num"),
            false,
            allocated_bytes,
            mftmirr_bytes,
        ));
    }

    // record 2: $LogFile
    {
        let runs = vec![DataRun {
            starting_vcn: 0,
            length: logfile_clusters,
            lcn: Some(logfile_lcn),
        }];
        let mp = encode_runs(&runs)?;
        let len_bytes = logfile_clusters * cluster_size as u64;
        let data_attr = build_nonresident_data_attribute(
            3,
            len_bytes,
            len_bytes,
            len_bytes,
            (logfile_clusters as i64) - 1,
            &mp,
        )?;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::LOGFILE,
            rec::name(rec::LOGFILE, cluster_size).expect("known rec_num"),
            false,
            len_bytes,
            len_bytes,
            &[data_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::LOGFILE, rec_bytes)?;
        sys_entries.push((
            rec::LOGFILE,
            rec::name(rec::LOGFILE, cluster_size).expect("known rec_num"),
            false,
            len_bytes,
            len_bytes,
        ));
    }

    // record 3: $Volume
    {
        let label_utf16: Vec<u16> = label.encode_utf16().collect();
        let mut volume_name_value = Vec::with_capacity(label_utf16.len() * 2);
        for c in &label_utf16 {
            volume_name_value.extend_from_slice(&c.to_le_bytes());
        }
        let volume_name_attr = build_resident_unnamed(ATTR_VOLUME_NAME, 3, &volume_name_value);

        // $VOLUME_INFORMATION: reserved(8) + major(1) + minor(1) + flags(2)
        //
        // version 3.1, flags 0x0080 (MODIFIED_BY_CHKDSK).
        //
        // 3.1 matches Windows fresh-format output (S3.1 upgrade
        // 2026-05-24: all system records now carry the v3.x 72-byte
        // $STD_INFO with SecurityId, so 3.1 is self-consistent).
        // Earlier iterations used 1.2 to avoid a "v3.1 + v1.x STD_INFO"
        // mismatch that ntfs.sys flagged as Critical Event 55; that
        // mismatch is now resolved.
        //
        // 0x0080 (MODIFIED_BY_CHKDSK) prevents ntfs.sys from queuing
        // a proactive scan on every mount (Iter M-3 trace confirmed
        // 0x0000 causes chkdsk /scan exit 13 even with clean metadata).
        // 0x0004 (UPGRADE_ON_MOUNT) is intentionally absent: on a
        // /scan snapshot mount the upgrade can't complete (read-only
        // snapshot), causing a Critical Event 55 (Iter M-2 trace).
        let mut vi = vec![0u8; 12];
        vi[8] = 3;
        vi[9] = 1;
        vi[10..12].copy_from_slice(&0x0080u16.to_le_bytes());
        let volume_info_attr = build_resident_unnamed(ATTR_VOLUME_INFORMATION, 4, &vi);

        // Empty $DATA at attr_id=5 to satisfy callers that look one up.
        let attrs = vec![build_resident_unnamed(ATTR_DATA, 5, &[])];
        let mut combined = vec![volume_name_attr, volume_info_attr];
        combined.extend(attrs);
        // $Volume's $DATA is empty (resident, zero bytes), so $FILE_NAME
        // sizes are 0/0.
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::VOLUME,
            rec::name(rec::VOLUME, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &combined,
        )?;
        place_record(&mut mft_buf, rs, rec::VOLUME, rec_bytes)?;
        sys_entries.push((
            rec::VOLUME,
            rec::name(rec::VOLUME, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
        ));
    }

    // record 4: $AttrDef (canonical NTFS 3.1, 2560 bytes / 16 entries)
    {
        let attrdef_blob = build_attrdef_table();
        // Sanity: the layout-planning attrdef_clusters must be at
        // least as big as the actual blob; if build_attrdef_table is
        // ever extended past 1 cluster, planning needs to know.
        debug_assert!(
            attrdef_blob.len() as u64 <= attrdef_clusters * cluster_size as u64,
            "attrdef_clusters too small for blob of {} bytes",
            attrdef_blob.len()
        );
        // Write attrdef bytes (zero-pad to cluster boundary).
        let mut padded = attrdef_blob.clone();
        let pad_to = (attrdef_clusters * cluster_size as u64) as usize;
        padded.resize(pad_to, 0);
        dev.write_all_at(attrdef_lcn * cluster_size as u64, &padded)?;

        let runs = vec![DataRun {
            starting_vcn: 0,
            length: attrdef_clusters,
            lcn: Some(attrdef_lcn),
        }];
        let mp = encode_runs(&runs)?;
        let data_attr = build_nonresident_data_attribute(
            3,
            attrdef_blob.len() as u64,
            attrdef_clusters * cluster_size as u64,
            attrdef_blob.len() as u64,
            (attrdef_clusters as i64) - 1,
            &mp,
        )?;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::ATTRDEF,
            rec::name(rec::ATTRDEF, cluster_size).expect("known rec_num"),
            false,
            attrdef_clusters * cluster_size as u64,
            attrdef_blob.len() as u64,
            &[data_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::ATTRDEF, rec_bytes)?;
        sys_entries.push((
            rec::ATTRDEF,
            rec::name(rec::ATTRDEF, cluster_size).expect("known rec_num"),
            false,
            attrdef_clusters * cluster_size as u64,
            attrdef_blob.len() as u64,
        ));
    }

    // record 5: root directory "." — built last so $I30 can include
    // INDEX_ENTRY for every system file (rec 0..11). See block at end of
    // this function.

    // record 6: $Bitmap (non-resident $DATA over bitmap_lcn..)
    {
        let runs = vec![DataRun {
            starting_vcn: 0,
            length: bitmap_clusters,
            lcn: Some(bitmap_lcn),
        }];
        let mp = encode_runs(&runs)?;
        let value_len = bitmap_bytes;
        let data_attr = build_nonresident_data_attribute(
            3,
            value_len,
            bitmap_clusters * cluster_size as u64,
            value_len,
            (bitmap_clusters as i64) - 1,
            &mp,
        )?;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::BITMAP,
            rec::name(rec::BITMAP, cluster_size).expect("known rec_num"),
            false,
            bitmap_clusters * cluster_size as u64,
            value_len,
            &[data_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::BITMAP, rec_bytes)?;
        sys_entries.push((
            rec::BITMAP,
            rec::name(rec::BITMAP, cluster_size).expect("known rec_num"),
            false,
            bitmap_clusters * cluster_size as u64,
            value_len,
        ));
    }

    // record 7: $Boot — non-resident, single-cluster run at LCN 0,
    // value_length = 8192 (boot file is conventionally 8 KiB).
    {
        let boot_value_len: u64 = 8192;
        let boot_clusters: u64 = boot_value_len.div_ceil(cluster_size as u64);
        let runs = vec![DataRun {
            starting_vcn: 0,
            length: boot_clusters,
            lcn: Some(0),
        }];
        let mp = encode_runs(&runs)?;
        let data_attr = build_nonresident_data_attribute(
            3,
            boot_value_len,
            boot_clusters * cluster_size as u64,
            boot_value_len,
            (boot_clusters as i64) - 1,
            &mp,
        )?;
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::BOOT,
            rec::name(rec::BOOT, cluster_size).expect("known rec_num"),
            false,
            boot_clusters * cluster_size as u64,
            boot_value_len,
            &[data_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::BOOT, rec_bytes)?;
        sys_entries.push((
            rec::BOOT,
            rec::name(rec::BOOT, cluster_size).expect("known rec_num"),
            false,
            boot_clusters * cluster_size as u64,
            boot_value_len,
        ));
    }

    // record 8: $BadClus — empty unnamed $DATA + named "$Bad" sparse
    // covering the whole volume (no clusters allocated; just
    // bookkeeping).
    {
        let empty_data = build_resident_unnamed(ATTR_DATA, 3, &[]);

        // Named $Bad: sparse run covering the *data* portion of the
        // volume — all clusters EXCEPT the last (which holds the
        // backup boot sector and is excluded by NTFS convention).
        // Microsoft `format.com` uses length = cluster_count - 1
        // (matrix run-20260503-072644 reference: 94191 clusters in
        // bitmap, $Bad covers 94191; ours pre-fix covered 65536 on a
        // 65535-cluster volume, off by one). The mismatch caused
        // chkdsk /scan to flag the volume needing offline /F.
        let bad_clusters = cluster_count - 1;
        let bad_runs = vec![DataRun {
            starting_vcn: 0,
            length: bad_clusters,
            lcn: None,
        }];
        let bad_mp = encode_runs(&bad_runs)?;
        let bad_attr = build_sparse_nonresident_data_attribute(
            Some(stream::BAD),
            4,
            bad_clusters * cluster_size as u64,
            bad_clusters * cluster_size as u64,
            0,
            0,
            (bad_clusters as i64) - 1,
            &bad_mp,
        )?;
        // $BadClus's unnamed $DATA is empty (resident, zero bytes); the
        // sparse named $Bad attribute is what carries the cluster
        // bookkeeping. $FILE_NAME tracks the unnamed $DATA, which is
        // empty — sizes are 0/0. (Microsoft's reference matches this.)
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::BADCLUS,
            rec::name(rec::BADCLUS, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &[empty_data, bad_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::BADCLUS, rec_bytes)?;
        sys_entries.push((
            rec::BADCLUS,
            rec::name(rec::BADCLUS, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
        ));
    }

    // record 9: $Secure — POPULATED, not a stub. It carries a
    // non-resident `$SDS` holding one canonical security descriptor
    // (plus its mirror at SDS_MIRROR_GAP) and one-entry `$SDH` / `$SII`
    // view indexes pointing at it. The three claims that used to stand
    // here were each false and are recorded so they are not re-derived:
    //
    //   * "for v1 we ship empty placeholders" — the empty layout existed
    //     and was abandoned: chkdsk's open of `$Secure:$SDS` failed with
    //     STATUS_OBJECT_PATH_NOT_FOUND on it (Iter H Procmon trace).
    //   * "we set [the SD pointer] to 0 (default DACL)" — 0 is the value
    //     that FAILS. Every system record references security_id 0x100,
    //     the canonical `$SDS` entry, because `/scan` validates the
    //     SecurityId→$SDS linkage and exits 13 on SecurityId 0.
    //   * "slot 9 is `$Quota` at non-4K cluster sizes" — `rec::name`
    //     returns `$Secure` for slot 9 at every cluster size, and says
    //     why: a volume written as NTFS 3.1 names it `$Secure`
    //     throughout. Renaming the slot would break `$Secure` on every
    //     volume this crate formats.
    {
        // The IS_VIEW_INDEX flag applies to a slot that hosts named view
        // indexes, which `$Secure` does ($SDH / $SII) — so keep the
        // flag-setting branch in build_system_record unchanged.
        //
        // Sub-PR S1 (see docs/implementation-plan-secure-and-extend.md
        // §"Sub-PR S1") adds the three named streams chkdsk's Iter H
        // Procmon trace shows it opens on `$Secure`:
        //   * named `$DATA`        "$SDS" — empty (S2 populates).
        //   * named `$INDEX_ROOT`  "$SDH" — empty (header + END
        //     sentinel only).
        //   * named `$INDEX_ROOT`  "$SII" — empty (header + END
        //     sentinel only).
        // chkdsk's open of `\Device\…\$Secure:$SDS` failed with
        // STATUS_OBJECT_PATH_NOT_FOUND on the previous (empty-stub)
        // layout; S1 makes those three opens succeed. Index-block
        // size is 4 KiB (the same value the populated `$I30` uses).
        let empty_data = build_resident_unnamed(ATTR_DATA, 3, &[]);
        let sdh_name = stream::utf16(stream::SDH);
        let sii_name = stream::utf16(stream::SII);

        // Sub-PR S2: $SDS becomes non-resident with one canonical SD
        // entry at offset 0 and its mirror at file offset 0x40000, in
        // one contiguous, unflagged run of `sds_total_clusters`
        // clusters starting at sds_primary_lcn: VCN 0 holds the primary
        // entry and VCN 0x40000 / cluster_size the mirror. Windows
        // `format` writes this shape; the sparse middle this crate once
        // used made Slate's checker refuse the whole `$Secure` (#837).
        let sds_runs = vec![DataRun {
            starting_vcn: 0,
            length: sds_total_clusters,
            lcn: Some(sds_primary_lcn),
        }];
        let sds_mp = encode_runs(&sds_runs)?;
        // data_length: bytes from offset 0 through the end of the
        // mirror entry's DATA, and it is not rounded. `SD_SYSFILE_RW`
        // is 104 bytes, so header + SD is 124; the mirror starts at
        // SDS_MIRROR_GAP (0x40000) and its data ends at 0x4007C.
        //
        // THE 16-BYTE ALIGNMENT IS A PROPERTY OF THE NEXT ENTRY'S
        // OFFSET, not of this length: `sds::entry_len` rounds 124 up to
        // 128 so a following entry starts aligned, and there is no
        // following entry here. Writing the rounded 0x40080 would claim
        // four bytes of padding that were never written.
        // allocated_length is the whole run.
        let sds_data_len = crate::sds::SDS_MIRROR_GAP
            + (crate::sds::SDS_HEADER_LEN as u64)
            + SD_SYSFILE_RW.len() as u64;
        let sds_alloc_len = sds_total_clusters * cluster_size as u64;
        let sds_last_vcn = sds_total_clusters as i64 - 1;
        let sds_data = build_nonresident_attribute(
            ATTR_DATA,
            Some(stream::SDS),
            4,
            sds_data_len,
            sds_alloc_len,
            sds_data_len,
            sds_last_vcn,
            &sds_mp,
        )?;

        // $SDH: one entry. Key (8 bytes) = (hash, security_id);
        // value (20 bytes) = (hash, security_id, sds_offset, sds_size).
        let sds_size_u32 = crate::sds::SDS_HEADER_LEN + SD_SYSFILE_RW.len() as u32;
        let sd_hash = crate::sds::sdh_hash(SD_SYSFILE_RW);
        let security_id: u32 = 0x100;
        let sds_offset: u64 = 0;

        let mut sdh_key = [0u8; 8];
        sdh_key[0..4].copy_from_slice(&sd_hash.to_le_bytes());
        sdh_key[4..8].copy_from_slice(&security_id.to_le_bytes());
        let mut sdh_value = [0u8; 20];
        sdh_value[0..4].copy_from_slice(&sd_hash.to_le_bytes());
        sdh_value[4..8].copy_from_slice(&security_id.to_le_bytes());
        sdh_value[8..16].copy_from_slice(&sds_offset.to_le_bytes());
        sdh_value[16..20].copy_from_slice(&sds_size_u32.to_le_bytes());
        let mut sdh_entries = build_view_index_entry(&sdh_key, &sdh_value);
        sdh_entries.extend_from_slice(&build_view_index_last_entry());
        let sdh_index_root = build_populated_named_index_root_attr(
            5,
            &sdh_name,
            0,
            COLLATION_NTOFS_SECURITY_HASH,
            4096,
            cluster_size,
            &sdh_entries,
        );

        // $SII: one entry. Key (4 bytes) = security_id;
        // value (20 bytes) = same as $SDH's value.
        let sii_key = security_id.to_le_bytes();
        let mut sii_entries = build_view_index_entry(&sii_key, &sdh_value);
        sii_entries.extend_from_slice(&build_view_index_last_entry());
        let sii_index_root = build_populated_named_index_root_attr(
            6,
            &sii_name,
            0,
            COLLATION_NTOFS_ULONG,
            4096,
            cluster_size,
            &sii_entries,
        );

        let mut attributes = vec![empty_data, sds_data, sdh_index_root, sii_index_root];
        if rs == 512 {
            secure_overflow = attributes.split_off(1);
        }
        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::SECURE,
            rec::name(rec::SECURE, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &attributes,
        )?;
        place_record(&mut mft_buf, rs, rec::SECURE, rec_bytes)?;
        sys_entries.push((
            rec::SECURE,
            rec::name(rec::SECURE, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
        ));
    }

    // record 10: $UpCase
    {
        let runs = vec![DataRun {
            starting_vcn: 0,
            length: upcase_clusters,
            lcn: Some(upcase_lcn),
        }];
        let mp = encode_runs(&runs)?;
        let data_attr = build_nonresident_data_attribute(
            3,
            upcase_value_bytes,
            upcase_clusters * cluster_size as u64,
            upcase_value_bytes,
            (upcase_clusters as i64) - 1,
            &mp,
        )?;

        // Iter M-2 2026-05-22: $UpCase:$Info named resident $DATA
        // stream (32 bytes). A freshly-formatted Windows volume
        // (`windows-fresh-256m.bin`, chkdsk exit 0 confirmed) carries
        // this stream on rec 10:
        //   +0x00 u32  total length of this stream = 0x20
        //   +0x04 u32  reserved (0)
        //   +0x08 u64  CRC64 of the $UpCase table content
        //   +0x10 u8[16] reserved (zero)
        // Our $UpCase content is byte-identical to Windows' canonical
        // 128 KiB table (verified md5 match Iter M-2), so the same hash
        // (0xDADC_7E77_6B1B_690C, little-endian on disk) applies. The
        // absence of `$Info` is one of the structural divergences
        // ntfs.sys's /scan-only checks flag as "exact nature unknown"
        // — Event 55 raised at every mount.
        let mut info_value = vec![0u8; 32];
        info_value[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        info_value[8..16].copy_from_slice(&0xDADC_7E77_6B1B_690Cu64.to_le_bytes());
        let info_name = stream::utf16(stream::INFO);
        let info_attr = build_resident_named(ATTR_DATA, 4, &info_name, &info_value);

        let rec_bytes = build_system_record(
            &mft_record_layout,
            rec::UPCASE,
            rec::name(rec::UPCASE, cluster_size).expect("known rec_num"),
            false,
            upcase_clusters * cluster_size as u64,
            upcase_value_bytes,
            &[data_attr, info_attr],
        )?;
        place_record(&mut mft_buf, rs, rec::UPCASE, rec_bytes)?;
        sys_entries.push((
            rec::UPCASE,
            rec::name(rec::UPCASE, cluster_size).expect("known rec_num"),
            false,
            upcase_clusters * cluster_size as u64,
            upcase_value_bytes,
        ));
    }

    // record 11: $Extend — directory whose `$I30` enumerates three
    // $Extend children: $ObjId (slot 16), $Reparse (slot 17), $Quota
    // (slot 18). scan-f-scan experiments (2026-05-24) proved that
    // $Extend contains $ObjId, $Reparse and $Quota (slots 16, 17, 18).
    //
    // $Extend: $STD_INFO + $FILE_NAME + $I30 with entries for the
    // three children built immediately below.
    {
        let extend_ref = encode_file_reference(rec::EXTEND as u64, rec::EXTEND as u16);
        let mut extend_children: Vec<(u32, &str)> = vec![
            (
                rec::OBJID,
                rec::name(rec::OBJID, cluster_size).expect("known"),
            ),
            (
                rec::REPARSE,
                rec::name(rec::REPARSE, cluster_size).expect("known"),
            ),
            (
                rec::QUOTA,
                rec::name(rec::QUOTA, cluster_size).expect("known"),
            ),
        ];
        extend_children.sort_by(|a, b| collate_file_name(a.1, b.1));

        let mut entries_blob: Vec<u8> = Vec::new();
        for &(child_rec, child_name) in &extend_children {
            let child_seq: u16 = child_rec as u16;
            let child_ref = encode_file_reference(child_rec as u64, child_seq);
            // Unlike the root's skeleton keys, Windows `format` keys each
            // $Extend child with the duplicated information of the child's
            // own $FILE_NAME: its times, zero sizes and attributes
            // 0x20000006 (#838, the win-4k slate-oracle case of #696).
            let mut stream = build_file_name_stream(
                extend_ref,
                mft_record_layout.nt_time,
                child_name,
                false,
                true,
                0,
                0,
                NAMESPACE_POSIX,
            )?;
            let attributes = u32::from_le_bytes(stream[56..60].try_into().expect("4 bytes"));
            stream[56..60].copy_from_slice(&(attributes | FA_NTFS_VIEW_INDEX).to_le_bytes());
            entries_blob.extend_from_slice(&build_index_entry(child_ref, &stream, false));
        }
        entries_blob.extend_from_slice(&build_index_entry(0, &[], true));
        let extend_index_lcn = if cluster_size >= INDEX_BLOCK_SIZE {
            8192u64.div_ceil(u64::from(cluster_size))
        } else {
            root_index_lcn + root_index_clusters
        };
        let rec_bytes = build_directory_record(
            dev,
            plan,
            &mft_record_layout,
            rec::EXTEND,
            &entries_blob,
            extend_index_lcn,
        )?;
        place_record(&mut mft_buf, rs, rec::EXTEND, rec_bytes)?;
        sys_entries.push((
            rec::EXTEND,
            rec::name(rec::EXTEND, cluster_size).expect("known rec_num"),
            true,
            0,
            0,
        ));
    }

    // $Extend children — $ObjId (VIEW_INDEX), $Reparse (VIEW_INDEX),
    // $RmMetadata (DIRECTORY). Slot ordering matches chkdsk /f output
    // (2026-05-24 scan-f-scan experiments). These three are required for
    // chkdsk /scan to exit 0; without them /scan exits 13 and queues
    // offline repairs.
    {
        let index_block_size: u32 = 4096;
        let last_entry = build_view_index_last_entry();

        // $ObjId: empty $O view index (COLLATION_NTOFS_ULONGS = 0x13)
        let o_name = stream::utf16(stream::O);
        let o_index_root = build_populated_named_index_root_attr(
            3,
            &o_name,
            0,
            COLLATION_NTOFS_ULONGS,
            index_block_size,
            cluster_size,
            &last_entry,
        );
        let objid_rec = build_system_record_with_parent(
            &mft_record_layout,
            rec::OBJID,
            rec::EXTEND,
            rec::name(rec::OBJID, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &[o_index_root],
        )?;
        place_record(&mut mft_buf, rs, rec::OBJID, objid_rec)?;

        // $Reparse: empty $R view index (COLLATION_NTOFS_ULONGS = 0x13).
        // A resident-only $INDEX_ROOT is sufficient; chkdsk accepts this
        // layout when the MFT record flags are 0x000D (IN_USE|0x04|VIEW_INDEX).
        let r_name = stream::utf16(stream::R);
        let r_index_root = build_populated_named_index_root_attr(
            3,
            &r_name,
            0,
            COLLATION_NTOFS_ULONGS,
            index_block_size,
            cluster_size,
            &last_entry,
        );
        let reparse_rec = build_system_record_with_parent(
            &mft_record_layout,
            rec::REPARSE,
            rec::EXTEND,
            rec::name(rec::REPARSE, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &[r_index_root],
        )?;
        place_record(&mut mft_buf, rs, rec::REPARSE, reparse_rec)?;

        // $Quota: $O (SID→owner_id) and $Q (owner_id→quota_info) view indexes.
        // Shipping $Quota preemptively prevents the Windows NTFS driver from
        // creating it on first mount, which for sub-4K cluster sizes results in
        // an incomplete record (missing $O/$Q initialization) that chkdsk flags.
        //
        // Its contents are what Windows formats, at every cluster size (#862,
        // measured on windows-interrupted-1 at 4K and
        // windows-interrupted-small-cluster at 1K, tracking off): `$Q` holds
        // the quota control entry (OwnerID=1) and the default owner's entry
        // (OwnerID=0x100, BUILTIN\Administrators), and `$O` maps that owner's
        // SID to 0x100. An earlier format wrote OwnerID=1 alone at 4K+ and
        // Windows rebuilt quota on every online, having found `$O` empty;
        // with `$O` populated as Windows populates it, nothing is missing.
        //
        // Windows formats only 1 KiB and 4 KiB records. A 512-byte record
        // cannot hold both populated roots beside `$Quota`'s own attributes,
        // and there is no Windows layout to follow there, so it keeps the
        // control entry alone and an empty `$O`, as before #862.
        let windows_quota = mft_record_size >= 1024;
        let q_name = stream::utf16(stream::Q);
        let quota_control = build_default_quota_control(mft_record_layout.nt_time);
        let mut q_entries =
            build_view_index_entry(&QUOTA_CONTROL_OWNER.to_le_bytes(), &quota_control);
        let mut o_entries = Vec::new();
        if windows_quota {
            let mut default_owner = quota_control.to_vec();
            default_owner.extend_from_slice(&DEFAULT_QUOTA_OWNER_SID);
            q_entries.extend(build_view_index_entry(
                &DEFAULT_QUOTA_OWNER.to_le_bytes(),
                &default_owner,
            ));
            o_entries = build_view_index_entry(
                &DEFAULT_QUOTA_OWNER_SID,
                &DEFAULT_QUOTA_OWNER.to_le_bytes(),
            );
            // The four bytes padding the owner id to eight hold 0x20 in
            // every `$O` Windows formats: the same at 4K and 1K clusters,
            // in all 24 Windows-formatted volumes under test-disks/. No
            // reader interprets them; they are written so the entry is
            // byte-for-byte Windows' (tests/mkfs_quota_matches_windows.rs).
            o_entries[DEFAULT_QUOTA_OWNER_PAD] = 0x20;
        }
        q_entries.extend_from_slice(&last_entry);
        o_entries.extend_from_slice(&last_entry);
        let q_index_root = build_populated_named_index_root_attr(
            3,
            &q_name,
            0,
            COLLATION_NTOFS_ULONG,
            index_block_size,
            cluster_size,
            &q_entries,
        );
        let o_quota_name = stream::utf16(stream::O);
        let o_quota_index_root = build_populated_named_index_root_attr(
            4,
            &o_quota_name,
            0,
            COLLATION_NTOFS_SID,
            index_block_size,
            cluster_size,
            &o_entries,
        );
        let quota_rec = build_system_record_with_parent(
            &mft_record_layout,
            rec::QUOTA,
            rec::EXTEND,
            rec::name(rec::QUOTA, cluster_size).expect("known rec_num"),
            false,
            0,
            0,
            &[o_quota_index_root, q_index_root],
        )?;
        place_record(&mut mft_buf, rs, rec::QUOTA, quota_rec)?;
    }

    // record 5: root directory "." — built AFTER rec 0..4 and rec 6..11
    // so we have every system file's name + $DATA size to emit as
    // INDEX_ENTRYs in `$I30`. Microsoft's reference root contains
    // entries for all 12 system files (incl. `.` itself); chkdsk Stage 2
    // walks `$I30` and reports every record absent from it as orphaned.
    // Per-record byte-diff in iter13 (rust-fs-ntfs-diag iter-20260502-024032)
    // confirmed reference $I30 = 0x468 bytes (12 entries + LAST sentinel)
    // vs ours = 0x30 bytes (just the LAST sentinel).
    {
        sys_entries.push((
            rec::ROOT,
            rec::name(rec::ROOT, cluster_size).expect("known rec_num"),
            true,
            0,
            0,
        ));
        sys_entries.sort_by(|a, b| collate_file_name(a.1, b.1));

        // Every system $FILE_NAME's parent is the root directory at
        // (rec=5, seq=5). Same convention used by `build_system_record`.
        let parent_ref = encode_file_reference(rec::ROOT as u64, 5);

        let mut entries_blob: Vec<u8> = Vec::new();
        for &(rec_num, name, is_dir, alloc, real) in &sys_entries {
            // sequence_number = max(1, rec_num) per iter11 byte-diff.
            let seq: u16 = if rec_num == 0 { 1 } else { rec_num as u16 };
            // Microsoft's reference root $I30 ships skeleton streams
            // (parent_ref + name only; timestamps + sizes + fa zeroed)
            // for every system entry EXCEPT $MFT, which keeps its
            // populated values. Byte-corroboration:
            // run-20260503-011545/mac-format-label-empty/reference-mft-16recs.bin
            // — entries 0..4,6..10 carry zeros at offsets 0x08..0x40
            // of the stream; entry 5 ($MFT) keeps the populated form.
            // Diverging from this triggers Event ID 55 "$I30:$INDEX_ROOT
            // corrupt" on rec 5 (chkdsk /scan exit 13).
            let stream = if rec_num == rec::MFT {
                build_file_name_stream(
                    parent_ref,
                    mft_record_layout.nt_time,
                    name,
                    is_dir,
                    true,
                    alloc,
                    real,
                    NAMESPACE_WIN32_DOS,
                )?
            } else {
                build_skeleton_fn_stream(parent_ref, name, NAMESPACE_WIN32_DOS)?
            };
            let entry =
                build_index_entry(encode_file_reference(rec_num as u64, seq), &stream, false);
            entries_blob.extend_from_slice(&entry);
        }
        // LAST sentinel terminates the inline index.
        entries_blob.extend_from_slice(&build_index_entry(0, &[], true));

        let rec_bytes = build_directory_record(
            dev,
            plan,
            &mft_record_layout,
            rec::ROOT,
            &entries_blob,
            root_index_lcn,
        )?;
        place_record(&mut mft_buf, rs, rec::ROOT, rec_bytes)?;
    }

    // 12..15 reserved-slot placeholders. Slot 11 is now $Extend (Sub-PR
    // S3); slots 12..15 remain as 304-byte placeholders matching
    // Microsoft format.com's first-64-MFT-records reference layout.
    for slot in 12..mft_records_capacity.min(16) as u32 {
        let rec_bytes = build_reserved_placeholder(&mft_record_layout, slot)?;
        place_record(&mut mft_buf, rs, slot, rec_bytes)?;
    }

    // Records the mirror covers past the sixteen above are free records,
    // formatted rather than zeroed, so the mirror's copy of each is a
    // record a repair can read (#481): Windows' mirror of a 64 KiB
    // cluster holds 64 `FILE` records.
    for slot in (rec::QUOTA + 1)..mftmirr_record_count.min(mft_records_capacity) as u32 {
        let rec_bytes = build_free_record(&mft_record_layout, slot)?;
        place_record(&mut mft_buf, rs, slot, rec_bytes)?;
    }

    // 6. Write $MFT to disk + mirror its first records --------------------
    dev.write_all_at(mft_lcn * cluster_size as u64, &mft_buf)?;

    let mirror_size = (mftmirr_record_count as usize * rs).min(mft_buf.len());
    let mut mirror = vec![0u8; (mftmirr_clusters * cluster_size as u64) as usize];
    mirror[..mirror_size].copy_from_slice(&mft_buf[..mirror_size]);
    dev.write_all_at(mftmirr_lcn * cluster_size as u64, &mirror)?;

    if !secure_overflow.is_empty() {
        let mut secure = crate::attr_list::ListedFile::open(dev, u64::from(rec::SECURE))?;
        for attribute in secure_overflow {
            if let Err(error) = secure.add(dev, attribute) {
                return Err(secure.abandon(dev, error));
            }
        }
        secure.commit(dev)?;
    }

    dev.sync()?;
    Ok(())
}

fn build_directory_record(
    dev: &mut dyn BlockIo,
    plan: &FormatPlan,
    layout: &MftLayout,
    record_number: u32,
    entries: &[u8],
    index_lcn: u64,
) -> Result<Vec<u8>, Error> {
    let name = rec::name(record_number, plan.cluster_size).expect("known directory record");
    let index_root =
        build_populated_index_root_attr(3, plan.index_block_size, plan.cluster_size, entries);
    let resident = build_system_record(layout, record_number, name, true, 0, 0, &[index_root]);
    if let Ok(record) = resident {
        return Ok(record);
    }
    let mut block = build_first_indx_block(
        entries,
        plan.index_block_size as usize,
        plan.bytes_per_sector,
    )?;
    apply_fixup_on_write_magic(&mut block, plan.bytes_per_sector, b"INDX")?;
    let block_bytes = plan.root_index_clusters * u64::from(plan.cluster_size);
    block.resize(block_bytes as usize, 0);
    dev.write_all_at(index_lcn * u64::from(plan.cluster_size), &block)?;

    let first_byte = index_lcn / 8;
    let last_byte = (index_lcn + plan.root_index_clusters - 1) / 8;
    let mut bitmap = vec![0u8; (last_byte - first_byte + 1) as usize];
    let bitmap_offset = plan.bitmap_lcn * u64::from(plan.cluster_size) + first_byte;
    dev.read_exact_at(bitmap_offset, &mut bitmap)?;
    for cluster in index_lcn..index_lcn + plan.root_index_clusters {
        bitmap[(cluster / 8 - first_byte) as usize] |= 1u8 << (cluster % 8);
    }
    dev.write_all_at(bitmap_offset, &bitmap)?;

    let index_root = build_large_index_root_attr(3, plan.index_block_size, plan.cluster_size);
    let mapping = encode_runs(&[DataRun {
        starting_vcn: 0,
        length: plan.root_index_clusters,
        lcn: Some(index_lcn),
    }])?;
    let allocation = build_nonresident_attribute(
        ATTR_INDEX_ALLOCATION,
        Some(stream::I30),
        4,
        u64::from(plan.index_block_size),
        block_bytes,
        u64::from(plan.index_block_size),
        plan.root_index_clusters as i64 - 1,
        &mapping,
    )?;
    let block_bitmap = build_resident_named(
        ATTR_BITMAP,
        5,
        &stream::utf16(stream::I30),
        &[1, 0, 0, 0, 0, 0, 0, 0],
    );
    build_system_record(
        layout,
        record_number,
        name,
        true,
        0,
        0,
        &[index_root, allocation, block_bitmap],
    )
}

// ---------------------------------------------------------------------------
// Boot sector
// ---------------------------------------------------------------------------

fn build_boot_sector(
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    cluster_count: u64,
    mft_lcn: u64,
    mftmirr_lcn: u64,
    cluster_size: u32,
    mft_record_size: u32,
    serial: u64,
) -> Result<Vec<u8>, Error> {
    let mut b = vec![0u8; 512];
    // Jump instruction (3 bytes), per spec: EB 52 90.
    b[0] = 0xEB;
    b[1] = 0x52;
    b[2] = 0x90;
    // OEM: "NTFS    "
    b[3..11].copy_from_slice(NTFS_OEM);
    // BPB
    b[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
    b[0x0D] = sectors_per_cluster;
    // bytes 0x0E..0x10: reserved sectors = 0
    // 0x10..0x13: number of FATs (3 bytes) = 0
    // 0x13..0x15: root entries = 0
    // 0x15..0x17: total small sectors = 0
    b[0x15] = 0xF8; // media descriptor (fixed disk)
                    // 0x16..0x18: sectors per FAT = 0
    b[0x18..0x1A].copy_from_slice(&63u16.to_le_bytes()); // sectors per track (cosmetic)
    b[0x1A..0x1C].copy_from_slice(&255u16.to_le_bytes()); // heads
                                                          // 0x1C..0x20: hidden sectors = 0
                                                          // 0x20..0x24: total large sectors (FAT) = 0
    b[0x24..0x28].copy_from_slice(&0x00800080u32.to_le_bytes()); // signature byte for NTFS

    // BPB NumberSectors at offset 0x28: count of *data* sectors in the
    // volume, NOT counting the trailing backup-boot sector. Microsoft
    // format.com always writes (volume_sectors - 1). Corroborated in
    // iter13 (agent-840e-2026-05-02): a 96 MiB reference volume showed
    // NumberSectors=0x0002FEFF for 196352 partition sectors, i.e. N-1.
    // We previously wrote N (the full sector count); at >= 256 MiB the
    // off-by-one was tolerated by chkdsk + ntfs.sys, but at 32 MiB it
    // pushes the kernel's expected backup-boot location past EOV and
    // ntfs.sys refuses to mount the volume (Get-Volume reports
    // FileSystemType=Unknown, Size=0).
    let volume_sectors: u64 = cluster_count * (cluster_size as u64) / bytes_per_sector as u64;
    let number_sectors: u64 = volume_sectors - 1;
    b[0x28..0x30].copy_from_slice(&number_sectors.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
    b[0x38..0x40].copy_from_slice(&mftmirr_lcn.to_le_bytes());

    // clusters_per_mft_record encoding: positive when record >= cluster,
    // negative log2 when record < cluster.
    let cpmr: i8 = if (mft_record_size as u64) >= cluster_size as u64 {
        let n = mft_record_size as u64 / cluster_size as u64;
        if n > i8::MAX as u64 {
            return Err(Error::io(format!(
                "clusters_per_mft_record {n} exceeds i8 range"
            )));
        }
        n as i8
    } else {
        let log2 = (mft_record_size.trailing_zeros()) as i8;
        -log2
    };
    b[0x40] = cpmr as u8;
    b[0x41] = 0;
    b[0x42] = 0;
    b[0x43] = 0;

    // clusters_per_index_block (signed, same encoding). 4096-byte index
    // blocks; on a 4096-cluster volume that's 1.
    let cpib_raw = u64::from(directory_index_block_size(cluster_size, mft_record_size));
    let cpib: i8 = if cpib_raw >= cluster_size as u64 {
        (cpib_raw / cluster_size as u64) as i8
    } else {
        -(cpib_raw.trailing_zeros() as i8)
    };
    b[0x44] = cpib as u8;
    b[0x45] = 0;
    b[0x46] = 0;
    b[0x47] = 0;

    b[0x48..0x50].copy_from_slice(&serial.to_le_bytes());
    // 0x50..0x54: checksum = 0 (not validated by major drivers).

    // Bootstrap area: minimal halt loop (CLI; JMP $-1) so a stray
    // BIOS boot from this volume doesn't run garbage. The volume is
    // mounted, never executed; ntfs.sys / chkdsk don't validate
    // bootstrap code.
    b[0x54] = 0xFA; // CLI
    b[0x55] = 0xEB; // JMP $-1
    b[0x56] = 0xFE;
    // 0x57..0x1FE stay zero.
    b[0x1FE] = 0x55;
    b[0x1FF] = 0xAA;
    Ok(b)
}

// ---------------------------------------------------------------------------
// MFT record builder (system files)
// ---------------------------------------------------------------------------

struct MftLayout {
    record_size: usize,
    bytes_per_sector: u16,
    nt_time: u64,
}

fn build_system_record(
    layout: &MftLayout,
    record_number: u32,
    name: &str,
    is_dir: bool,
    // $FILE_NAME tracks the underlying $DATA's allocated + real sizes.
    // Pass 0 for both when the record has no $DATA (directories,
    // $Volume's empty $DATA). Microsoft's format.com populates these
    // fields with the canonical $DATA sizes; with them at 0, chkdsk
    // reports 'Attribute record (30, "") is corrupt'. Corroborated
    // against format.com reference in CI iter8 (mft-rec*-diff.txt).
    fn_data_alloc: u64,
    fn_data_real: u64,
    extra_attrs: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    // Default parent for slots 0..11 is the root directory (rec 5,
    // seq 5). Records nested under another system directory use the
    // `_with_parent` variant. None ship at format time today; future
    // `$Extend` descendants would be the typical caller.
    build_system_record_with_parent(
        layout,
        record_number,
        rec::ROOT,
        name,
        is_dir,
        fn_data_alloc,
        fn_data_real,
        extra_attrs,
    )
}

fn build_system_record_with_parent(
    layout: &MftLayout,
    record_number: u32,
    parent_record: u32,
    name: &str,
    is_dir: bool,
    fn_data_alloc: u64,
    fn_data_real: u64,
    extra_attrs: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    let rs = layout.record_size;
    let bps = layout.bytes_per_sector;
    if rs < 512 || !rs.is_multiple_of(bps as usize) {
        return Err(Error::invalid(format!("invalid record_size {rs}")));
    }

    let mut rec = vec![0u8; rs];
    rec[0..4].copy_from_slice(FILE_MAGIC);
    rec[REC_OFF_USA_OFFSET..REC_OFF_USA_OFFSET + 2]
        .copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
    let sectors = rs / usize::from(bps).min(512);
    rec[REC_OFF_USA_COUNT..REC_OFF_USA_COUNT + 2]
        .copy_from_slice(&((sectors + 1) as u16).to_le_bytes());
    // USA starts at 0x30 and consumes 2 bytes per slot (1 USN + N
    // saves). Round up to 8 for the first attribute. For 1024-byte /
    // 512-bps records this lands at 0x38 (matching record_build.rs).
    // For 4096-byte / 512-bps records this lands at 0x48.
    let attrs_offset = align8(USA_OFFSET + 2 + sectors * 2);
    rec[REC_OFF_LSN..REC_OFF_LSN + 8].copy_from_slice(&0u64.to_le_bytes());
    // Microsoft's format.com sets sequence_number = max(1, rec_number)
    // for system records (CI iter10 byte-diff: rec 5 has seq=5, rec 11
    // has seq=11, etc.). Our prior `seq=1` constant created a mismatch
    // against parent_reference's (rec=5, seq=5) that pointed at the
    // root: the children claimed parent (5,5) but the root itself had
    // seq=1, so chkdsk reported "Incorrect information was detected in
    // file record segment N" on every system record EXCEPT 0 and 1
    // (whose own seq=1 happened to match the constant).
    let rec_seq: u16 = if record_number == 0 {
        1
    } else {
        record_number as u16
    };
    rec[REC_OFF_SEQ..REC_OFF_SEQ + 2].copy_from_slice(&rec_seq.to_le_bytes());
    rec[REC_OFF_LINK_COUNT..REC_OFF_LINK_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rec[REC_OFF_ATTRS_OFFSET..REC_OFF_ATTRS_OFFSET + 2]
        .copy_from_slice(&(attrs_offset as u16).to_le_bytes());
    // MFT record header flags (publicly published NTFS layout):
    //   0x0001 MFT_RECORD_IN_USE
    //   0x0002 MFT_RECORD_IS_DIRECTORY (set when the record hosts an
    //          $I30 ($FILE_NAME) index — i.e. a normal directory)
    //   0x0004 (reserved / "is 4")
    //   0x0008 MFT_RECORD_IS_VIEW_INDEX (set when the record hosts a
    //          named view index — anything indexing something other
    //          than $FILE_NAME, e.g. $Secure's $SDH/$SII).
    //
    // chkdsk has hardcoded knowledge that record 9 is `$Secure` and
    // demands the VIEW_INDEX bit on its MFT header even when the
    // on-disk view-index attributes are absent (our v1 stub). CI
    // iter11 (chkdsk readonly diag dir 20260502-014556) reported
    // `Flags for file record segment 9 are incorrect` against an
    // otherwise-clean Stage 1; rec 9 was the only segment named.
    //
    // The Microsoft format.com reference can't corroborate this via
    // byte-diff — its rec 9 is `$Quota`, not `$Secure`, so the
    // comparable flag field is uninformative. Fix is keyed on the
    // public spec rather than a flag-byte diff.
    let is_view_index = matches!(
        record_number,
        rec::SECURE | rec::REPARSE | rec::OBJID | rec::QUOTA
    );
    // Only `$BadClus` carries a sparse stream. `$Secure:$SDS` is one
    // contiguous run, and Windows marks `$Secure` 0x20000006 in both
    // `$STANDARD_INFORMATION` and `$FILE_NAME`, without the sparse bit.
    let is_sparse = record_number == rec::BADCLUS;
    // VIEW_INDEX records need both 0x0004 (MFT_RECORD_HAS_VIEW_INDEX, indicating
    // a named non-$I30 index root is present) and 0x0008 (MFT_RECORD_IS_VIEW_INDEX).
    // Post-/f byte-diff (2026-05-24): slots 16/17 show 0x000D after /f fixes them.
    let flags: u16 =
        0x0001 | if is_dir { 0x0002 } else { 0x0000 } | if is_view_index { 0x000C } else { 0x0000 };
    rec[REC_OFF_FLAGS..REC_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    rec[REC_OFF_BYTES_ALLOCATED..REC_OFF_BYTES_ALLOCATED + 4]
        .copy_from_slice(&(rs as u32).to_le_bytes());
    rec[REC_OFF_BASE_FILE_REF..REC_OFF_BASE_FILE_REF + 8].copy_from_slice(&0u64.to_le_bytes());
    // next_attr_id: leave room for a few; pick high enough for any
    // future addition without colliding.
    rec[REC_OFF_NEXT_ATTR_ID..REC_OFF_NEXT_ATTR_ID + 2].copy_from_slice(&16u16.to_le_bytes());
    rec[REC_OFF_MFT_REC_NUM..REC_OFF_MFT_REC_NUM + 4].copy_from_slice(&record_number.to_le_bytes());
    rec[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&1u16.to_le_bytes());

    let mut cursor = attrs_offset;

    // Parent file-reference. For slots 0..11 the parent is the root
    // directory (rec 5, seq 5) — `.` parents to itself per NTFS
    // convention. Sub-PR S4 introduces nested system records (rec 16
    // `$Reparse` parented to rec 11 `$Extend`) where the parent's
    // sequence number must match the parent's own record header
    // (`max(1, rec_num)` per the rec_seq encoding above), otherwise
    // chkdsk reports "Incorrect information was detected in file
    // record segment N".
    let parent_seq: u16 = if parent_record == 0 {
        1
    } else {
        parent_record as u16
    };
    let parent_ref = encode_file_reference(parent_record as u64, parent_seq);

    // Every system record references the single canonical SD entry
    // shipped in `$Secure:$SDS` (security_id = 0x100).
    cursor = write_standard_information(
        &mut rec,
        cursor,
        0,
        layout.nt_time,
        is_dir,
        true,
        is_view_index,
        is_sparse,
        0x100,
    );
    let namespace = if parent_record == rec::EXTEND {
        NAMESPACE_POSIX
    } else {
        NAMESPACE_WIN32_DOS
    };
    cursor = write_file_name(
        &mut rec,
        cursor,
        1,
        parent_ref,
        name,
        layout.nt_time,
        is_dir,
        true,
        is_view_index,
        is_sparse,
        fn_data_alloc,
        fn_data_real,
        namespace,
    )?;

    for attr in extra_attrs {
        if cursor + attr.len() + 8 > rs {
            return Err(Error::io(format!(
                "system record {record_number} too small: need {} more bytes for attr",
                attr.len()
            )));
        }
        rec[cursor..cursor + attr.len()].copy_from_slice(attr);
        cursor += attr.len();
    }

    // The attribute end marker is the type 0xFFFFFFFF + a 4-byte length
    // field of 0, totalling 8 bytes — not 4. The buffer is zero-init,
    // so we only need to write the type, but bytes_used MUST include
    // the trailing 4-byte length=0. Microsoft format.com's reference
    // shows bytes_used = end_marker_offset + 8 across every system
    // record (CI iter9 byte-diff: rec0 ref=0x210 vs ours=0x17C, etc.).
    // chkdsk reports "First free byte offset corrected" when this is
    // off by 4.
    rec[cursor..cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    cursor += 8;
    rec[REC_OFF_BYTES_USED..REC_OFF_BYTES_USED + 4].copy_from_slice(&(cursor as u32).to_le_bytes());

    apply_fixup_on_write(&mut rec, bps)?;
    Ok(rec)
}

/// Build a FILE-magic placeholder for one of the reserved MFT slots
/// (11..15). `$STD_INFO + empty $DATA`, no `$FILE_NAME`. ntfs.sys
/// validates this layout at mount; raw-zero slots cause Event ID 55.
fn build_reserved_placeholder(layout: &MftLayout, record_number: u32) -> Result<Vec<u8>, Error> {
    let rs = layout.record_size;
    let bps = layout.bytes_per_sector;
    if rs < 512 || !rs.is_multiple_of(bps as usize) {
        return Err(Error::invalid(format!("invalid record_size {rs}")));
    }

    let mut rec = vec![0u8; rs];
    rec[0..4].copy_from_slice(FILE_MAGIC);
    rec[REC_OFF_USA_OFFSET..REC_OFF_USA_OFFSET + 2]
        .copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
    let sectors = rs / usize::from(bps).min(512);
    rec[REC_OFF_USA_COUNT..REC_OFF_USA_COUNT + 2]
        .copy_from_slice(&((sectors + 1) as u16).to_le_bytes());
    let attrs_offset = align8(USA_OFFSET + 2 + sectors * 2);
    rec[REC_OFF_LSN..REC_OFF_LSN + 8].copy_from_slice(&0u64.to_le_bytes());
    rec[REC_OFF_SEQ..REC_OFF_SEQ + 2].copy_from_slice(&(record_number as u16).to_le_bytes());
    // link_count = 0: these placeholders have no $FILE_NAME and are
    // therefore not linked from any directory. Microsoft's reference
    // sets link_count=0 here; ours previously set 1, which `chkdsk /F`
    // detected as inconsistent (post-/F dump shows link_count cleared
    // to 0 on slots 12-15) and which `chkdsk /scan` reports via
    // exit 13 ("found problems that must be fixed offline").
    // Diag: run-20260503-075833 reference rec 11-15 link_count=0
    // vs our pre-fix link_count=1.
    rec[REC_OFF_LINK_COUNT..REC_OFF_LINK_COUNT + 2].copy_from_slice(&0u16.to_le_bytes());
    rec[REC_OFF_ATTRS_OFFSET..REC_OFF_ATTRS_OFFSET + 2]
        .copy_from_slice(&(attrs_offset as u16).to_le_bytes());
    rec[REC_OFF_FLAGS..REC_OFF_FLAGS + 2].copy_from_slice(&0x0001u16.to_le_bytes()); // IN_USE
    rec[REC_OFF_BYTES_ALLOCATED..REC_OFF_BYTES_ALLOCATED + 4]
        .copy_from_slice(&(rs as u32).to_le_bytes());
    rec[REC_OFF_BASE_FILE_REF..REC_OFF_BASE_FILE_REF + 8].copy_from_slice(&0u64.to_le_bytes());
    rec[REC_OFF_NEXT_ATTR_ID..REC_OFF_NEXT_ATTR_ID + 2].copy_from_slice(&2u16.to_le_bytes());
    rec[REC_OFF_MFT_REC_NUM..REC_OFF_MFT_REC_NUM + 4].copy_from_slice(&record_number.to_le_bytes());
    rec[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&1u16.to_le_bytes());

    let mut cursor = attrs_offset;
    cursor = write_standard_information(
        &mut rec,
        cursor,
        0,
        layout.nt_time,
        false,
        true,
        false,
        false,
        0x100,
    );

    let data_attr = build_resident_unnamed(ATTR_DATA, 1, &[]);
    rec[cursor..cursor + data_attr.len()].copy_from_slice(&data_attr);
    cursor += data_attr.len();

    rec[cursor..cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    cursor += 8;
    rec[REC_OFF_BYTES_USED..REC_OFF_BYTES_USED + 4].copy_from_slice(&(cursor as u32).to_le_bytes());

    apply_fixup_on_write(&mut rec, bps)?;
    Ok(rec)
}

/// A free MFT record: the header and an empty attribute list, not in
/// use, with sequence number 0, which says it has never held a file, so
/// the first allocation of the slot gives it 1 as it would a zeroed one
/// (`mft_io::next_sequence_for_slot`).
fn build_free_record(layout: &MftLayout, record_number: u32) -> Result<Vec<u8>, Error> {
    let rs = layout.record_size;
    let bps = layout.bytes_per_sector;
    if rs < 512 || !rs.is_multiple_of(bps as usize) {
        return Err(Error::invalid(format!("invalid record_size {rs}")));
    }
    let mut rec = vec![0u8; rs];
    rec[0..4].copy_from_slice(FILE_MAGIC);
    rec[REC_OFF_USA_OFFSET..REC_OFF_USA_OFFSET + 2]
        .copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
    let sectors = rs / usize::from(bps).min(512);
    rec[REC_OFF_USA_COUNT..REC_OFF_USA_COUNT + 2]
        .copy_from_slice(&((sectors + 1) as u16).to_le_bytes());
    let attrs_offset = align8(USA_OFFSET + 2 + sectors * 2);
    rec[REC_OFF_ATTRS_OFFSET..REC_OFF_ATTRS_OFFSET + 2]
        .copy_from_slice(&(attrs_offset as u16).to_le_bytes());
    rec[REC_OFF_BYTES_ALLOCATED..REC_OFF_BYTES_ALLOCATED + 4]
        .copy_from_slice(&(rs as u32).to_le_bytes());
    rec[REC_OFF_MFT_REC_NUM..REC_OFF_MFT_REC_NUM + 4].copy_from_slice(&record_number.to_le_bytes());
    rec[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&1u16.to_le_bytes());
    rec[attrs_offset..attrs_offset + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    rec[REC_OFF_BYTES_USED..REC_OFF_BYTES_USED + 4]
        .copy_from_slice(&((attrs_offset + 8) as u32).to_le_bytes());
    apply_fixup_on_write(&mut rec, bps)?;
    Ok(rec)
}

fn place_record(
    mft_buf: &mut [u8],
    record_size: usize,
    record_number: u32,
    rec: Vec<u8>,
) -> Result<(), Error> {
    let off = (record_number as usize) * record_size;
    if off + record_size > mft_buf.len() {
        return Err(Error::io(format!("record {record_number} past MFT buffer")));
    }
    mft_buf[off..off + record_size].copy_from_slice(&rec);
    Ok(())
}

fn write_standard_information(
    rec: &mut [u8],
    at: usize,
    attr_id: u16,
    nt_time: u64,
    is_dir: bool,
    is_system: bool,
    is_view_index: bool,
    is_sparse: bool,
    security_id: u32,
) -> usize {
    // 72-byte NTFS 3.x $STANDARD_INFORMATION (Linux-NTFS documentation):
    //   4 timestamps (32) + DOSAttributes (4) + MaxVersions (4)
    //   + VersionNumber (4) + ClassId (4) + OwnerId (4) + SecurityId (4)
    //   + QuotaCharged (8) + USN (8).
    // All records use this form (S3.1 upgrade, 2026-05-24). Prior
    // iterations used the 48-byte v1.x form on system records to match
    // format.com's raw byte layout; ETW trace analysis revealed chkdsk
    // /scan validates SecurityId→$SDS linkage and exits 13 when
    // SecurityId=0 (the implicit value of the absent field in v1.x).
    // chkdsk /f confirms the correct fix: it upgrades every record to
    // the 72-byte form with SecurityId=0x100 and removes per-file $SD.
    let value_size = 72usize;
    let header_size = 24usize;
    let attr_length = align8(header_size + value_size);
    rec[at..at + 4].copy_from_slice(&ATTR_STANDARD_INFORMATION.to_le_bytes());
    rec[at + 4..at + 8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    rec[at + 8] = 0;
    rec[at + 9] = 0;
    rec[at + 10..at + 12].copy_from_slice(&(header_size as u16).to_le_bytes());
    rec[at + 12..at + 14].copy_from_slice(&0u16.to_le_bytes());
    rec[at + 14..at + 16].copy_from_slice(&attr_id.to_le_bytes());
    rec[at + 16..at + 20].copy_from_slice(&(value_size as u32).to_le_bytes());
    rec[at + 20..at + 22].copy_from_slice(&(header_size as u16).to_le_bytes());
    rec[at + 22] = 0;
    rec[at + 23] = 0;

    let v = at + header_size;
    rec[v..v + 8].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 8..v + 16].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 16..v + 24].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 24..v + 32].copy_from_slice(&nt_time.to_le_bytes());
    // file_attributes: system records get FA_HIDDEN|FA_SYSTEM only, no
    // FA_ARCHIVE. Microsoft `format.com`'s reference per-record byte-diff
    // (agent-8934-2026-05-02 iter19, diag iter-20260502-072713) shows
    // file_attributes = FA_HIDDEN|FA_SYSTEM (0x06) on every system record;
    // ours emitted 0x26 (HIDDEN|SYSTEM|ARCHIVE) before this fix.
    // Regular files keep FA_ARCHIVE.
    let mut fa: u32 = if is_system {
        FA_HIDDEN | FA_SYSTEM // matches Microsoft format.com reference output
    } else {
        let mut f = FA_ARCHIVE;
        if is_dir {
            f |= FA_NTFS_DIRECTORY;
        }
        f
    };
    // VIEW_INDEX records carry an internal 0x20000000 bit in file_attributes
    // (both $STD_INFO and $FILE_NAME). Post-/f byte-diff (2026-05-24) shows
    // this bit present on $ObjId and $Reparse after chkdsk repairs them.
    if is_view_index {
        fa |= FA_NTFS_VIEW_INDEX;
    }
    if is_sparse {
        fa |= crate::sparse::FILE_ATTRIBUTE_SPARSE_FILE;
    }
    rec[v + 32..v + 36].copy_from_slice(&fa.to_le_bytes());
    // SecurityId at value+0x34 (Microsoft's STANDARD_INFORMATION devnote). OwnerId (+0x30),
    // QuotaCharged (+0x38), USN (+0x40) stay zero (fresh-format defaults).
    rec[v + 0x34..v + 0x38].copy_from_slice(&security_id.to_le_bytes());
    at + attr_length
}

fn write_file_name(
    rec: &mut [u8],
    at: usize,
    attr_id: u16,
    parent_reference: u64,
    name: &str,
    nt_time: u64,
    is_dir: bool,
    is_system: bool,
    is_view_index: bool,
    is_sparse: bool,
    data_alloc: u64,
    data_real: u64,
    namespace: u8,
) -> Result<usize, Error> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > 255 {
        return Err(Error::invalid(format!(
            "invalid name length {}",
            utf16.len()
        )));
    }
    let header_size = 24usize;
    let key_fixed = 0x42usize;
    let value_size = key_fixed + utf16.len() * 2;
    let attr_length = align8(header_size + value_size);
    if at + attr_length > rec.len() {
        return Err(Error::io("$FILE_NAME doesn't fit"));
    }
    rec[at..at + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    rec[at + 4..at + 8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    rec[at + 8] = 0;
    rec[at + 9] = 0;
    rec[at + 10..at + 12].copy_from_slice(&(header_size as u16).to_le_bytes());
    rec[at + 12..at + 14].copy_from_slice(&0u16.to_le_bytes());
    rec[at + 14..at + 16].copy_from_slice(&attr_id.to_le_bytes());
    rec[at + 16..at + 20].copy_from_slice(&(value_size as u32).to_le_bytes());
    rec[at + 20..at + 22].copy_from_slice(&(header_size as u16).to_le_bytes());
    // indexed_flag = 1: corroborated against Microsoft format.com output
    // in CI iter8 — every $FILE_NAME (system and otherwise) had this byte
    // set to 1, every one of ours had it 0. chkdsk reports
    // 'Attribute record (30, "") is corrupt' when this differs.
    rec[at + 22] = 1;
    rec[at + 23] = 0;

    let v = at + header_size;
    rec[v..v + 8].copy_from_slice(&parent_reference.to_le_bytes());
    rec[v + 8..v + 16].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 16..v + 24].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 24..v + 32].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 32..v + 40].copy_from_slice(&nt_time.to_le_bytes());
    rec[v + 40..v + 48].copy_from_slice(&data_alloc.to_le_bytes());
    rec[v + 48..v + 56].copy_from_slice(&data_real.to_le_bytes());
    // file_attributes: FA_HIDDEN|FA_SYSTEM for system records, FA_ARCHIVE
    // for regular files, plus FA_NTFS_DIRECTORY for any directory (including
    // the root, which is both system and a directory).
    //
    // Byte-corroboration (run-20260503-011545/mac-format-label-empty,
    // rec 5 in-record $FILE_NAME):
    //   reference bytes 0xE0..0xE3: 06 00 00 10  (= FA_NTFS_DIRECTORY|FA_HIDDEN|FA_SYSTEM)
    //   ours pre-fix:                06 00 00 00  (= FA_HIDDEN|FA_SYSTEM only)
    //
    // Without FA_NTFS_DIRECTORY on the root's in-record FN, ntfs.sys
    // reports `$I30:$INDEX_ROOT corrupt` against rec 5 (Event ID 55
    // with file reference 0x5000000000005). chkdsk readonly tolerates
    // it but /scan queues offline repair (exit 13).
    let mut fa: u32 = if is_system {
        FA_HIDDEN | FA_SYSTEM
    } else {
        FA_ARCHIVE
    };
    if is_dir {
        fa |= FA_NTFS_DIRECTORY;
    }
    if is_view_index {
        fa |= FA_NTFS_VIEW_INDEX;
    }
    if is_sparse {
        fa |= crate::sparse::FILE_ATTRIBUTE_SPARSE_FILE;
    }
    rec[v + 56..v + 60].copy_from_slice(&fa.to_le_bytes());
    rec[v + 60..v + 64].copy_from_slice(&0u32.to_le_bytes());
    rec[v + 64] = utf16.len() as u8;
    rec[v + 65] = namespace;
    for (i, c) in utf16.iter().enumerate() {
        let off = v + 66 + i * 2;
        rec[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }
    Ok(at + attr_length)
}

// ---------------------------------------------------------------------------
// Resident attribute helpers
// ---------------------------------------------------------------------------

fn build_resident_unnamed(attr_type: u32, attr_id: u16, value: &[u8]) -> Vec<u8> {
    let header_size = 24usize;
    let attr_length = align8(header_size + value.len());
    let mut buf = vec![0u8; attr_length];
    buf[0..4].copy_from_slice(&attr_type.to_le_bytes());
    buf[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    buf[8] = 0;
    buf[9] = 0;
    buf[10..12].copy_from_slice(&(header_size as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&0u16.to_le_bytes());
    buf[14..16].copy_from_slice(&attr_id.to_le_bytes());
    buf[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&(header_size as u16).to_le_bytes());
    buf[22] = 0;
    buf[23] = 0;
    if !value.is_empty() {
        buf[header_size..header_size + value.len()].copy_from_slice(value);
    }
    buf
}

/// Build a resident attribute with a name (e.g. a named `$DATA` stream
/// or a named view-index `$INDEX_ROOT`). `name_utf16` is the stream
/// name as UTF-16 code units (without a NUL terminator).
///
/// Header layout (Microsoft's ATTRIBUTE_RECORD_HEADER devnote):
///   0x00 ty                  u32
///   0x04 length              u32
///   0x08 is_non_resident     u8   (0 for resident)
///   0x09 name_length         u8   (in UTF-16 code units, not bytes)
///   0x0A name_offset         u16
///   0x0C flags               u16  (0)
///   0x0E instance            u16  (attr_id)
///   0x10 value_length        u32
///   0x14 value_offset        u16
///   0x16 indexed_flag        u8   (0)
///   0x17 reserved            u8   (0)
///   [name @ name_offset, name_length * 2 bytes]
///   [value @ value_offset, value_length bytes]
///
/// All offsets are from the start of this attribute. The name is
/// placed immediately after the 24-byte header and the value is
/// placed after the name, both 8-aligned. The total attribute length
/// is 8-aligned.
fn build_resident_named(attr_type: u32, attr_id: u16, name_utf16: &[u16], value: &[u8]) -> Vec<u8> {
    let header_size = 24usize;
    let name_offset = header_size;
    let name_bytes = name_utf16.len() * 2;
    let value_offset = align8(name_offset + name_bytes);
    let attr_length = align8(value_offset + value.len());
    let mut buf = vec![0u8; attr_length];
    buf[0..4].copy_from_slice(&attr_type.to_le_bytes());
    buf[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    buf[8] = 0;
    buf[9] = name_utf16.len() as u8;
    buf[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&0u16.to_le_bytes());
    buf[14..16].copy_from_slice(&attr_id.to_le_bytes());
    buf[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
    buf[22] = 0;
    buf[23] = 0;
    for (i, c) in name_utf16.iter().enumerate() {
        let off = name_offset + i * 2;
        buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }
    if !value.is_empty() {
        buf[value_offset..value_offset + value.len()].copy_from_slice(value);
    }
    buf
}

/// Build a populated named `$INDEX_ROOT` view-index attribute. The
/// caller supplies a pre-built `entries_blob` whose final entry is
/// the LAST sentinel; this function wraps it in the standard
/// INDEX_ROOT framing (attribute header + index-root header + index
/// header + entries). Used at S2 for `$Secure:$SDH` and `$Secure:$SII`
/// which each carry exactly one data entry plus a LAST sentinel.
fn build_populated_named_index_root_attr(
    attr_id: u16,
    name_utf16: &[u16],
    indexed_attr_type: u32,
    collation: u32,
    index_block_size: u32,
    cluster_size: u32,
    entries_blob: &[u8],
) -> Vec<u8> {
    let header_size = 16usize + 8usize; // generic + resident
    let name_offset = header_size;
    let name_bytes = name_utf16.len() * 2;
    let value_offset = align8(name_offset + name_bytes);
    let ir_value_size = 16 + 16 + entries_blob.len(); // ir_hdr + idx_hdr + entries
    let attr_length = align8(value_offset + ir_value_size);

    let mut buf = vec![0u8; attr_length];
    buf[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
    buf[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    buf[8] = 0;
    buf[9] = name_utf16.len() as u8;
    buf[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&0u16.to_le_bytes());
    buf[14..16].copy_from_slice(&attr_id.to_le_bytes());
    buf[16..20].copy_from_slice(&(ir_value_size as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
    buf[22] = 0;
    buf[23] = 0;

    for (i, c) in name_utf16.iter().enumerate() {
        let off = name_offset + i * 2;
        buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }

    let v = value_offset;
    buf[v..v + 4].copy_from_slice(&indexed_attr_type.to_le_bytes());
    buf[v + 4..v + 8].copy_from_slice(&collation.to_le_bytes());
    buf[v + 8..v + 12].copy_from_slice(&index_block_size.to_le_bytes());
    let cpib_byte: u8 = if cluster_size <= index_block_size {
        (index_block_size / cluster_size) as u8
    } else {
        (index_block_size / 512) as u8
    };
    buf[v + 12] = cpib_byte;

    let ih = v + 16;
    buf[ih..ih + 4].copy_from_slice(&16u32.to_le_bytes()); // first_entry_offset
    let used = 16u32 + entries_blob.len() as u32;
    buf[ih + 4..ih + 8].copy_from_slice(&used.to_le_bytes()); // total_size_of_entries
    buf[ih + 8..ih + 12].copy_from_slice(&used.to_le_bytes()); // allocated_size_of_entries
                                                               // flags byte at ih + 12 stays 0 (SMALL_INDEX / no children).

    let entries_at = ih + 16;
    buf[entries_at..entries_at + entries_blob.len()].copy_from_slice(entries_blob);

    buf
}

/// Build a single INDEX_ENTRY for a view-index (`$SDH` / `$SII` style).
///
/// INDEX_ENTRY's first 8 bytes are a union. The Linux-NTFS documentation
/// gives the file-name form; the view-index form was measured on the
/// view indexes Windows writes (see `view_index.rs`):
///
/// * **File-name indexes** (`$I30`) put a `FILE_REFERENCE` (u64)
///   there — the MFT ref the entry points at. The KEY embedded in
///   the entry body IS the data (`$FILE_NAME` stream), so no
///   separate data-offset/length is needed.
/// * **View indexes** (`$SDH`, `$SII`, `$O`, `$Q`, ...) put
///   `data_offset` (u16 LE) at `+0x00` and `data_length` (u16 LE)
///   at `+0x02`, with `+0x04..0x08` reserved. The value lives at
///   `entry_start + data_offset` and is **separate** from the key.
///
/// S2's first cut wrote zeros into `+0x00..0x08`, treating the union
/// as `file_reference = 0`. That's the file-name-index convention,
/// not the view-index one. chkdsk's view-index parser (per
/// Iter I trace: `Index $SDH in file 9 is corrupt`) reads
/// `data_offset = 0` from that, finds no value, and flags the entry.
///
/// Full layout this builder produces:
///
/// ```text
///   +0x00 data_offset   u16   = `value_off` (== where the key data ends;
///                                   NOT aligned -- see the Iter K finding)
///   +0x02 data_length   u16   = `value.len()`
///   +0x04 reserved      u32   = 0
///   +0x08 entry_length  u16   = total bytes incl. padding
///   +0x0A key_length    u16
///   +0x0C flags         u32   = 0 (normal) or 0x02 (LAST / INDEX_ENTRY_END)
///   +0x10 key           key_length bytes
///         value         value.len() bytes, immediately after the key
///                       (at data_offset; no padding in between)
/// ```
///
/// Returns the entry bytes (no extra padding outside `entry_length`).
///
/// **Iter K finding (chkdsk byte-diff against `Format-Volume`)**: the
/// value lives **immediately after the key**, with no alignment padding
/// in between. Only `entry_length` is rounded to 8 bytes. An earlier
/// cut of this builder `align8`'d `value_off` too — for 8-byte keys
/// that was a no-op (`$SDH`), but for 4-byte keys (`$SII`) it inserted
/// 4 zero bytes between key and value, producing `data_offset = 0x18,
/// entry_length = 0x30` instead of the reference's `0x14 / 0x28`.
/// chkdsk's view-index parser flagged `Index $SII in file 9 is
/// corrupt` on the resulting bytes. Removing the `value_off`
/// alignment matches the reference byte-for-byte across 8 sampled
/// entries from a fresh NTFS v3.1 `Format-Volume` dump.
fn build_view_index_entry(key: &[u8], value: &[u8]) -> Vec<u8> {
    let header = 0x10usize;
    let key_len = key.len();
    let value_off = header + key_len;
    let entry_len = align8(value_off + value.len());
    let mut buf = vec![0u8; entry_len];
    // View-index union: data_offset + data_length, NOT file_reference.
    // u16 narrowing must fail loudly if a future caller's
    // `value_off` or `value.len()` ever exceeds 65535 — those fields
    // are u16-sized in the entries Windows writes, so silent truncation
    // would produce a wrong on-disk layout. Current callers ($SDH/$SII
    // with 4-/8-byte keys and 20-byte values) stay well under, but
    // future view indexes ($O / $Q / etc.) could push higher.
    let data_offset_u16 = u16::try_from(value_off).expect("view-index data_offset overflows u16");
    let data_length_u16 = u16::try_from(value.len()).expect("view-index data_length overflows u16");
    buf[0..2].copy_from_slice(&data_offset_u16.to_le_bytes());
    buf[2..4].copy_from_slice(&data_length_u16.to_le_bytes());
    // buf[4..8] reserved (already zero).
    buf[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
    buf[10..12].copy_from_slice(&(key_len as u16).to_le_bytes());
    // flags (u32) — only low 2 bits defined (0x01 HAS_SUBNODE,
    // 0x02 LAST). Zero for a normal entry.
    buf[12..16].copy_from_slice(&0u32.to_le_bytes());
    buf[header..header + key_len].copy_from_slice(key);
    buf[value_off..value_off + value.len()].copy_from_slice(value);
    buf
}

/// `$Q`'s quota control entry's owner id.
const QUOTA_CONTROL_OWNER: u32 = 1;
/// The owner id Windows formats `$Quota` with, and its SID,
/// S-1-5-32-544 (BUILTIN\Administrators), as `$O` keys it.
const DEFAULT_QUOTA_OWNER: u32 = 0x100;
const DEFAULT_QUOTA_OWNER_SID: [u8; 16] = [
    0x01, 0x02, 0, 0, 0, 0, 0, 0x05, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0,
];
/// The first byte of the padding after the owner id in that SID's `$O`
/// entry: a 16-byte header, the 16-byte SID, then the 4-byte owner id.
const DEFAULT_QUOTA_OWNER_PAD: usize = 0x10 + 16 + 4;

/// 48-byte on-disk QUOTA_CONTROL Windows formats `$Q` entries with:
/// version 2, flags 1, zero usage, `change_time` (the one field Windows
/// sets per volume, to when it was formatted), unlimited warning and hard
/// limits (-1), zero exceeded-time. Measured on windows-interrupted-1 and
/// windows-interrupted-small-cluster (#862).
fn build_default_quota_control(change_time: u64) -> [u8; 48] {
    let mut buf = [0u8; 48];
    buf[0..4].copy_from_slice(&2u32.to_le_bytes()); // Version
    buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // Flags
                                                    // bytes_used[8..16]  = 0  (already)
    buf[16..24].copy_from_slice(&change_time.to_le_bytes()); // ChangeTime
    buf[24..32].copy_from_slice(&(-1i64).to_le_bytes()); // WarningLimit
    buf[32..40].copy_from_slice(&(-1i64).to_le_bytes()); // HardLimit
                                                         // exceeded_time[40..48] = 0 (already)
    buf
}

/// LAST sentinel for a view-index (no key, no value, flags=0x02).
fn build_view_index_last_entry() -> Vec<u8> {
    let mut buf = vec![0u8; 0x10];
    buf[8..10].copy_from_slice(&0x0010u16.to_le_bytes());
    buf[10..12].copy_from_slice(&0u16.to_le_bytes());
    buf[12..16].copy_from_slice(&0x00000002u32.to_le_bytes());
    buf
}

/// Compose just the value bytes of a `$FILE_NAME` attribute (the
/// attribute *stream*, without the attribute header). Same byte layout
/// `write_file_name` produces in-record; reused so root's `$I30`
/// `INDEX_ENTRY`s carry byte-identical streams to the in-record `$FILE_NAME`s.
fn build_file_name_stream(
    parent_reference: u64,
    nt_time: u64,
    name: &str,
    is_dir: bool,
    is_system: bool,
    data_alloc: u64,
    data_real: u64,
    namespace: u8,
) -> Result<Vec<u8>, Error> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > 255 {
        return Err(Error::invalid(format!(
            "invalid name length {}",
            utf16.len()
        )));
    }
    let key_fixed = 0x42usize;
    let mut buf = vec![0u8; key_fixed + utf16.len() * 2];
    buf[0..8].copy_from_slice(&parent_reference.to_le_bytes());
    buf[8..16].copy_from_slice(&nt_time.to_le_bytes());
    buf[16..24].copy_from_slice(&nt_time.to_le_bytes());
    buf[24..32].copy_from_slice(&nt_time.to_le_bytes());
    buf[32..40].copy_from_slice(&nt_time.to_le_bytes());
    buf[40..48].copy_from_slice(&data_alloc.to_le_bytes());
    buf[48..56].copy_from_slice(&data_real.to_le_bytes());
    let mut fa: u32 = if is_system {
        FA_HIDDEN | FA_SYSTEM
    } else {
        FA_ARCHIVE
    };
    if is_dir {
        fa |= FA_NTFS_DIRECTORY;
    }
    buf[56..60].copy_from_slice(&fa.to_le_bytes());
    buf[60..64].copy_from_slice(&0u32.to_le_bytes());
    buf[64] = utf16.len() as u8;
    buf[65] = namespace;
    for (i, c) in utf16.iter().enumerate() {
        let off = 66 + i * 2;
        buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }
    Ok(buf)
}

/// "Skeleton" `$FILE_NAME` stream for a system metafile entry in the
/// root `$I30`. Microsoft `format.com` zeros every numeric field
/// (timestamps, alloc/real sizes, file_attributes, ea/reparse) on
/// the embedded FN of system entries, keeping only `parent_reference`
/// and the name. The in-record FN on the system file itself stays
/// fully populated; the divergence is specific to the index entry.
///
/// Byte-corroboration: run-20260503-011545/mac-format-label-empty,
/// reference-mft-16recs.bin rec 5 entries 0..4,6..10. See
/// `docs/spec/sections/04-indexes-directories.md#i30-system-skeleton`.
fn build_skeleton_fn_stream(
    parent_reference: u64,
    name: &str,
    namespace: u8,
) -> Result<Vec<u8>, Error> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > 255 {
        return Err(Error::invalid(format!(
            "invalid name length {}",
            utf16.len()
        )));
    }
    let key_fixed = 0x42usize;
    let mut buf = vec![0u8; key_fixed + utf16.len() * 2];
    buf[0..8].copy_from_slice(&parent_reference.to_le_bytes());
    // Bytes 0x08..0x40 left zero — that's the whole point.
    buf[64] = utf16.len() as u8;
    buf[65] = namespace;
    for (i, c) in utf16.iter().enumerate() {
        let off = 66 + i * 2;
        buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }
    Ok(buf)
}

/// Build a single `INDEX_ENTRY` for an `$I30` index. Header is 16 bytes;
/// stream follows; entry padded to 8. `is_last=true` produces the LAST
/// sentinel (zero-length stream, flags=0x02).
fn build_index_entry(file_reference: u64, stream: &[u8], is_last: bool) -> Vec<u8> {
    let header = 0x10usize;
    let entry_len = align8(header + stream.len());
    let mut buf = vec![0u8; entry_len];
    buf[0..8].copy_from_slice(&file_reference.to_le_bytes());
    buf[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
    buf[10..12].copy_from_slice(&(stream.len() as u16).to_le_bytes());
    let flags: u32 = if is_last { 0x02 } else { 0x00 };
    buf[12..16].copy_from_slice(&flags.to_le_bytes());
    if !stream.is_empty() {
        buf[16..16 + stream.len()].copy_from_slice(stream);
    }
    buf
}

/// Build a populated `$INDEX_ROOT` `$I30` attribute. `entries_blob` must
/// already contain pre-sorted `INDEX_ENTRY`s terminated by a LAST sentinel.
///
/// `cluster_size` is required to encode the `clusters_per_index_block`
/// byte at value-offset 0x0C. Microsoft's INDEX_ROOT carries a *signed*
/// power-of-2 representation of `index_block_size / cluster_size`:
/// when `index_block_size >= cluster_size` it's the positive quotient;
/// when `cluster_size > index_block_size` it's `-(log2(index_block_size))`.
/// chkdsk validates this against the boot-sector cpib at 0x44 and
/// reports `Corrupt master file table` on any mismatch (matrix run
/// `mac-format-cluster-512` / `cluster-1k`, run-20260503-011545).
fn build_populated_index_root_attr(
    attr_id: u16,
    index_block_size: u32,
    cluster_size: u32,
    entries_blob: &[u8],
) -> Vec<u8> {
    let common_header = 16usize;
    let resident_fields = 8usize;
    let header_size = common_header + resident_fields;
    let name_offset = header_size;
    let name_bytes = 8usize;
    let value_offset = align8(name_offset + name_bytes);
    let ir_value_size = 16 + 16 + entries_blob.len();
    let attr_length = align8(value_offset + ir_value_size);

    let mut buf = vec![0u8; attr_length];
    buf[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
    buf[4..8].copy_from_slice(&(attr_length as u32).to_le_bytes());
    buf[8] = 0;
    buf[9] = 4;
    buf[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&0u16.to_le_bytes());
    buf[14..16].copy_from_slice(&attr_id.to_le_bytes());
    buf[16..20].copy_from_slice(&(ir_value_size as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
    buf[22] = 0;
    buf[23] = 0;

    for (i, c) in stream::utf16(stream::I30).iter().enumerate() {
        let off = name_offset + i * 2;
        buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
    }

    let v = value_offset;
    buf[v..v + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    buf[v + 4..v + 8].copy_from_slice(&COLLATION_FILE_NAME.to_le_bytes());
    buf[v + 8..v + 12].copy_from_slice(&index_block_size.to_le_bytes());
    // clusters_per_index_block byte at INDEX_ROOT body offset 0x0C.
    //
    // Microsoft's encoding (corroborated against `format.com` reference
    // dumps for 512 / 1024 / 4096 / 8192 cluster sizes in matrix run
    // run-20260503-030521):
    //   cluster_size <= index_block_size:
    //       cpib = index_block_size / cluster_size  (e.g. 8/4/1)
    //   cluster_size  >  index_block_size:
    //       cpib = index_block_size / 512           (sectors-per-block)
    //
    // This is DIFFERENT from boot.cpib at 0x44, which uses signed-
    // negative-log2 in the second branch (e.g. cluster=8192 →
    // boot.cpib = -log2(4096) = -12 = 0xF4 vs INDEX_ROOT.cpib = 8).
    // chkdsk Stage 2 reports `Error detected in index $I30 for file 5`
    // when these byte forms diverge from reference.
    let cpib_byte: u8 = if cluster_size <= index_block_size {
        (index_block_size / cluster_size) as u8
    } else {
        (index_block_size / 512) as u8
    };
    buf[v + 12] = cpib_byte;

    let ih = v + 16;
    buf[ih..ih + 4].copy_from_slice(&16u32.to_le_bytes());
    let used = 16u32 + entries_blob.len() as u32;
    buf[ih + 4..ih + 8].copy_from_slice(&used.to_le_bytes());
    buf[ih + 8..ih + 12].copy_from_slice(&used.to_le_bytes());

    let entries_at = ih + 16;
    buf[entries_at..entries_at + entries_blob.len()].copy_from_slice(entries_blob);

    buf
}

/// Build the `$INDEX_ROOT` `$I30` of a directory whose entries live in
/// `$INDEX_ALLOCATION`: one LAST entry routing to the index block at VCN 0,
/// and the INDEX_HEADER's large-index flag set. This is the root Windows
/// formats a 1024-byte-record volume with (#436).
fn build_large_index_root_attr(attr_id: u16, index_block_size: u32, cluster_size: u32) -> Vec<u8> {
    // A LAST entry with a sub-node: 16-byte header + 8-byte child VCN (0).
    let mut last = vec![0u8; 24];
    last[8..10].copy_from_slice(&24u16.to_le_bytes());
    last[12..16].copy_from_slice(&(0x02u32 | 0x01).to_le_bytes());
    let mut buf = build_populated_index_root_attr(attr_id, index_block_size, cluster_size, &last);
    let value_offset = u16::from_le_bytes([buf[20], buf[21]]) as usize;
    // INDEX_HEADER flags, at INDEX_ROOT value 0x10 + 0x0C: LARGE_INDEX.
    buf[value_offset + 16 + 12] = 0x01;
    buf
}

/// Build index block VCN 0 of a directory: an `INDX` leaf holding
/// `entries_blob` (sorted entries ending in a LAST entry). The bytes are
/// returned before fixup; the caller applies it before writing.
///
/// The header matches the one the write path builds when it first moves a
/// root's entries into an index block, so a formatted volume and a grown
/// one carry the same shape.
fn build_first_indx_block(
    entries_blob: &[u8],
    block_size: usize,
    bytes_per_sector: u16,
) -> Result<Vec<u8>, Error> {
    let sector_size = usize::from(bytes_per_sector);
    let stride = sector_size.min(512);
    if stride == 0 || block_size < stride || !block_size.is_multiple_of(stride) {
        return Err(Error::io(
            "index block size is incompatible with the update-sequence stride",
        ));
    }
    let usa_offset = 0x28usize;
    let usa_count = block_size / stride + 1;
    let block_ih = crate::idx_block::INDX_INDEX_HEADER_OFFSET;
    // The first-entry offset is relative to the INDEX_HEADER; the USA ends
    // at an absolute block offset.
    let first_rel = align8(usa_offset + usa_count * 2) - block_ih;
    let total = first_rel + entries_blob.len();
    if block_ih + total > block_size {
        return Err(Error::io(format!(
            "{} bytes of root index entries do not fit one {block_size}-byte index block",
            entries_blob.len()
        )));
    }
    let mut block = vec![0u8; block_size];
    block[0..4].copy_from_slice(b"INDX");
    block[4..6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
    block[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    // LSN (0x08) and this block's VCN (0x10) are both 0.
    block[block_ih..block_ih + 4].copy_from_slice(&(first_rel as u32).to_le_bytes());
    block[block_ih + 4..block_ih + 8].copy_from_slice(&(total as u32).to_le_bytes());
    block[block_ih + 8..block_ih + 12]
        .copy_from_slice(&((block_size - block_ih) as u32).to_le_bytes());
    // INDEX_HEADER flags stay 0: a leaf.
    let at = block_ih + first_rel;
    block[at..at + entries_blob.len()].copy_from_slice(entries_blob);
    Ok(block)
}

/// COLLATION_FILE_NAME ordering. Our system file names are ASCII with
/// `$` prefix (and `.` for root), so simple ASCII upcase + UTF-16-LE
/// bytewise comparison reproduces Microsoft's reference order exactly.
fn collate_file_name(a: &str, b: &str) -> std::cmp::Ordering {
    let ua: Vec<u16> = a.encode_utf16().map(ascii_upcase16).collect();
    let ub: Vec<u16> = b.encode_utf16().map(ascii_upcase16).collect();
    ua.cmp(&ub)
}

fn ascii_upcase16(c: u16) -> u16 {
    if (0x61..=0x7A).contains(&c) {
        c - 0x20
    } else {
        c
    }
}

// ---------------------------------------------------------------------------
// $MFT-internal bitmap (records-in-use bitmap stored in $MFT:$Bitmap).
// ---------------------------------------------------------------------------

fn make_mft_internal_bitmap(size_bytes: usize, used_records: &[u32]) -> Vec<u8> {
    let mut b = vec![0u8; size_bytes.max(8)];
    for &rn in used_records {
        let byte = (rn / 8) as usize;
        let bit = (rn % 8) as u8;
        if byte < b.len() {
            b[byte] |= 1u8 << bit;
        }
    }
    b
}

// ---------------------------------------------------------------------------
// $AttrDef table (canonical NTFS 3.1)
// ---------------------------------------------------------------------------

/// Build the canonical NTFS 3.1 $AttrDef table. 15 active entries ×
/// 160 bytes + 1 zero-terminator entry = 2560 bytes total. Format per
///   the Linux-NTFS documentation's `$AttrDef` page: 64-byte UTF-16 name +
///   u32 type + u32 display_rule + u32 collation + u32 flags +
///   u64 min_size + u64 max_size.
fn build_attrdef_table() -> Vec<u8> {
    struct Entry {
        name: &'static str,
        type_code: u32,
        collation: u32,
        flags: u32,
        min_size: u64,
        max_size: i64, // -1 ⇒ 0xFFFF_FFFF_FFFF_FFFF
    }
    const RESIDENT: u32 = 0x40;
    const NONRES: u32 = 0x80;
    const INDEXED: u32 = 0x02;
    const NEG1: i64 = -1;
    // Entry contents match the NTFS 3.1 $AttrDef that chkdsk /scan
    // accepts without error. Key differences from format.com's NTFS 1.x
    // legacy table:
    //   - $STANDARD_INFORMATION max = 72 (not 48) — NTFS 3.x extended form
    //   - 0x40 entry name is "$OBJECT_ID" (not "$VOLUME_VERSION"), max=256
    //   - 0xC0 entry name is "$REPARSE_POINT" (not "$SYMBOLIC_LINK"), max=16384
    // $LOGGED_UTILITY_STREAM (0x100) is included — its absence caused
    // "Errors found in Attribute Definition Table" on sub-4K cluster
    // volumes where ntfs.sys does not update the legacy 1.x table.
    // chkdsk /scan validates every on-disk attribute against this table,
    // so the entry must be present and correctly sized.
    let entries = [
        Entry {
            name: "$STANDARD_INFORMATION",
            type_code: 0x10,
            collation: 0,
            flags: RESIDENT,
            min_size: 48,
            max_size: 72, // NTFS 3.x extended form (quota owner, security id, USN)
        },
        Entry {
            name: "$ATTRIBUTE_LIST",
            type_code: 0x20,
            collation: 0,
            flags: NONRES,
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$FILE_NAME",
            type_code: 0x30,
            collation: 0,
            flags: RESIDENT | INDEXED,
            min_size: 68,
            max_size: 578,
        },
        Entry {
            name: "$OBJECT_ID", // NTFS 3.x name (was "$VOLUME_VERSION" in 1.x)
            type_code: 0x40,
            collation: 0,
            flags: RESIDENT,
            min_size: 0,
            max_size: 256,
        },
        Entry {
            name: "$SECURITY_DESCRIPTOR",
            type_code: 0x50,
            collation: 0,
            flags: NONRES,
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$VOLUME_NAME",
            type_code: 0x60,
            collation: 0,
            flags: RESIDENT,
            min_size: 2,
            max_size: 256,
        },
        Entry {
            name: "$VOLUME_INFORMATION",
            type_code: 0x70,
            collation: 0,
            flags: RESIDENT,
            min_size: 12,
            max_size: 12,
        },
        Entry {
            name: "$DATA",
            type_code: 0x80,
            collation: 0,
            flags: 0,
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$INDEX_ROOT",
            type_code: 0x90,
            collation: 0,
            flags: RESIDENT,
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$INDEX_ALLOCATION",
            type_code: 0xA0,
            collation: 0,
            flags: NONRES,
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$BITMAP",
            type_code: 0xB0,
            collation: 0,
            flags: NONRES, // ref has 0x80, not 0
            min_size: 0,
            max_size: NEG1,
        },
        Entry {
            name: "$REPARSE_POINT", // NTFS 3.x name (was "$SYMBOLIC_LINK" in 1.x)
            type_code: 0xC0,
            collation: 0,
            flags: NONRES,
            min_size: 0,
            max_size: 16384, // 0x4000 per post-mount reference image
        },
        Entry {
            name: "$EA_INFORMATION",
            type_code: 0xD0,
            collation: 0,
            flags: RESIDENT,
            min_size: 8,
            max_size: 8,
        },
        Entry {
            name: "$EA",
            type_code: 0xE0,
            collation: 0,
            flags: 0,
            min_size: 0,
            max_size: 65536,
        },
        Entry {
            name: "$LOGGED_UTILITY_STREAM",
            type_code: 0x100,
            collation: 0,
            flags: NONRES,
            min_size: 0,
            max_size: 65536,
        },
    ];
    // 15 active entries + one 160-byte all-zeros terminator = 2560 bytes.
    let mut out = Vec::with_capacity(160 * (entries.len() + 1));
    for e in &entries {
        let mut buf = [0u8; 160];
        let name_utf16: Vec<u16> = e.name.encode_utf16().collect();
        for (i, c) in name_utf16.iter().enumerate().take(64) {
            let off = i * 2;
            buf[off..off + 2].copy_from_slice(&c.to_le_bytes());
        }
        buf[0x80..0x84].copy_from_slice(&e.type_code.to_le_bytes());
        buf[0x84..0x88].copy_from_slice(&0u32.to_le_bytes());
        buf[0x88..0x8C].copy_from_slice(&e.collation.to_le_bytes());
        buf[0x8C..0x90].copy_from_slice(&e.flags.to_le_bytes());
        buf[0x90..0x98].copy_from_slice(&e.min_size.to_le_bytes());
        buf[0x98..0xA0].copy_from_slice(&e.max_size.to_le_bytes());
        out.extend_from_slice(&buf);
    }
    // Trailing 160-byte zero entry — present in reference (entry 14).
    out.extend(std::iter::repeat_n(0u8, 160));
    out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn write_filled(dev: &mut dyn BlockIo, offset: u64, len: u64, fill: u8) -> Result<(), Error> {
    const CHUNK: usize = 64 * 1024;
    let buf = vec![fill; CHUNK];
    let mut off = offset;
    let mut remain = len;
    while remain > 0 {
        let n = remain.min(CHUNK as u64) as usize;
        dev.write_all_at(off, &buf[..n])?;
        off += n as u64;
        remain -= n as u64;
    }
    Ok(())
}

/// Generate a 64-bit volume serial. Uses time + a hash of available
/// entropy. No `getrandom` dep — we'd otherwise pull in a transitive
/// crate just for this single value.
fn generate_serial() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x0123_4567_89AB_CDEF);
    // Mix in a stack-address bit to vary across runs even if the
    // monotonic clock is coarse.
    let stackish = &now as *const _ as usize as u64;
    now.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ stackish.rotate_left(17)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_runs::{decode_runs, DataRun};

    #[test]
    fn upcase_table_size() {
        let t = upcase::generate_upcase_table();
        assert_eq!(t.len(), 128 * 1024);
        // 'a' (0x61) → 'A' (0x41)
        let off = 0x61 * 2;
        assert_eq!(u16::from_le_bytes([t[off], t[off + 1]]), 0x41);
        // 'A' (0x41) → 'A' (0x41)
        let off2 = 0x41 * 2;
        assert_eq!(u16::from_le_bytes([t[off2], t[off2 + 1]]), 0x41);
    }

    #[test]
    fn run_encode_decode_roundtrip() {
        let cases: Vec<Vec<DataRun>> = vec![
            vec![DataRun {
                starting_vcn: 0,
                length: 32,
                lcn: Some(4),
            }],
            vec![
                DataRun {
                    starting_vcn: 0,
                    length: 8,
                    lcn: Some(100),
                },
                DataRun {
                    starting_vcn: 8,
                    length: 16,
                    lcn: Some(200),
                },
                DataRun {
                    starting_vcn: 24,
                    length: 4,
                    lcn: Some(150),
                },
            ],
            vec![
                DataRun {
                    starting_vcn: 0,
                    length: 8,
                    lcn: None,
                },
                DataRun {
                    starting_vcn: 8,
                    length: 8,
                    lcn: Some(1024),
                },
            ],
        ];
        for (i, runs) in cases.iter().enumerate() {
            let bytes = encode_runs(runs).unwrap_or_else(|e| panic!("case {i}: {e}"));
            let back = decode_runs(&bytes).unwrap_or_else(|e| panic!("case {i}: {e}"));
            assert_eq!(*runs, back, "case {i}");
        }
    }

    // --- ascii_upcase16 ---------------------------------------------------

    #[test]
    fn ascii_upcase16_lowercases_a_to_z() {
        // Only ASCII a-z (0x61..=0x7A) are affected.
        assert_eq!(ascii_upcase16(b'a' as u16), b'A' as u16);
        assert_eq!(ascii_upcase16(b'z' as u16), b'Z' as u16);
        assert_eq!(ascii_upcase16(b'm' as u16), b'M' as u16);
    }

    #[test]
    fn ascii_upcase16_uppercase_unchanged() {
        assert_eq!(ascii_upcase16(b'A' as u16), b'A' as u16);
        assert_eq!(ascii_upcase16(b'Z' as u16), b'Z' as u16);
    }

    #[test]
    fn ascii_upcase16_non_alpha_unchanged() {
        assert_eq!(ascii_upcase16(b'0' as u16), b'0' as u16);
        assert_eq!(ascii_upcase16(b'!' as u16), b'!' as u16);
        assert_eq!(ascii_upcase16(0x0400), 0x0400); // Cyrillic — unchanged
    }

    #[test]
    fn ascii_upcase16_boundary_chars() {
        // 0x60 = backtick, just below 'a' — not upcased.
        assert_eq!(ascii_upcase16(0x60), 0x60);
        // 0x7B = '{', just above 'z' — not upcased.
        assert_eq!(ascii_upcase16(0x7B), 0x7B);
    }

    // --- collate_file_name ------------------------------------------------

    #[test]
    fn collate_file_name_equal_strings_are_equal() {
        assert_eq!(collate_file_name("foo", "foo"), std::cmp::Ordering::Equal);
        assert_eq!(
            collate_file_name("README.md", "README.md"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn collate_file_name_is_case_insensitive_ascii() {
        assert_eq!(
            collate_file_name("Foo", "foo"),
            std::cmp::Ordering::Equal,
            "'Foo' and 'foo' collate equal"
        );
        assert_eq!(
            collate_file_name("FOO.TXT", "foo.txt"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn collate_file_name_lexicographic_order() {
        assert_eq!(
            collate_file_name("apple", "banana"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            collate_file_name("zebra", "ant"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn collate_file_name_prefix_shorter_is_less() {
        assert_eq!(collate_file_name("abc", "abcd"), std::cmp::Ordering::Less);
        assert_eq!(
            collate_file_name("abcd", "abc"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn collate_file_name_non_ascii_unchanged_by_upcase() {
        // Non-ASCII chars pass through unchanged — ordering is code-point based.
        assert_eq!(
            collate_file_name("ä", "z"),
            std::cmp::Ordering::Greater // U+00E4 > U+007A
        );
    }

    // --- make_mft_internal_bitmap -----------------------------------------

    #[test]
    fn make_mft_internal_bitmap_minimum_size_is_8_bytes() {
        let b = make_mft_internal_bitmap(0, &[]);
        assert_eq!(b.len(), 8, "minimum size = 8 bytes");
        assert!(b.iter().all(|&x| x == 0));
    }

    #[test]
    fn make_mft_internal_bitmap_marks_used_records() {
        // Records 0, 1, 7, 8.
        let b = make_mft_internal_bitmap(8, &[0, 1, 7, 8]);
        // byte 0: bits 0,1,7 → 0b1000_0011 = 0x83
        assert_eq!(b[0], 0b1000_0011, "byte 0");
        // byte 1: bit 0 → 0b0000_0001 = 0x01
        assert_eq!(b[1], 0b0000_0001, "byte 1");
        // Remaining bytes: 0
        for i in 2..8 {
            assert_eq!(b[i], 0, "byte {i}");
        }
    }

    #[test]
    fn make_mft_internal_bitmap_respects_requested_size() {
        let b = make_mft_internal_bitmap(16, &[0]);
        assert_eq!(b.len(), 16);
        assert_eq!(b[0], 0x01);
        for i in 1..16 {
            assert_eq!(b[i], 0, "byte {i}");
        }
    }

    #[test]
    fn make_mft_internal_bitmap_out_of_range_records_are_ignored() {
        // Record 100 falls outside a 4-byte (32-bit) bitmap. Must not panic.
        let b = make_mft_internal_bitmap(4, &[0, 100]);
        assert_eq!(b.len(), 8); // padded to minimum
        assert_eq!(b[0], 0x01); // only record 0 set
    }

    // --- build_attrdef_table ---------------------------------------------

    #[test]
    fn build_attrdef_table_is_2560_bytes() {
        // 15 active entries + 1 zero-terminator, each 160 bytes.
        let t = build_attrdef_table();
        assert_eq!(t.len(), 2560, "table must be exactly 2560 bytes");
    }

    #[test]
    fn build_attrdef_table_last_entry_is_zero() {
        let t = build_attrdef_table();
        let last_entry = &t[t.len() - 160..];
        assert!(
            last_entry.iter().all(|&b| b == 0),
            "terminator entry must be all zeros"
        );
    }

    #[test]
    fn build_attrdef_table_first_entry_is_standard_information() {
        let t = build_attrdef_table();
        // Each entry is 160 bytes: 128-byte UTF-16 name + 32 bytes of fields.
        // "$STANDARD_INFORMATION" = 21 chars = 42 bytes in UTF-16 LE.
        let name_bytes = &t[0..42];
        let u16s: Vec<u16> = name_bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name: String = String::from_utf16(&u16s).unwrap();
        assert_eq!(name, "$STANDARD_INFORMATION");
    }

    #[test]
    fn build_attrdef_table_standard_information_type_code() {
        let t = build_attrdef_table();
        // type_code field at offset 128 within each 160-byte entry (after 128-byte name).
        let type_code = u32::from_le_bytes([t[128], t[129], t[130], t[131]]);
        assert_eq!(type_code, 0x10, "first entry type = $STANDARD_INFORMATION");
    }

    // --- root $I30 shape by MFT record size (#436) -------------------------

    struct MemDev {
        buf: Vec<u8>,
    }

    impl crate::block_io::BlockIo for MemDev {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            let off = offset as usize;
            buf.copy_from_slice(&self.buf[off..off + buf.len()]);
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
            let off = offset as usize;
            self.buf[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn size(&self) -> u64 {
            self.buf.len() as u64
        }
    }

    fn formatted_with_records(record_size: u32) -> MemDev {
        const SIZE: u64 = 64 * 1024 * 1024;
        let mut dev = MemDev {
            buf: vec![0u8; SIZE as usize],
        };
        format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            record_size,
            Some("REC"),
            Some(0x436),
        )
        .expect("format_filesystem");
        dev
    }

    /// Every name in the root directory, read by the upstream `ntfs` crate.
    fn upstream_root_names(dev: &mut MemDev) -> Vec<String> {
        use ntfs::Ntfs;
        let mut reader = crate::block_io::IoReadSeek::new(dev);
        let mut ntfs = Ntfs::new(&mut reader).expect("Ntfs::new");
        ntfs.read_upcase_table(&mut reader).expect("upcase");
        let root = ntfs.root_directory(&mut reader).expect("root");
        let index = root.directory_index(&mut reader).expect("root index");
        let mut iter = index.entries();
        let mut names = Vec::new();
        while let Some(entry) = iter.next(&mut reader) {
            let entry = entry.expect("entry");
            let key = entry.key().expect("key").expect("key ok");
            names.push(key.name().to_string_lossy());
        }
        names
    }

    fn system_root_names() -> Vec<String> {
        let mut names: Vec<String> = (0u32..=11)
            .map(|r| rec::name(r, 4096).expect("known").to_string())
            .collect();
        names.sort_by(|a, b| collate_file_name(a, b));
        names
    }

    #[test]
    fn a_1024_byte_record_volume_formats_and_lists_every_system_file() {
        let mut dev = formatted_with_records(1024);
        assert_eq!(upstream_root_names(&mut dev), system_root_names());
    }

    #[test]
    fn a_1024_byte_record_root_index_block_is_allocated_in_the_bitmap() {
        let mut dev = formatted_with_records(1024);
        let ia = crate::idx_block::load_for_directory_io(&mut dev, rec::ROOT as u64)
            .expect("root $INDEX_ALLOCATION");
        assert_eq!(ia.allocated_block_vcns(), vec![0]);
        let bitmap = crate::bitmap::locate_bitmap_io(&mut dev).expect("$Bitmap");
        let mut clusters = 0;
        for run in &ia.runs {
            let lcn = run.lcn.expect("root index run is not sparse");
            for c in lcn..lcn + run.length {
                assert!(
                    crate::bitmap::is_allocated_io(&mut dev, &bitmap, c).unwrap(),
                    "root index cluster {c} is free in $Bitmap"
                );
                clusters += 1;
            }
        }
        assert!(clusters > 0, "root $INDEX_ALLOCATION maps no clusters");
    }

    #[test]
    fn a_1024_byte_record_root_takes_new_names() {
        let mut dev = formatted_with_records(1024);
        crate::write::create_file_io(&mut dev, "/", "after-format.txt").expect("create");
        crate::write::mkdir_io(&mut dev, "/", "AfterDir").expect("mkdir");
        let mut expected = system_root_names();
        expected.push("after-format.txt".to_string());
        expected.push("AfterDir".to_string());
        expected.sort_by(|a, b| collate_file_name(a, b));
        let mut names = upstream_root_names(&mut dev);
        // A created name may carry a separate DOS 8.3 entry; keep one per name.
        names.retain(|n| expected.contains(n));
        names.dedup();
        assert_eq!(names, expected);
    }

    #[test]
    fn a_4096_byte_record_root_index_stays_resident() {
        let mut dev = formatted_with_records(4096);
        let (_, record) =
            crate::mft_io::read_mft_record_io(&mut dev, rec::ROOT as u64).expect("record 5");
        assert_eq!(crate::index_io::index_root_flags(&record), Some(0));
        assert!(
            crate::attr_io::find_attribute(
                &record,
                crate::attr_io::AttrType::IndexAllocation,
                Some(stream::I30)
            )
            .is_none(),
            "a 4096-byte record holds the whole root index"
        );
        assert_eq!(upstream_root_names(&mut dev), system_root_names());
    }

    // --- the format plan (#698) ---------------------------------------------

    /// What `format_with_plan` wrote is the plan, as a reader that is not
    /// this crate's -- the upstream `ntfs` crate -- finds it.
    #[test]
    fn the_volume_written_is_the_plan_another_reader_finds() {
        const SIZE: u64 = 64 * 1024 * 1024;
        for cluster in [512u32, 1024, 4096, 16384] {
            let plan = plan_format(SIZE, cluster, 4096, Some("PLAN"), Some(0x698)).expect("plan");
            let mut dev = MemDev {
                buf: vec![0u8; SIZE as usize],
            };
            format_with_plan(&mut dev as &mut dyn BlockIo, &plan).expect("format_with_plan");

            let mut reader = crate::block_io::IoReadSeek::new(&mut dev);
            let ntfs = ntfs::Ntfs::new(&mut reader).expect("Ntfs::new");
            assert_eq!(
                ntfs.sector_size(),
                plan.bytes_per_sector,
                "cluster {cluster}"
            );
            assert_eq!(ntfs.cluster_size(), plan.cluster_size, "cluster {cluster}");
            assert_eq!(
                ntfs.file_record_size(),
                plan.mft_record_size,
                "cluster {cluster}"
            );
            assert_eq!(ntfs.serial_number(), plan.serial, "cluster {cluster}");
            assert_eq!(
                ntfs.size(),
                plan.total_sectors * u64::from(plan.bytes_per_sector),
                "cluster {cluster}"
            );
            assert_eq!(
                ntfs.mft_position().value().map(|p| p.get()),
                Some(plan.mft_lcn * u64::from(plan.cluster_size)),
                "cluster {cluster}"
            );
            let name = ntfs
                .volume_name(&mut reader)
                .expect("a label")
                .expect("volume name");
            assert_eq!(
                name.name().to_string_lossy(),
                plan.label,
                "cluster {cluster}"
            );
        }
    }

    #[test]
    fn a_plan_is_the_same_plan_however_often_it_is_made() {
        let a = plan_format(64 << 20, 4096, 4096, Some("A"), Some(1)).expect("plan");
        let b = plan_format(64 << 20, 4096, 4096, Some("A"), Some(1)).expect("plan");
        assert_eq!(a, b);
        assert_eq!(
            a.total_clusters,
            a.clusters - 1,
            "the last cluster holds the backup boot sector"
        );
        assert_eq!(a.total_sectors, a.clusters * 8 - 1);
        assert_eq!(a.logfile_bytes(), a.logfile_clusters * 4096);
    }

    #[test]
    fn planning_refuses_what_formatting_cannot_write() {
        let refused = |size: u64, cluster: u32, record: u32, label: &str| {
            plan_format(size, cluster, record, Some(label), Some(1))
                .expect_err("refused")
                .to_string()
        };
        assert!(refused(64 << 20, 3000, 4096, "").contains("cluster_size 3000"));
        assert!(refused(64 << 20, 131072, 4096, "").contains("cluster_size 131072"));
        assert!(refused(64 << 20, 4096, 3000, "").contains("mft_record_size 3000"));
        assert!(refused(1 << 20, 4096, 4096, "").contains("too small"));
        let long = "x".repeat(MAX_LABEL_UNITS + 1);
        assert!(refused(64 << 20, 4096, 4096, &long).contains("UTF-16 code units"));
        assert!(plan_format(
            64 << 20,
            4096,
            4096,
            Some(&"x".repeat(MAX_LABEL_UNITS)),
            None
        )
        .is_ok());
    }

    /// A plan changed after `plan_format` made it is refused, and nothing
    /// is written.
    #[test]
    fn a_changed_plan_is_refused_before_anything_is_written() {
        const SIZE: u64 = 64 * 1024 * 1024;
        let mut plan = plan_format(SIZE, 4096, 4096, None, Some(1)).expect("plan");
        plan.mftmirr_lcn += 1;
        let mut dev = MemDev {
            buf: vec![0u8; SIZE as usize],
        };
        let err = format_with_plan(&mut dev as &mut dyn BlockIo, &plan).expect_err("refused");
        assert!(err.to_string().contains("plan again"), "{err}");
        assert!(dev.buf.iter().all(|&b| b == 0), "nothing written");
    }

    /// `format_filesystem` keeps a label to the 32 UTF-16 code units
    /// `$VOLUME_NAME` holds, as the command line always did.
    #[test]
    fn format_filesystem_refuses_a_label_volume_name_cannot_hold() {
        const SIZE: u64 = 64 * 1024 * 1024;
        let mut dev = MemDev {
            buf: vec![0u8; SIZE as usize],
        };
        let long = "x".repeat(MAX_LABEL_UNITS + 1);
        let err = format_filesystem(
            &mut dev as &mut dyn BlockIo,
            SIZE,
            4096,
            4096,
            Some(&long),
            None,
        )
        .expect_err("refused");
        assert!(err.to_string().contains("UTF-16 code units"), "{err}");
        assert!(dev.buf.iter().all(|&b| b == 0), "nothing written");
    }
}
