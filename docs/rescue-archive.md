# The rescue archive

`fs_ntfs::rescue::scan` copies every readable byte of a failing source into
an external archive and records every byte it could not read (#720, part of
#595). This page is the archive's layout, and what a reader must refuse.

The archive is evidence, not a volume. A data record holds bytes the source
returned. An unreadable record names a span the source refused and carries no
payload, so nothing in the archive stands in for a byte the source never gave.
Nothing here is an NTFS structure, and an archive is never a repair plan.

## How a scan fills it

- The source is opened read-only and is never written. The archive is created
  new: an existing file, the source included, is refused. A source or sector
  size the scan refuses creates no file.
- On Unix the new archive's parent directory is synced before the scan starts,
  so before any report of it. When that sync fails, the empty archive is
  removed and the rescue fails. `rescue::scan_to_path`,
  `rescue::scan_to_new_archive` and `fs.ntfs SOURCE rescue` all do this.
  `rescue::scan` takes a file the caller made, so the caller syncs its
  directory.
- The scan reads in bulk chunks (1 MiB by default). When a bulk read fails
  with a media error (`EIO`; on Windows `ERROR_CRC`, `ERROR_SECTOR_NOT_FOUND`,
  `ERROR_READ_FAULT` or `ERROR_IO_DEVICE`), the chunk is read again one
  sector at a time. One bad sector costs that sector, not the chunk.
- The sector is the source's own. On Linux and Android a block device, and on
  macOS a disk or raw disk device, reports its logical sector size, and the
  scan works in it, even when the boot sector is zero or does not read. A
  boot sector or a given size that names another is refused, naming both. A
  device that cannot report its size is refused.
- An image file, and every source on other systems (Windows included), reports
  no size. The sector is then the bytes per sector an NTFS boot sector names
  (512, 1024, 2048 or 4096), else the size the caller gives, else 512. A size
  the caller gives must match the boot sector's.
- A refusal comes before the archive is written. A resume works in the same
  sector size, and refuses an archive scanned in another.
- On a device, a read that is not whole sectors is made as the sectors around
  it. With `--offset`, the offset must be a whole number of device sectors.
- Records are written in class order on an NTFS source whose layout reads,
  and in source order otherwise (see the record classes below). Adjacent
  unreadable sectors of one class become one unreadable record, across chunk
  boundaries too.
- Any other read failure stops the scan, with what was archived so far kept:
  recording healthy bytes as lost would be worse than stopping.
- The header is flushed before the first record, and each record is flushed
  before the scan reads past it. An interruption can lose only the record
  being written, which is then cut short at the end of the file.

## Layout

All integers are little-endian. CRC-32 is the one zlib, gzip and PNG compute:
reflected polynomial `0xEDB88320`, initial value and final XOR `0xFFFFFFFF`.

The file is a 32-byte header followed by records, back to back.

### Header

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: the ASCII bytes `NTRESCUE` |
| 8 | 4 | Version: `2` |
| 12 | 4 | Sector size of the scan: a power of two from 512 to 4096 |
| 16 | 8 | Source length in bytes |
| 24 | 4 | Reserved: zero |
| 28 | 4 | CRC-32 of bytes 0 to 27 |

### Record

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Source offset of the span |
| 8 | 8 | Span length in bytes, not zero |
| 16 | 4 | Kind: `1` data, `2` unreadable |
| 20 | 4 | Class of the span's space (below) |
| 24 | 4 | CRC-32 of bytes 0 to 23 of this header, then the payload |
| 28 | length (data only) | The source's bytes over the span |

An unreadable record has no payload. Every span is a whole number of sectors,
except one that ends at the end of a source whose length is not.

A record's class says which space of the source its span was in, and a span
never crosses two classes. The scan's report counts archived and unreadable
bytes per class (`ScanReport::class`).

| Class | Space |
|---|---|
| `0` | Unclassified: the scan knew no layout for the span |
| `1` | NTFS metadata: the boot sector and its backup, `$MFT`, `$MFTMirr` |
| `2` | Clusters `$Bitmap` marks allocated |
| `3` | Clusters `$Bitmap` marks free |
| `4` | The tail past the volume's last whole cluster |

When the boot sector parses as NTFS and `$MFT` records 0, 1 and 6 and all of
`$Bitmap` read, the scan archives the source in class order: the boot sector
(cluster 0) and its backup, `$MFT` and `$MFTMirr` first, then every cluster
`$Bitmap` marks allocated, then every free cluster, then the bytes past the
last whole cluster. So the records are not in source order, and a reader
places each by its offset. Otherwise the scan is linear, in source order, and
writes every record as class `0`: it never guesses a layout.

Version `1`, the layout before classes, had a 24-byte record header with no
class field. A version-2 reader refuses it rather than misreading its records.

## What a reader must refuse

- A magic other than `NTRESCUE`, a version other than `2`, nonzero reserved
  bytes, or a header whose CRC-32 does not match.
- A record of any other kind or class, or with a zero length.
- A record whose CRC-32 does not match. A complete record with a bad checksum
  is damage, not an interruption.
- Records that, taken in offset order, do not tile the source: two that
  overlap, or one that runs past the source length. The records of a
  finished scan, taken in offset order, leave no gap and end exactly at the
  source length.

A file that ends partway through a record header or payload was interrupted
while that record was being written. Everything before that record stands.
`rescue::read_archive` reads an archive back this way: it returns the whole
records, where each starts in the archive, and the bytes of the torn record
it left out, and refuses everything listed above except the tiling rule,
which a resumed archive's history records relax.

## Resuming an interrupted archive

`rescue::resume` continues an interrupted scan in the same archive. Before it
changes anything, it reads each whole data record's span from the source
again and compares it with the record's payload. A sector that reads and
differs refuses the resume, naming the sector's offset, with the archive
byte-for-byte unchanged; because the boot sector is the first data record,
another NTFS volume is refused this way too. A sector that no longer reads is
not a difference. It then reads
the archive back to its last whole record and cuts the torn record after it
away; nothing before the cut is rewritten. It then runs the scan in the same
order but reads only the ranges of the source no data record holds: the
ranges the interrupted pass never reached, and the spans it recorded as
unreadable. A span that reads now gains a data record after the earlier
unreadable record, which stays as history. The layout reads an NTFS scan
starts with are served from the archive's data records where those hold the
bytes, so after the comparison no range already archived is read from the
source again.

A resumed archive's data records still never overlap one another, and
together with the unreadable records of the last pass still tile the
source; an earlier pass's unreadable record may overlap a later data record.

## Tests

`tests/rescue_device_sector.rs` grades the choice of sector size against a test
double that reports 4096-byte sectors and refuses unaligned reads. It does not
grade the operating system's report: no test yet runs the scan on a real
4096-byte device (#1400).

`tests/rescue_scan.rs` scans the Windows interrupted captures and the copies
Windows recovered, parses the archives by this page rather than through the
crate, checks every CRC-32 with `crc32fast`, rebuilds each image with plain
file writes, and requires the capture's SHA-256. It reads the rebuilt
recovered copies with the independent `ntfscat` tool against Windows'
`Get-FileHash` manifests, and injects unreadable sectors to check the spans
recorded. `ntfscat` reads logical file contents, including zeros beyond the
initialized-data boundary. The low-level `ntfs` 0.4 crate instead exposes
allocated bytes there: a GitHub comparison found 119 such differences while
`ntfscat` matched all 1,381 files in the two unchanged Windows manifests.
The integration suite requires `ntfs-3g`, which supplies `ntfscat`; a missing
tool or unreadable file fails the oracle.
