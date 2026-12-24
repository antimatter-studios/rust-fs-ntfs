//! Bounded candidate scan over the unused tail of one `$I30` index node.
//!
//! The namespace walk in `index_io` stays authoritative: this module never
//! feeds it and never changes what a directory listing returns. It looks only
//! at the bytes between a node's checked used length and its allocated length,
//! on 8-byte boundaries, for a complete index entry whose key is a complete
//! `$FILE_NAME`. What it reports is unverified slack metadata: it is not proof
//! a file was deleted and it is not recoverable data.
//!
//! The caller hands over a region that is already validated and fixed up
//! (update sequence array applied). Nothing here infers block geometry.
//! It stays crate-internal until a caller exists that validates that geometry
//! end to end.
#![cfg_attr(not(test), allow(dead_code))]

use crate::error::Error;

const IE_FILE_REFERENCE: usize = 0x00;
const IE_LENGTH: usize = 0x08;
const IE_KEY_LENGTH: usize = 0x0A;
const IE_FLAGS: usize = 0x0C;
const IE_KEY_START: usize = 0x10;
const IE_KNOWN_FLAGS: u16 = 0x0003;
const FN_NAME_LENGTH_OFFSET: usize = 0x40;
const FN_NAMESPACE_OFFSET: usize = 0x41;
const FN_NAME_OFFSET: usize = 0x42;
const FN_MAX_NAMESPACE: u8 = 3;
const ENTRY_ALIGNMENT: usize = 8;
const REFERENCE_RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// A file or parent reference read from slack. Absent when the bytes are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlackReference {
    pub record_number: u64,
    pub sequence: u16,
}

/// One complete entry-shaped structure found in a node's unused tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlackCandidate {
    /// Offset of the entry from the start of the region passed in.
    pub region_offset: usize,
    pub entry_length: usize,
    pub file_reference: Option<SlackReference>,
    pub parent_reference: Option<SlackReference>,
    pub namespace: u8,
    /// The raw UTF-16 name, undecoded.
    pub name: Vec<u16>,
}

/// Limits that end a scan deterministically.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SlackBudget {
    pub max_offsets: usize,
    pub max_candidates: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SlackScan {
    pub candidates: Vec<SlackCandidate>,
    /// True when a budget ended the scan before the allocated end.
    pub budget_exhausted: bool,
}

fn reference(raw: u64) -> Option<SlackReference> {
    (raw != 0).then_some(SlackReference {
        record_number: raw & REFERENCE_RECORD_MASK,
        sequence: (raw >> 48) as u16,
    })
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    buf.get(at..end).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn read_u64(buf: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    buf.get(at..end)
        .map(|b| u64::from_le_bytes(b.try_into().expect("eight bytes")))
}

/// Parse one complete entry at `at` that ends at or before `limit`.
fn candidate_at(region: &[u8], at: usize, limit: usize) -> Option<SlackCandidate> {
    let tail = region.get(..limit)?;
    let length = usize::from(read_u16(tail, at.checked_add(IE_LENGTH)?)?);
    let key_length = usize::from(read_u16(tail, at.checked_add(IE_KEY_LENGTH)?)?);
    let flags = read_u16(tail, at.checked_add(IE_FLAGS)?)?;
    if flags & !IE_KNOWN_FLAGS != 0 || !length.is_multiple_of(ENTRY_ALIGNMENT) {
        return None;
    }
    let entry_end = at.checked_add(length)?;
    let key_start = at.checked_add(IE_KEY_START)?;
    let key_end = key_start.checked_add(key_length)?;
    if entry_end > limit || key_length < FN_NAME_OFFSET || key_end > entry_end {
        return None;
    }
    let name_length = usize::from(*tail.get(key_start + FN_NAME_LENGTH_OFFSET)?);
    let namespace = *tail.get(key_start + FN_NAMESPACE_OFFSET)?;
    let name_start = key_start + FN_NAME_OFFSET;
    let name_end = name_start.checked_add(name_length.checked_mul(2)?)?;
    if name_length == 0 || namespace > FN_MAX_NAMESPACE || name_end > key_end {
        return None;
    }
    let name = tail[name_start..name_end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(SlackCandidate {
        region_offset: at,
        entry_length: length,
        file_reference: reference(read_u64(tail, at + IE_FILE_REFERENCE)?),
        parent_reference: reference(read_u64(tail, key_start)?),
        namespace,
        name,
    })
}

/// Recognize a complete, zero-reference leaf LAST entry. Its second half is
/// length/key-length/flags/reserved, not a file reference. Windows can leave
/// an older filename key immediately after this overwritten entry header.
fn leaf_terminal_at(region: &[u8], at: usize, limit: usize) -> bool {
    let Some(header) = region.get(at..limit).and_then(|tail| tail.get(..16)) else {
        return false;
    };
    header == [0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0]
}

/// Scan `region[used..allocated]` for complete entries on 8-byte boundaries.
///
/// `used` and `allocated` are the node's own checked lengths, measured from
/// the start of `region`. Impossible lengths are refused, not clamped.
pub(crate) fn scan_index_slack(
    region: &[u8],
    used: usize,
    allocated: usize,
    budget: SlackBudget,
) -> Result<SlackScan, Error> {
    if used > allocated {
        return Err(Error::io(format!(
            "index node uses {used} bytes of an allocation of {allocated}"
        )));
    }
    if allocated > region.len() {
        return Err(Error::io(format!(
            "index node allocation of {allocated} bytes exceeds its {}-byte region",
            region.len()
        )));
    }
    if !used.is_multiple_of(ENTRY_ALIGNMENT) {
        return Err(Error::io(format!(
            "index node used length {used} is not 8-byte aligned"
        )));
    }
    let mut scan = SlackScan::default();
    let mut at = used;
    let mut offsets = 0usize;
    while at < allocated {
        if offsets >= budget.max_offsets || scan.candidates.len() >= budget.max_candidates {
            scan.budget_exhausted = true;
            break;
        }
        offsets += 1;
        if leaf_terminal_at(region, at, allocated) {
            // Consume the entire known structure, but keep looking after it:
            // older complete entries beyond a LAST entry remain evidence.
            at += IE_KEY_START;
            continue;
        }
        match candidate_at(region, at, allocated) {
            Some(candidate) => {
                at = at
                    .checked_add(candidate.entry_length)
                    .ok_or(Error::io("slack entry length overflows"))?;
                scan.candidates.push(candidate);
            }
            None => at += ENTRY_ALIGNMENT,
        }
    }
    Ok(scan)
}

/// Slack candidates from one allocated `$INDEX_ALLOCATION:$I30` block.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlockSlack {
    pub vcn: u64,
    /// Offset of the block in the `$INDEX_ALLOCATION:$I30` stream.
    pub logical_offset: u64,
    /// Where the block was read from on the device, one extent per run it
    /// crosses, in block order.
    pub extents: Vec<crate::idx_block::BlockExtent>,
    /// Offset of the scanned region (the block's index header) in the block.
    pub region_start: usize,
    pub scan: SlackScan,
}

impl BlockSlack {
    /// The device offset of byte `block_offset` of this block. A candidate's
    /// block offset is `region_start + region_offset`. An entry that crosses
    /// an extent boundary continues at the next extent's device offset.
    pub(crate) fn device_offset(&self, block_offset: usize) -> Option<u64> {
        let extent = self
            .extents
            .iter()
            .find(|e| block_offset >= e.block_offset && block_offset - e.block_offset < e.length)?;
        extent
            .device_offset
            .checked_add((block_offset - extent.block_offset) as u64)
    }
}

/// Scans the unused tail of every allocated INDX block of a directory.
///
/// Blocks come through `idx_block::load_for_directory_io` and
/// `read_indx_block_mapped_io`, so the runlist, block size and update sequence
/// array are the reader's own checked values, and each block keeps the device
/// extents it was read from. Used and allocated lengths are read
/// from each block's index header and handed to [`scan_index_slack`]
/// unchanged, which refuses impossible ones rather than clamping. A directory
/// with no allocated block is an error, not an empty result: a caller that
/// claims allocation coverage must not pass on a resident-only index.
pub(crate) fn scan_directory_allocation_slack_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    directory_record: u64,
    budget: SlackBudget,
) -> Result<Vec<BlockSlack>, Error> {
    let ia = crate::idx_block::load_for_directory_io(io, directory_record)?;
    scan_allocation_slack_io(io, &ia, budget)
        .map_err(|e| Error::io(format!("directory record {directory_record}: {e}")))
}

/// [`scan_directory_allocation_slack_io`] over an index allocation already
/// loaded for one directory.
pub(crate) fn scan_allocation_slack_io<T: crate::block_io::BlockIo + ?Sized>(
    io: &mut T,
    ia: &crate::idx_block::IndexAllocation,
    budget: SlackBudget,
) -> Result<Vec<BlockSlack>, Error> {
    let vcns = ia.allocated_block_vcns();
    if vcns.is_empty() {
        return Err(Error::io("the index has no allocated INDX block"));
    }
    let start = crate::idx_block::INDX_INDEX_HEADER_OFFSET;
    let mut out = Vec::with_capacity(vcns.len());
    for vcn in vcns {
        let logical_offset = vcn
            .checked_mul(ia.params.cluster_size)
            .ok_or_else(|| Error::io(format!("INDX block at VCN {vcn} has no byte offset")))?;
        let (block, extents) = crate::idx_block::read_indx_block_mapped_io(io, ia, vcn)?;
        let region = block.get(start..).ok_or_else(|| {
            Error::io(format!(
                "INDX block at VCN {vcn} is shorter than its header"
            ))
        })?;
        let header_u32 = |at: usize| -> Result<usize, Error> {
            region
                .get(at..at + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                .ok_or_else(|| Error::io(format!("INDX block at VCN {vcn} header truncated")))
        };
        let used = header_u32(0x04)?;
        let allocated = header_u32(0x08)?;
        let scan = scan_index_slack(region, used, allocated, budget)?;
        out.push(BlockSlack {
            vcn,
            logical_offset,
            extents,
            region_start: start,
            scan,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read-only device over a volume kept on disk.
    struct ZeroDev(crate::test_image::ScratchVolume);

    impl ZeroDev {
        /// `length` zero bytes.
        fn new(length: u64) -> Self {
            Self(crate::test_image::ScratchVolume::new("index-slack", length))
        }
    }

    impl crate::block_io::BlockIo for ZeroDev {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
            crate::block_io::BlockIo::read_exact_at(&mut self.0, offset, buf)
                .map_err(|_| "read past end".to_string())
        }
        fn write_all_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<(), String> {
            Err("read-only".to_string())
        }
        fn size(&self) -> u64 {
            crate::block_io::BlockIo::size(&self.0)
        }
    }

    #[test]
    fn bridge_refuses_a_volume_without_checked_geometry() {
        let mut dev = ZeroDev::new(1 << 20);
        let budget = SlackBudget {
            max_offsets: 64,
            max_candidates: 4,
        };
        assert!(scan_directory_allocation_slack_io(&mut dev, 5, budget).is_err());
    }

    /// A 4096-byte INDX block whose index header claims `used` bytes of the
    /// block's whole allocation, with `slack` written at `slack_at`, fixed up
    /// for writing at 512-byte sectors.
    fn indx_block(vcn: u64, used: usize, slack_at: usize, slack: &[u8]) -> Vec<u8> {
        const HEADER: usize = crate::idx_block::INDX_INDEX_HEADER_OFFSET;
        let mut block = vec![0u8; 4096];
        block[0..4].copy_from_slice(b"INDX");
        block[0x04..0x06].copy_from_slice(&0x28u16.to_le_bytes());
        block[0x06..0x08].copy_from_slice(&9u16.to_le_bytes());
        block[0x10..0x18].copy_from_slice(&vcn.to_le_bytes());
        block[HEADER + 4..HEADER + 8].copy_from_slice(&(used as u32).to_le_bytes());
        block[HEADER + 8..HEADER + 12].copy_from_slice(&((4096 - HEADER) as u32).to_le_bytes());
        block[slack_at..slack_at + slack.len()].copy_from_slice(slack);
        crate::mft_io::apply_fixup_on_write_magic(&mut block, 512, b"INDX").unwrap();
        block
    }

    #[test]
    fn a_fragmented_block_reports_where_each_candidate_was_read_from() {
        use crate::data_runs::DataRun;
        // 512-byte clusters, so one 4096-byte block spans eight clusters.
        // Block 0 is split across two runs (LCN 100 and LCN 300); block 1
        // (VCN 8) lies in one run at LCN 400.
        let ia = crate::idx_block::IndexAllocation {
            params: crate::mft_io::BootParams {
                bytes_per_sector: 512,
                sectors_per_cluster: 1,
                cluster_size: 512,
                mft_lcn: 4,
                mft_mirror_lcn: 2,
                file_record_size: 1024,
                total_sectors: 1 << 20,
                serial_number: 0,
                index_block_size: 4096,
                oem_id: *b"NTFS    ",
            },
            block_size: 4096,
            runs: vec![
                DataRun {
                    starting_vcn: 0,
                    length: 4,
                    lcn: Some(100),
                },
                DataRun {
                    starting_vcn: 4,
                    length: 4,
                    lcn: Some(300),
                },
                DataRun {
                    starting_vcn: 8,
                    length: 8,
                    lcn: Some(400),
                },
            ],
            bitmap: vec![0b11],
            data_length: 8192,
            root_children: None,
            node_keys: crate::index_io::NodeKeys::FileNames,
        };
        let gone = entry((7 << 48) | 41, (5 << 48) | 5, 1, "gone.txt");
        // In the second fragment, 64 bytes past its start.
        let block_offset = 2048 + 64;
        let block0 = indx_block(0, 0x40, block_offset, &gone);
        let block1 = indx_block(8, 0x40, 0, &[]);
        let mut dev = ZeroDev::new(420 * 512);
        dev.0.write(100 * 512, &block0[..2048]);
        dev.0.write(300 * 512, &block0[2048..]);
        dev.0.write(400 * 512, &block1);

        let blocks = scan_allocation_slack_io(&mut dev, &ia, WIDE).unwrap();
        assert_eq!(blocks.len(), 2);
        let (first, second) = (&blocks[0], &blocks[1]);
        assert_eq!((first.vcn, first.logical_offset), (0, 0));
        assert_eq!((second.vcn, second.logical_offset), (8, 4096));
        let extent = |block_offset, device_offset, length| crate::idx_block::BlockExtent {
            block_offset,
            device_offset,
            length,
        };
        assert_eq!(
            first.extents,
            vec![extent(0, 100 * 512, 2048), extent(2048, 300 * 512, 2048)]
        );
        assert_eq!(second.extents, vec![extent(0, 400 * 512, 4096)]);

        assert_eq!(first.scan.candidates.len(), 1);
        let c = &first.scan.candidates[0];
        assert_eq!(c.name, name("gone.txt"));
        assert_eq!(first.region_start + c.region_offset, block_offset);
        let device = first.device_offset(block_offset).unwrap();
        assert_eq!(device, 300 * 512 + 64);
        // The device bytes at that offset, read without the scanner, are
        // the entry itself.
        assert_eq!(dev.0.read(device, gone.len()), gone);
        assert_eq!(first.device_offset(2047), Some(100 * 512 + 2047));
        assert_eq!(first.device_offset(4096), None);
        assert!(second.scan.candidates.is_empty());
    }

    const WIDE: SlackBudget = SlackBudget {
        max_offsets: 4096,
        max_candidates: 64,
    };

    fn entry(file_ref: u64, parent_ref: u64, namespace: u8, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let key_length = FN_NAME_OFFSET + units.len() * 2;
        let length = (IE_KEY_START + key_length).div_ceil(8) * 8;
        let mut e = vec![0u8; length];
        e[0..8].copy_from_slice(&file_ref.to_le_bytes());
        e[8..10].copy_from_slice(&(length as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(key_length as u16).to_le_bytes());
        e[16..24].copy_from_slice(&parent_ref.to_le_bytes());
        e[16 + FN_NAME_LENGTH_OFFSET] = units.len() as u8;
        e[16 + FN_NAMESPACE_OFFSET] = namespace;
        for (i, u) in units.iter().enumerate() {
            let at = 16 + FN_NAME_OFFSET + i * 2;
            e[at..at + 2].copy_from_slice(&u.to_le_bytes());
        }
        e
    }

    fn region(live: &[u8], slack: &[u8], allocated: usize) -> Vec<u8> {
        let mut r = live.to_vec();
        r.extend_from_slice(slack);
        r.resize(allocated, 0);
        r
    }

    fn name(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn a_complete_slack_entry_is_reported_with_its_offset_and_references() {
        let live = entry((3 << 48) | 40, (5 << 48) | 5, 1, "live.txt");
        let gone = entry((7 << 48) | 41, (5 << 48) | 5, 1, "deleted.txt");
        let r = region(&live, &gone, 512);
        let scan = scan_index_slack(&r, live.len(), 512, WIDE).unwrap();
        assert!(!scan.budget_exhausted);
        assert_eq!(scan.candidates.len(), 1);
        let c = &scan.candidates[0];
        assert_eq!(c.region_offset, live.len());
        assert_eq!(c.name, name("deleted.txt"));
        assert_eq!(c.namespace, 1);
        assert_eq!(
            c.file_reference,
            Some(SlackReference {
                record_number: 41,
                sequence: 7
            })
        );
        assert_eq!(
            c.parent_reference,
            Some(SlackReference {
                record_number: 5,
                sequence: 5
            })
        );
    }

    #[test]
    fn the_captured_disputed_reference_is_preserved_without_identity_rewriting() {
        // Completed Windows job 116773503420, run 38838441340, dbefdc5:
        // VCN 6, block offset 3104, image SHA-256
        // 5ea078fe5d11fba96cb9fb56a7b93829b73fe0ef136a2e399e2ab51b3d064c22.
        // This is observed metadata, not a valid native identity assertion.
        let hex = "10000000020000007000600000000000260000000000010045b4bdfb135ddd0145b4bdfb135ddd0145b4bdfb135ddd0145b4bdfb135ddd012800000000000000210000000000000020000000000000000f007200650075007300650064002d006e0061006d0065002e00740078007400";
        let bytes: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let scan = scan_index_slack(&bytes, 0, bytes.len(), WIDE).unwrap();
        assert_eq!(scan.candidates.len(), 1);
        let c = &scan.candidates[0];
        assert_eq!(c.name, name("reused-name.txt"));
        assert_eq!(c.entry_length, 112);
        assert_eq!(
            c.file_reference,
            Some(SlackReference {
                record_number: 8_589_934_608,
                sequence: 0,
            })
        );
        assert_eq!(
            c.parent_reference,
            Some(SlackReference {
                record_number: 38,
                sequence: 1,
            })
        );
    }

    #[test]
    fn a_native_terminal_header_is_not_a_filename_reference() {
        // Extracted from the complete fixed-up VCN 6 node, block bytes
        // 3096..3216, artifact 12021252806 of completed run 38840719674.
        // ZIP SHA-256: 885e9bbe3b3ad6d44a56db723178b68b11bca7f01f615631d539c718d3242bc2.
        // The live chain starts at 64, ends with live-final.txt at 2864
        // (length 112), then LAST at 2976; used ends at 2992. A retained
        // LAST at 3096 overwrote the next old entry's reference at 3104.
        let hex = "0000000000000000100000000200000070006000000000002600000000000100bd729baa175ddd01bd729baa175ddd01bd729baa175ddd01bd729baa175ddd012800000000000000210000000000000020000000000000000f007200650075007300650064002d006e0061006d0065002e00740078007400";
        let raw: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        // The isolated suffix remains unchanged and parseable; only the
        // preceding complete structure establishes that it is overlapped.
        assert_eq!(
            candidate_at(&raw, 8, raw.len()).unwrap().file_reference,
            Some(SlackReference {
                record_number: 8_589_934_608,
                sequence: 0
            })
        );
        assert!(scan_index_slack(&raw, 0, raw.len(), WIDE)
            .unwrap()
            .candidates
            .is_empty());
        // A terminal does not end a slack scan or hide a later intact entry.
        let before = entry(41, 38, 1, "before.txt");
        let after = entry(42, 38, 1, "after.txt");
        let mut bytes = before.clone();
        bytes.extend_from_slice(&raw);
        bytes.extend_from_slice(&after);
        let scan = scan_index_slack(&bytes, 0, bytes.len(), WIDE).unwrap();
        assert_eq!(scan.candidates.len(), 2);
        assert_eq!(scan.candidates[0].name, name("before.txt"));
        assert_eq!(scan.candidates[1].name, name("after.txt"));
        assert_eq!(scan.candidates[1].region_offset, before.len() + raw.len());
    }

    #[test]
    fn live_entries_before_the_used_length_are_not_slack() {
        let live = entry(40, 5, 1, "live.txt");
        let r = region(&live, &[], 256);
        let scan = scan_index_slack(&r, live.len(), 256, WIDE).unwrap();
        assert!(scan.candidates.is_empty());
    }

    #[test]
    fn a_zero_file_reference_stays_unknown() {
        let gone = entry(0, 0, 2, "A");
        let r = region(&[], &gone, 128);
        let scan = scan_index_slack(&r, 0, 128, WIDE).unwrap();
        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(scan.candidates[0].file_reference, None);
        assert_eq!(scan.candidates[0].parent_reference, None);
    }

    #[test]
    fn impossible_lengths_are_refused_not_clamped() {
        let r = vec![0u8; 64];
        assert!(scan_index_slack(&r, 72, 64, WIDE).is_err());
        assert!(scan_index_slack(&r, 0, 72, WIDE).is_err());
        assert!(scan_index_slack(&r, 4, 64, WIDE).is_err());
    }

    #[test]
    fn an_entry_running_past_the_allocation_is_not_reported() {
        let gone = entry(41, 5, 1, "truncated-name.txt");
        let allocated = gone.len() - 8;
        let r = region(&[], &gone, gone.len());
        let scan = scan_index_slack(&r, 0, allocated, WIDE).unwrap();
        assert!(scan.candidates.is_empty());
        assert!(!scan.budget_exhausted);
    }

    #[test]
    fn header_like_bytes_with_impossible_fields_are_not_reported() {
        let mut bad_namespace = entry(41, 5, 1, "x.txt");
        bad_namespace[16 + FN_NAMESPACE_OFFSET] = 4;
        let mut bad_flags = entry(41, 5, 1, "x.txt");
        bad_flags[IE_FLAGS] = 0x80;
        let mut name_past_key = entry(41, 5, 1, "x.txt");
        name_past_key[16 + FN_NAME_LENGTH_OFFSET] = 200;
        let mut short_key = entry(41, 5, 1, "x.txt");
        short_key[10..12].copy_from_slice(&0x20u16.to_le_bytes());
        for bytes in [bad_namespace, bad_flags, name_past_key, short_key] {
            let r = region(&[], &bytes, 256);
            let scan = scan_index_slack(&r, 0, 256, WIDE).unwrap();
            assert!(scan.candidates.is_empty(), "{:?}", scan.candidates);
        }
        let mut indx_magic = vec![0u8; 256];
        indx_magic[0..4].copy_from_slice(b"INDX");
        assert!(scan_index_slack(&indx_magic, 0, 256, WIDE)
            .unwrap()
            .candidates
            .is_empty());
    }

    #[test]
    fn budgets_end_the_scan_deterministically() {
        let mut slack = Vec::new();
        for n in 0..4 {
            slack.extend(entry(41 + n, 5, 1, "same"));
        }
        let r = region(&[], &slack, 1024);
        let capped = SlackBudget {
            max_offsets: 4096,
            max_candidates: 2,
        };
        let scan = scan_index_slack(&r, 0, 1024, capped).unwrap();
        assert_eq!(scan.candidates.len(), 2);
        assert!(scan.budget_exhausted);
        let few = SlackBudget {
            max_offsets: 1,
            max_candidates: 64,
        };
        let scan = scan_index_slack(&vec![0u8; 1024], 0, 1024, few).unwrap();
        assert!(scan.candidates.is_empty());
        assert!(scan.budget_exhausted);
        let full = scan_index_slack(&r, 0, 1024, WIDE).unwrap();
        assert_eq!(full.candidates.len(), 4);
        assert!(!full.budget_exhausted);
    }
}

/// Compares bounded slack candidates with the Windows-authored capture made
/// by test-disks/capture-i30-slack.ps1. Names and file IDs come from Windows
/// (fsutil); nothing here is produced by this crate's writer.
#[cfg(all(test, feature = "windows-i30-oracle"))]
mod windows_capture {
    use super::*;

    #[test]
    fn complete_native_nodes_keep_attested_entries_and_exclude_terminal_overlaps() {
        let manifest: serde_json::Value = serde_json::from_reader(
            std::fs::File::open(env_path("NTFS_I30_SLACK_MANIFEST")).expect("manifest readable"),
        )
        .expect("manifest is JSON");
        let observations = manifest["raw_name_observations"].as_array().unwrap();
        let attested = manifest["raw_deleted_evidence"].as_array().unwrap();
        let mut terminal_overlaps = 0;
        for observation in observations {
            let raw: Vec<u8> = observation["fixed_up_block_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            let used = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize;
            let allocated = u32::from_le_bytes(raw[32..36].try_into().unwrap()) as usize;
            let scan = scan_index_slack(&raw[24..], used, allocated, tests_budget()).unwrap();
            let at = observation["entry_offset_in_block"].as_u64().unwrap() as usize;
            let hit = scan.candidates.iter().find(|c| c.region_offset + 24 == at);
            // Native IDs and the producer's independent byte attestation
            // establish positive entries, including ones after old sentinels.
            if let Some(evidence) = attested.iter().find(|e| {
                e["vcn"] == observation["vcn"]
                    && e["entry_offset_in_block"] == observation["entry_offset_in_block"]
                    && e["name"] == observation["name"]
            }) {
                let c = hit.expect("an independently attested native entry was lost");
                assert_eq!(
                    c.file_reference,
                    reference(evidence["file_id"].as_u64().unwrap())
                );
            }
            if at >= 32 + used && leaf_terminal_at(&raw[24..], at - 32, allocated) {
                terminal_overlaps += 1;
                assert!(
                    hit.is_none(),
                    "a terminal header was reported as a native identity"
                );
            }
        }
        eprintln!("native terminal-overlapped references excluded: {terminal_overlaps}");
    }

    fn tests_budget() -> SlackBudget {
        SlackBudget {
            max_offsets: 1 << 16,
            max_candidates: 4096,
        }
    }

    #[test]
    fn fsutil_ids_match_independent_live_handle_ids() {
        let manifest: serde_json::Value = serde_json::from_reader(
            std::fs::File::open(env_path("NTFS_I30_SLACK_MANIFEST")).expect("manifest readable"),
        )
        .expect("manifest is JSON");
        let check = |identity: &serde_json::Value, expected: u64| {
            assert_eq!(identity["handle_file_id"].as_u64(), Some(expected));
            assert_eq!(identity["file_id"].as_u64(), Some(expected));
            let hex = identity["fsutil_hex"].as_str().expect("full fsutil hex");
            assert_eq!(u64::from_str_radix(hex, 16).unwrap(), expected);
            let basic: Vec<u8> = identity["by_handle_information_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            assert_eq!(basic.len(), 52);
            let high = u32::from_le_bytes(basic[44..48].try_into().unwrap());
            let low = u32::from_le_bytes(basic[48..52].try_into().unwrap());
            assert_eq!((u64::from(high) << 32) | u64::from(low), expected);
            // These retain complete API buffers for layout/representation
            // comparison; FILE_ID_INFO is not treated as an on-disk format.
            assert_eq!(
                identity["by_handle_information_hex"]
                    .as_str()
                    .unwrap()
                    .len(),
                104
            );
            assert_eq!(identity["file_id_info_hex"].as_str().unwrap().len(), 48);
        };
        check(
            &manifest["directory_native_identity"],
            manifest["directory_file_id"].as_u64().unwrap(),
        );
        let operations = manifest["operations"].as_array().unwrap();
        for op in operations.iter().filter(|op| op["operation"] == "create") {
            check(&op["native_identity"], op["file_id"].as_u64().unwrap());
        }
        let observations = manifest["raw_name_observations"]
            .as_array()
            .expect("all raw name hits retained");
        assert_eq!(
            observations.len() as u64,
            manifest["raw_scan"]["deleted_name_hits"].as_u64().unwrap()
        );
        assert!(!observations.is_empty());
        for observation in observations {
            let hex = observation["fixed_up_block_hex"]
                .as_str()
                .expect("full fixed-up node");
            assert_eq!(hex.len(), 8192);
            let at = observation["entry_offset_in_block"].as_u64().unwrap() as usize;
            let raw: Vec<u8> = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            assert_eq!(
                read_u64(&raw, at),
                observation["raw_file_reference"].as_u64()
            );
        }
    }

    #[test]
    fn attested_entries_are_located_where_windows_wrote_them() {
        let manifest: serde_json::Value = serde_json::from_reader(
            std::fs::File::open(env_path("NTFS_I30_SLACK_MANIFEST")).expect("manifest readable"),
        )
        .expect("manifest is JSON");
        let directory_record = manifest["directory_file_id"].as_u64().unwrap() & 0xFFFF_FFFF_FFFF;
        let cluster_size = manifest["cluster_size_bytes"].as_u64().unwrap();
        let mut io = crate::block_io::PathIo::open_ro(&env_path("NTFS_I30_SLACK_IMAGE"))
            .expect("image opens");
        let blocks = scan_directory_allocation_slack_io(&mut io, directory_record, tests_budget())
            .expect("Windows allocated INDX blocks for the capture directory");
        let attested = manifest["raw_deleted_evidence"].as_array().unwrap();
        assert!(!attested.is_empty());
        // block_image_offset comes from the capture script's own sweep of
        // the image for INDX magic, not from any runlist this crate decodes.
        for e in attested {
            let vcn = e["vcn"].as_u64().unwrap();
            let image_offset = e["block_image_offset"].as_u64().unwrap();
            let at = e["entry_offset_in_block"].as_u64().unwrap() as usize;
            let block = blocks
                .iter()
                .find(|b| b.vcn == vcn)
                .unwrap_or_else(|| panic!("attested VCN {vcn} was not scanned"));
            assert_eq!(block.logical_offset, vcn * cluster_size);
            assert_eq!(block.device_offset(0), Some(image_offset));
            assert!(
                block
                    .scan
                    .candidates
                    .iter()
                    .any(|c| block.region_start + c.region_offset == at),
                "no candidate at attested block offset {at} of VCN {vcn}"
            );
            assert_eq!(block.device_offset(at), Some(image_offset + at as u64));
        }
    }

    fn env_path(var: &str) -> std::path::PathBuf {
        std::env::var_os(var)
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| panic!("{var} is unset; run test-disks/capture-i30-slack.ps1 first"))
    }

    #[test]
    fn candidates_match_the_windows_manifest() {
        let manifest: serde_json::Value = serde_json::from_reader(
            std::fs::File::open(env_path("NTFS_I30_SLACK_MANIFEST")).expect("manifest readable"),
        )
        .expect("manifest is JSON");
        let directory_id = manifest["directory_file_id"]
            .as_u64()
            .expect("directory_file_id");
        let directory_record = directory_id & 0xFFFF_FFFF_FFFF;
        let control = manifest["never_created_control_name"]
            .as_str()
            .expect("control name");
        let mut native: std::collections::HashMap<String, Vec<(u64, String)>> = Default::default();
        for op in manifest["operations"].as_array().expect("operations") {
            if op["operation"] == "create" {
                let id = op["file_id"].as_u64().expect("native file_id");
                native
                    .entry(op["name"].as_str().unwrap().to_string())
                    .or_default()
                    .push((id, op["role"].as_str().unwrap().to_string()));
            }
        }
        let mut io = crate::block_io::PathIo::open_ro(&env_path("NTFS_I30_SLACK_IMAGE"))
            .expect("image opens");
        let budget = SlackBudget {
            max_offsets: 1 << 16,
            max_candidates: 4096,
        };
        let blocks = scan_directory_allocation_slack_io(&mut io, directory_record, budget)
            .expect("Windows allocated INDX blocks for the capture directory");
        assert!(!blocks.is_empty(), "no allocated INDX block was scanned");
        // The positive control: entries the capture script observed in the
        // raw INDX bytes, bound to Windows' name and native ID. The script
        // refuses to produce a fixture without one, so none here is a fault.
        let attested: Vec<(String, u64, u64)> = manifest["raw_deleted_evidence"]
            .as_array()
            .expect("raw_deleted_evidence")
            .iter()
            .map(|e| {
                (
                    e["name"].as_str().expect("name").to_string(),
                    e["record_number"].as_u64().expect("record_number"),
                    e["vcn"].as_u64().expect("vcn"),
                )
            })
            .collect();
        assert!(
            !attested.is_empty(),
            "PRECONDITION i30-raw-deleted-candidate: the manifest attests no deleted entry"
        );
        for (name, record, _) in &attested {
            let ids = native
                .get(name)
                .expect("attested name was created by Windows");
            assert!(
                ids.iter()
                    .any(|(id, role)| role == "deleted" && id & 0xFFFF_FFFF_FFFF == *record),
                "attested {name:?} record {record} is not a deleted native ID"
            );
            // Wrong-ID control: a neighbouring record is not this name's.
            assert!(
                !ids.iter()
                    .any(|(id, _)| id & 0xFFFF_FFFF_FFFF == record ^ 1),
                "wrong-ID control {} is a native ID of {name:?}",
                record ^ 1
            );
        }
        let mut recovered = vec![false; attested.len()];
        let (mut matched, mut deleted_matched) = (0usize, 0usize);
        for block in &blocks {
            for c in &block.scan.candidates {
                let name = String::from_utf16(&c.name).expect("candidate name is UTF-16");
                assert_ne!(name, control, "a never-created name was reported");
                let ids = native.get(&name).unwrap_or_else(|| {
                    panic!(
                        "candidate {name:?} at VCN {} was never created by Windows",
                        block.vcn
                    )
                });
                if let Some(r) = c.file_reference {
                    let hit = ids
                        .iter()
                        .find(|(id, _)| id & 0xFFFF_FFFF_FFFF == r.record_number);
                    let (_, role) = hit.unwrap_or_else(|| {
                        // Retain the candidate's own bytes, bounded to one
                        // entry, so the mismatch can be judged against the
                        // raw INDX rather than the parsed fields alone.
                        let at = block.region_start + c.region_offset;
                        let raw =
                            crate::idx_block::load_for_directory_io(&mut io, directory_record)
                                .and_then(|ia| {
                                    crate::idx_block::read_indx_block_io(&mut io, &ia, block.vcn)
                                })
                                .ok()
                                .and_then(|b| {
                                    b.get(at..(at + c.entry_length.min(512)).min(b.len()))
                                        .map(<[u8]>::to_vec)
                                })
                                .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())
                                .unwrap_or_else(|| "unreadable".into());
                        panic!(
                            "candidate {name:?} names record {} that Windows never gave it \
                             (VCN {} block offset {at} length {} raw {raw})",
                            r.record_number, block.vcn, c.entry_length
                        )
                    });
                    matched += 1;
                    for (i, (n, rec, vcn)) in attested.iter().enumerate() {
                        if *n == name && *rec == r.record_number && *vcn == block.vcn {
                            recovered[i] = true;
                        }
                    }
                    if role == "deleted" {
                        deleted_matched += 1;
                    }
                }
            }
        }
        // Provenance and confidence: slack retention is Windows' choice, so
        // the counts are reported, not required; every reported candidate is
        // held to the names and IDs Windows recorded.
        eprintln!(
            "windows_capture: blocks={} matched={matched} deleted={deleted_matched}",
            blocks.len()
        );
        for ((name, record, vcn), hit) in attested.iter().zip(&recovered) {
            assert!(
                hit,
                "Windows left {name:?} (record {record}) in INDX VCN {vcn}, but the reader did not recover it"
            );
        }
    }
}
