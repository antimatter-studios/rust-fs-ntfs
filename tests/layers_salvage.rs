//! What the layers adapter finds beyond one record's unnamed stream (#1457):
//! named streams (alternate data streams), the extension records an
//! `$ATTRIBUTE_LIST` spreads a file across, and records found outside the
//! live `$MFT`, on volumes damaged in memory.
//!
//! The volumes are made by this crate's `mkfs` and filled by its write path;
//! every stream's bytes are what the test wrote. The Windows-made volume,
//! whose 84 named streams Windows itself spread over extension records and
//! hashed, grades the same paths in `tests/layers_windows.rs`.

use fs_core::layers::{
    Candidate, CandidateKind, CandidateState, Extent, FileAPI, Integrity, OpenVolume, Parent,
    PrimitiveAPI, SalvageAdapter, WalkEnd,
};
use fs_core::{BlockDevice, BlockRead};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::layers::{NtfsAdapter, NtfsCandidate, NtfsStream, NtfsVolume};
use fs_ntfs::mft_io::parse_boot_sector;
use fs_ntfs::primitives::NtfsPrimitiveAPI;
use fs_ntfs::write;
use std::sync::{Arc, Mutex};

const SIZE: usize = 16 * 1024 * 1024;
const RECORD: u64 = 1024;
const CLUSTER: u64 = 4096;

#[derive(Clone)]
struct Memory(Arc<Mutex<Vec<u8>>>);

impl BlockRead for Memory {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::Result<()> {
        let data = self.0.lock().unwrap();
        let end = offset as usize + output.len();
        if end > data.len() {
            return Err(fs_core::Error::OutOfBounds {
                offset,
                len: output.len() as u64,
                size: data.len() as u64,
            });
        }
        output.copy_from_slice(&data[offset as usize..end]);
        Ok(())
    }
    fn size_bytes(&self) -> u64 {
        self.0.lock().unwrap().len() as u64
    }
}

impl BlockDevice for Memory {
    fn write_at(&self, offset: u64, input: &[u8]) -> fs_core::Result<()> {
        let mut data = self.0.lock().unwrap();
        data[offset as usize..offset as usize + input.len()].copy_from_slice(input);
        Ok(())
    }
    fn is_writable(&self) -> bool {
        true
    }
}

impl BlockIo for Memory {
    fn read_exact_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), String> {
        BlockRead::read_at(self, offset, output).map_err(|e| e.to_string())
    }
    fn write_all_at(&mut self, offset: u64, input: &[u8]) -> Result<(), String> {
        BlockDevice::write_at(self, offset, input).map_err(|e| e.to_string())
    }
    fn size(&self) -> u64 {
        self.size_bytes()
    }
}

/// A volume's bytes, read by value for [`OpenVolume::open`].
#[derive(Clone)]
struct Image(Arc<Vec<u8>>);

impl BlockRead for Image {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::Result<()> {
        let end = offset
            .checked_add(output.len() as u64)
            .filter(|&end| end <= self.0.len() as u64)
            .ok_or(fs_core::Error::OutOfBounds {
                offset,
                len: output.len() as u64,
                size: self.0.len() as u64,
            })?;
        output.copy_from_slice(&self.0[offset as usize..end as usize]);
        Ok(())
    }
    fn size_bytes(&self) -> u64 {
        self.0.len() as u64
    }
}

fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed ^ (i >> 8) as u8)
        .collect()
}

/// One stream the volume holds: its file's record, its name and its bytes.
struct Written {
    record: u64,
    file: &'static str,
    stream: String,
    bytes: Vec<u8>,
}

struct Volume {
    image: Vec<u8>,
    kept: u64,
    listed: u64,
    written: Vec<Written>,
}

/// `/docs/kept.bin`, a non-resident file with a resident and a non-resident
/// named stream; and `/f`, with an EA and enough named streams that its base
/// record filled and its `$ATTRIBUTE_LIST` moved streams to extension
/// records.
fn volume() -> Volume {
    let mut memory = Memory(Arc::new(Mutex::new(vec![0; SIZE])));
    fs_ntfs::mkfs::format_filesystem(
        &mut memory,
        SIZE as u64,
        CLUSTER as u32,
        RECORD as u32,
        Some("STREAMS"),
        Some(7),
    )
    .unwrap();
    let io = &mut memory;
    write::mkdir_io(io, "/", "docs").unwrap();
    let kept = write::create_file_io(io, "/docs", "kept.bin").unwrap();
    let mut written = Vec::new();
    let contents = pattern(1, 20000);
    write::write_file_contents_io(io, "/docs/kept.bin", &contents).unwrap();
    written.push(Written {
        record: kept,
        file: "kept.bin",
        stream: String::new(),
        bytes: contents,
    });
    for (name, bytes) in [("small", pattern(2, 40)), ("large", pattern(3, 9000))] {
        write::write_named_stream_io(io, "/docs/kept.bin", name, &bytes).unwrap();
        written.push(Written {
            record: kept,
            file: "kept.bin",
            stream: name.into(),
            bytes,
        });
    }
    let listed = write::create_file_io(io, "/", "f").unwrap();
    write::write_file_contents_io(io, "/f", b"contents").unwrap();
    written.push(Written {
        record: listed,
        file: "f",
        stream: String::new(),
        bytes: b"contents".to_vec(),
    });
    write::write_ea_io(io, "/f", b"USER.TAG", &[b'e'; 64], 0).unwrap();
    for i in 0..8u8 {
        let name = format!("s{i}");
        let bytes = vec![b'a' + i; 120];
        write::write_named_stream_io(io, "/f", &name, &bytes).unwrap();
        written.push(Written {
            record: listed,
            file: "f",
            stream: name,
            bytes,
        });
    }
    BlockIo::sync(io).unwrap();
    let image = memory.0.lock().unwrap().clone();
    Volume {
        image,
        kept,
        listed,
        written,
    }
}

fn record_offset(image: &[u8], number: u64) -> u64 {
    let boot = parse_boot_sector(&image[..512]).unwrap();
    boot.mft_lcn * boot.cluster_size + number * boot.file_record_size
}

/// Breaks the update sequence check of the record at `offset`.
fn tear(image: &mut [u8], offset: u64) {
    image[offset as usize + 510] ^= 0xff;
}

fn salvage(image: &[u8]) -> NtfsVolume<Image> {
    NtfsVolume::open_for_salvage(Image(Arc::new(image.to_vec()))).unwrap()
}

fn candidates(volume: &NtfsVolume<Image>) -> Vec<Candidate<NtfsCandidate>> {
    volume.salvage().unwrap().all_candidates().unwrap()
}

/// The candidate for `stream` of `record`, live or carved as asked.
fn find<'c>(
    found: &'c [Candidate<NtfsCandidate>],
    record: u64,
    stream: &str,
    carved: bool,
) -> &'c Candidate<NtfsCandidate> {
    found
        .iter()
        .find(|c| {
            c.detail.record == record && c.detail.stream == stream && c.detail.carved == carved
        })
        .unwrap_or_else(|| {
            panic!("no candidate for record {record} stream {stream:?} (carved: {carved})")
        })
}

/// The candidate's bytes, rebuilt from its walk's plan.
fn rebuilt(volume: &NtfsVolume<Image>, candidate: &Candidate<NtfsCandidate>) -> Vec<u8> {
    let salvage = volume.salvage().unwrap();
    let walk = salvage.walk_extents(candidate).unwrap();
    assert_eq!(walk.end, WalkEnd::Complete, "{:?}", candidate.detail);
    let mut bytes = Vec::new();
    let report = salvage.materialize(&walk.plan(), &mut bytes).unwrap();
    assert!(report.ranges.iter().all(|range| range.readable));
    bytes
}

/// Whether `location` lies inside the record that starts at `record`.
fn within(location: Extent, record: u64) -> bool {
    location.offset >= record && location.offset + location.length <= record + RECORD
}

/// A free, zeroed cluster outside `$MFT`, from the end of the volume.
fn free_cluster(image: &[u8]) -> u64 {
    let volume = salvage(image);
    let boot = *volume.volume().boot();
    let map = volume
        .volume()
        .read_mft_map(
            boot.mft_lcn * boot.cluster_size,
            boot.file_record_size as usize,
            boot.bytes_per_sector,
            boot.cluster_size,
        )
        .unwrap();
    let mft: Vec<(u64, u64)> = map
        .runs()
        .iter()
        .map(|run| (run.lcn.unwrap() * CLUSTER, run.length * CLUSTER))
        .collect();
    let mut at = (SIZE as u64 / CLUSTER - 4) * CLUSTER;
    loop {
        let zero = image[at as usize..(at + CLUSTER) as usize]
            .iter()
            .all(|byte| *byte == 0);
        let in_mft = mft
            .iter()
            .any(|(start, length)| at + CLUSTER > *start && at < start + length);
        if zero && !in_mft {
            return at;
        }
        at -= CLUSTER;
    }
}

#[test]
fn every_named_stream_is_a_candidate_whose_walk_rebuilds_it() {
    let Volume { image, written, .. } = volume();
    let volume = salvage(&image);
    let found = candidates(&volume);
    for stream in &written {
        let candidate = find(&found, stream.record, &stream.stream, false);
        assert_eq!(candidate.kind, CandidateKind::File, "{}", stream.stream);
        assert_eq!(candidate.state, CandidateState::Live);
        assert_eq!(candidate.integrity, Integrity::Verified);
        assert_eq!(candidate.size, Some(stream.bytes.len() as u64));
        let name = match stream.stream.as_str() {
            "" => stream.file.to_owned(),
            named => format!("{}:{named}", stream.file),
        };
        assert_eq!(candidate.name.as_deref(), Some(name.as_str()));
        assert_eq!(
            rebuilt(&volume, candidate),
            stream.bytes,
            "{name} rebuilt from its walk differs from what was written"
        );
    }
}

#[test]
fn a_named_stream_held_in_an_extension_record_is_found_there() {
    let Volume {
        image,
        listed,
        written,
        ..
    } = volume();
    let volume = salvage(&image);
    let found = candidates(&volume);
    let base = find(&found, listed, "", false);
    assert!(
        !base.detail.extensions.is_empty(),
        "/f's attribute list names no extension record"
    );
    let base_at = record_offset(&image, listed);
    let elsewhere: Vec<&Candidate<NtfsCandidate>> = found
        .iter()
        .filter(|c| c.detail.record == listed && !c.detail.stream.is_empty())
        .filter(|c| !within(c.location, base_at))
        .collect();
    assert!(
        !elsewhere.is_empty(),
        "every named stream of /f stayed in its base record"
    );
    let adapter = NtfsAdapter::from_source(&Image(Arc::new(image.clone())));
    for candidate in elsewhere {
        let extension = candidate
            .detail
            .extensions
            .iter()
            .any(|number| within(candidate.location, record_offset(&image, *number)));
        assert!(
            extension,
            "{:?} lies in no extension record of /f",
            candidate.location
        );
        let bytes = &written
            .iter()
            .find(|w| w.record == listed && w.stream == candidate.detail.stream)
            .unwrap()
            .bytes;
        assert_eq!(&rebuilt(&volume, candidate), bytes);
        // A scan of the attribute alone finds the stream again.
        let mut again = Vec::new();
        adapter
            .find_candidates(
                &Image(Arc::new(image.clone())),
                candidate.location,
                &mut again,
            )
            .unwrap();
        assert_eq!(again.first(), Some(candidate));
    }
}

#[test]
fn the_tree_names_a_stream_after_its_file() {
    let Volume { image, kept, .. } = volume();
    let volume = salvage(&image);
    let found = candidates(&volume);
    let tree = volume.salvage().unwrap().rebuild_tree(&found).unwrap();
    let docs = found
        .iter()
        .find(|c| c.name.as_deref() == Some("docs") && !c.detail.carved)
        .unwrap();
    let large = find(&found, kept, "large", false);
    let node = tree
        .nodes
        .iter()
        .find(|node| node.candidate == large.location.offset)
        .unwrap();
    assert_eq!(node.parents.len(), 1, "{node:?}");
    assert_eq!(
        node.parents[0].parent,
        Parent::Candidate(docs.location.offset)
    );
    assert_eq!(
        node.parents[0].name.as_deref(),
        Some(b"kept.bin:large".as_slice())
    );
}

#[test]
fn a_torn_extension_record_breaks_the_streams_it_holds() {
    let Volume { image, listed, .. } = volume();
    let clean = candidates(&salvage(&image));
    let base_at = record_offset(&image, listed);
    let moved: Vec<&Candidate<NtfsCandidate>> = clean
        .iter()
        .filter(|c| c.detail.record == listed && !c.detail.stream.is_empty())
        .filter(|c| !within(c.location, base_at))
        .collect();
    assert!(!moved.is_empty());
    let extension = moved[0].location.offset / RECORD * RECORD;
    let mut torn = image.clone();
    tear(&mut torn, extension);
    let volume = salvage(&torn);
    let salvage = volume.salvage().unwrap();
    for candidate in &moved {
        if !within(candidate.location, extension) {
            continue;
        }
        let walk = salvage.walk_extents(candidate).unwrap();
        assert_eq!(
            walk.end,
            WalkEnd::Broken,
            "{} walked past its torn extension record",
            candidate.detail.stream
        );
    }
    let found = salvage.all_candidates().unwrap();
    let placeholder = found
        .iter()
        .find(|c| c.location.offset == extension)
        .expect("the torn extension record is still a candidate");
    assert_eq!(placeholder.integrity, Integrity::Failed);
    assert!(
        !found
            .iter()
            .any(|c| c.location.offset > extension && within(c.location, extension)),
        "a stream is still located in the torn extension record"
    );
    // The base record and the streams it holds itself are untouched.
    let base = find(&found, listed, "", false);
    assert_eq!(base.integrity, Integrity::Verified);
}

#[test]
fn a_record_outside_the_live_mft_is_carved() {
    let Volume {
        mut image,
        kept,
        written,
        ..
    } = volume();
    let live = record_offset(&image, kept) as usize;
    let orphan = free_cluster(&image) as usize;
    let record = image[live..live + RECORD as usize].to_vec();
    image[orphan..orphan + RECORD as usize].copy_from_slice(&record);
    // The live MFT no longer holds the file: only the orphaned copy does.
    image[live..live + RECORD as usize].fill(0);
    let volume = salvage(&image);
    let found = candidates(&volume);
    assert!(
        !found
            .iter()
            .any(|c| c.detail.record == kept && !c.detail.carved),
        "the zeroed live record is still a candidate"
    );
    for stream in written.iter().filter(|w| w.record == kept) {
        let candidate = find(&found, kept, &stream.stream, true);
        assert!(within(candidate.location, orphan as u64));
        assert_eq!(candidate.detail.record_offset, orphan as u64);
        assert_eq!(candidate.state, CandidateState::Live);
        assert_eq!(rebuilt(&volume, candidate), stream.bytes);
    }
    // The carved file still claims the directory it was linked in.
    let tree = volume.salvage().unwrap().rebuild_tree(&found).unwrap();
    let docs = found
        .iter()
        .find(|c| c.name.as_deref() == Some("docs"))
        .unwrap();
    let carved = find(&found, kept, "", true);
    let node = tree
        .nodes
        .iter()
        .find(|node| node.candidate == carved.location.offset)
        .unwrap();
    assert!(node.parents.iter().any(|claim| claim.parent
        == Parent::Candidate(docs.location.offset)
        && claim.name.as_deref() == Some(b"kept.bin".as_slice())));
}

#[test]
fn records_are_carved_when_neither_mft_nor_its_mirror_maps_them() {
    let Volume {
        mut image, written, ..
    } = volume();
    let boot = parse_boot_sector(&image[..512]).unwrap();
    tear(&mut image, boot.mft_lcn * boot.cluster_size);
    tear(&mut image, boot.mft_mirror_lcn * boot.cluster_size);
    let volume = salvage(&image);
    let found = candidates(&volume);
    assert!(
        found.iter().all(|c| c.detail.carved),
        "a candidate claims a live map that cannot be read"
    );
    for stream in &written {
        let candidate = find(&found, stream.record, &stream.stream, true);
        assert_eq!(
            rebuilt(&volume, candidate),
            stream.bytes,
            "{}:{} rebuilt from a carved record differs",
            stream.file,
            stream.stream
        );
    }
}

#[test]
fn a_carved_candidate_whose_record_changed_walks_broken() {
    let Volume {
        mut image, kept, ..
    } = volume();
    let live = record_offset(&image, kept) as usize;
    let orphan = free_cluster(&image) as usize;
    let record = image[live..live + RECORD as usize].to_vec();
    image[orphan..orphan + RECORD as usize].copy_from_slice(&record);
    let found = candidates(&salvage(&image));
    let carved = find(&found, kept, "", true).clone();
    // The copy is overwritten by a record of another sequence number.
    image[orphan + 0x10] ^= 0x01;
    let reused = salvage(&image);
    let walk = reused.salvage().unwrap().walk_extents(&carved).unwrap();
    assert_ne!(walk.end, WalkEnd::Complete);
}

#[test]
fn the_file_layer_lists_and_reads_every_stream() {
    let Volume {
        image,
        kept,
        listed,
        written,
    } = volume();
    let volume = NtfsVolume::open(Image(Arc::new(image))).unwrap();
    for (path, record) in [("/docs/kept.bin", kept), ("/f", listed)] {
        let node = volume.lookup(path).unwrap();
        assert_eq!(node.record, record);
        let streams = volume.streams(&node).unwrap();
        let expected: Vec<NtfsStream> = written
            .iter()
            .filter(|w| w.record == record)
            .map(|w| NtfsStream {
                name: w.stream.clone(),
                size: w.bytes.len() as u64,
            })
            .collect();
        assert_eq!(streams.len(), expected.len(), "{path}: {streams:?}");
        for stream in &expected {
            assert!(streams.contains(stream), "{path} lists no {stream:?}");
        }
        assert_eq!(streams[0].name, "", "{path} lists its unnamed stream first");
        for stream in written.iter().filter(|w| w.record == record) {
            // Odd pieces, so reads straddle clusters and records.
            let mut bytes = Vec::new();
            let mut piece = vec![0; 777];
            loop {
                let count = volume
                    .read_stream_at(&node, &stream.stream, bytes.len() as u64, &mut piece)
                    .unwrap();
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&piece[..count]);
            }
            assert_eq!(bytes, stream.bytes, "{path}:{}", stream.stream);
        }
        assert!(volume
            .read_stream_at(&node, "no such stream", 0, &mut [0; 4])
            .is_err());
    }
}
