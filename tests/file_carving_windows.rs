//! Physical `FILE` and `INDX` carving, and the relationships rebuilt from
//! what it finds, when there is no `$MFT` map to trust (#1393, ALLOC-06).
//!
//! `test-disks/ntfs-salvage-streams.img` is a volume Windows formatted and
//! wrote (`test-disks/build-windows-salvage-stream-fixtures.ps1`). Windows'
//! own report names the records and hard links, and its `$Bitmap` says which
//! clusters are in use. Damage is laid over copies in memory.

use fs_ntfs::mft_io::{apply_fixup_on_write, parse_boot_sector, BootParams};
use fs_ntfs::primitives::{
    CarveRequest, CarveScan, CarveSource, IndexState, MftMap, NtfsPrimitiveAPI, ReferenceState,
};
use fs_ntfs::volume::RawVolume;
use std::path::Path;

const IMAGE: &str = "test-disks/ntfs-salvage-streams.img";
const REPORT: &str = "test-disks/ntfs-salvage-streams.tsv";
const PROVIDER: &str = "test-disks/build-windows-salvage-stream-fixtures.ps1";
const ROOT: u64 = 5;
const BITMAP_RECORD: u64 = 6;

mod common;

type Image = common::PatchedImage;

struct Fixture {
    bytes: Image,
    boot: BootParams,
    clusters: u64,
    map: MftMap,
}

fn fixture() -> Fixture {
    for path in [IMAGE, REPORT] {
        assert!(
            Path::new(path).exists(),
            "missing {path}; run {PROVIDER} on Windows"
        );
    }
    let bytes = Image::open(IMAGE).unwrap();
    let boot = parse_boot_sector(&bytes.read(0, 512)).unwrap();
    let clusters = boot.total_sectors * u64::from(boot.bytes_per_sector) / boot.cluster_size;
    let map = RawVolume::open(bytes.clone())
        .read_mft_map(
            boot.mft_lcn * boot.cluster_size,
            boot.file_record_size as usize,
            boot.bytes_per_sector,
            boot.cluster_size,
        )
        .unwrap();
    Fixture {
        bytes,
        boot,
        clusters,
        map,
    }
}

/// The whole volume carved, one bounded call after another.
fn carve_all(volume: &RawVolume<Image>, boot: &BootParams) -> CarveScan {
    let mut request = CarveRequest::new(0, u64::MAX);
    let mut whole = volume.carve_file_records(boot, request).unwrap();
    while let Some(next) = whole.next {
        assert!(next > request.start, "the scan does not move on");
        request.start = next;
        let part = volume.carve_file_records(boot, request).unwrap();
        whole.records.extend(part.records);
        whole.index_blocks.extend(part.index_blocks);
        whole.unreadable.extend(part.unreadable);
        whole.next = part.next;
    }
    whole
}

/// Only what lies where Windows' own `$MFT` and `$MFTMirr` put records: the
/// scan without any stale image of a record elsewhere on the volume.
fn at_record_slots(mut scan: CarveScan, map: &MftMap) -> CarveScan {
    scan.records.retain(|record| {
        record.source == CarveSource::Mirror
            || record
                .evidence
                .record_number
                .is_some_and(|number| map.record_offset(number) == Some(record.evidence.offset))
    });
    scan
}

/// `(record number, link path)` for every hard link Windows reports.
fn windows_links() -> Vec<(u64, String)> {
    std::fs::read_to_string(REPORT)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("link\t"))
        .map(|line| {
            let row: Vec<&str> = line.split('\t').collect();
            (row[2].parse().unwrap(), row[3].replace('\\', "/"))
        })
        .collect()
}

/// Windows' `$Bitmap`, as the volume holds it.
fn windows_bitmap(fixture: &Fixture) -> Vec<u8> {
    let volume = RawVolume::open(fixture.bytes.clone());
    let record = volume
        .read_mapped_record(&fixture.map, BITMAP_RECORD)
        .unwrap();
    let stream = volume
        .resolve_salvage_record(&record, &fixture.map)
        .unwrap()
        .stream("")
        .unwrap();
    let mut bits = vec![0; stream.len() as usize];
    volume
        .read_resolved_stream_at(&stream, fixture.boot.cluster_size, 0, &mut bits)
        .unwrap();
    bits
}

/// Record `number` changed on a copy, its fixups rewritten.
fn change_record(
    fixture: &Fixture,
    bytes: &mut Image,
    number: u64,
    change: impl FnOnce(&mut [u8]),
) {
    let volume = RawVolume::open(bytes.clone());
    let record = volume.read_mapped_record(&fixture.map, number).unwrap();
    let mut fixed = record.fixed.unwrap();
    change(&mut fixed);
    apply_fixup_on_write(&mut fixed, fixture.boot.bytes_per_sector).unwrap();
    bytes.write(record.offset, &fixed);
}

#[test]
fn carving_finds_the_records_and_links_windows_reports_without_any_mft_map() {
    let fixture = fixture();
    let mut bytes = fixture.bytes.clone();
    // Record 0 and the mirror's copy of it are gone: no map can be built.
    let size = fixture.boot.file_record_size as usize;
    bytes.fill(fixture.boot.mft_lcn * fixture.boot.cluster_size, size, 0xa5);
    bytes.fill(fixture.boot.mft_mirror_offset().unwrap(), size, 0xa5);
    let volume = RawVolume::open(bytes);
    assert!(volume.read_mft_map_from_mirror(&fixture.boot).is_err());

    let scan = carve_all(&volume, &fixture.boot);
    assert!(scan.unreadable.is_empty());
    // The mirror's other records are found, and named as the mirror's.
    for number in 1..fixture.boot.mft_mirror_records() {
        let found: Vec<CarveSource> = scan
            .records
            .iter()
            .filter(|r| r.evidence.record_number == Some(number))
            .map(|r| r.source)
            .collect();
        assert!(found.contains(&CarveSource::Mirror), "{number}: {found:?}");
        assert!(found.contains(&CarveSource::Volume), "{number}: {found:?}");
    }
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &scan, None)
        .unwrap();
    assert!(!rebuilt.complete);
    let links = windows_links();
    assert!(links.len() >= 24, "{}", links.len());
    for (number, path) in &links {
        let name = path.rsplit('/').next().unwrap();
        assert!(
            rebuilt.names.iter().any(|link| link.record == *number
                && link.name == name
                && link.parent == ReferenceState::Present),
            "no name {name} of record {number} with its parent"
        );
    }
    assert!(
        rebuilt
            .index_entries
            .iter()
            .any(|entry| entry.state == IndexState::Corroborated),
        "no index entry is corroborated by its child's own name"
    );
}

#[test]
fn the_records_in_their_slots_claim_what_windows_bitmap_says_and_cross_link_nothing() {
    let fixture = fixture();
    let volume = RawVolume::open(fixture.bytes.clone());
    let scan = at_record_slots(carve_all(&volume, &fixture.boot), &fixture.map);
    let bitmap = windows_bitmap(&fixture);
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &scan, Some(&bitmap))
        .unwrap();
    assert_eq!(rebuilt.cross_links, Vec::new());
    assert_eq!(rebuilt.outside, Vec::new());
    // The mirror's copies are the records Windows wrote: no slot disagrees.
    assert!(
        rebuilt.conflicts.iter().all(|c| c.identical),
        "{:?}",
        rebuilt.conflicts
    );
    assert!(!rebuilt.conflicts.is_empty());
    let compared = rebuilt.bitmap.unwrap();
    assert_eq!(compared.claimed_but_free, Vec::new());
    assert_eq!(compared.used_but_unclaimed, Vec::new());
}

#[test]
fn damaged_candidates_and_disagreements_are_reported_not_chosen_between() {
    let fixture = fixture();
    // The link in the root directory, whose slot is about to be reused.
    let (number, path) = windows_links()
        .into_iter()
        .find(|(_, path)| path.ends_with("/links.bin"))
        .unwrap();
    let name = path.rsplit('/').next().unwrap().to_owned();
    let mut bytes = fixture.bytes.clone();
    // The mirror's copy of $MFT's record 1 now differs from $MFT's own.
    let size = fixture.boot.file_record_size as usize;
    let mirror_one = fixture.boot.mft_mirror_offset().unwrap() + size as u64;
    let mut copy = bytes.read(mirror_one, size);
    fs_ntfs::mft_io::apply_fixup_on_read(&mut copy, fixture.boot.bytes_per_sector).unwrap();
    copy[8] ^= 0xff; // the record's $LogFile sequence number
    apply_fixup_on_write(&mut copy, fixture.boot.bytes_per_sector).unwrap();
    bytes.write(mirror_one, &copy);
    // The root directory's slot is reused: its sequence moves on.
    change_record(&fixture, &mut bytes, ROOT, |record| record[0x10] ^= 0x40);
    // $Bitmap's record: a torn fixup.
    let torn = fixture.map.record_offset(BITMAP_RECORD).unwrap();
    bytes.update(torn + 510, |byte| byte ^ 0xff);
    // $Volume's record: a header that points its attributes nowhere.
    let broken = fixture.map.record_offset(3).unwrap();
    change_record(&fixture, &mut bytes, 3, |record| {
        record[0x14..0x16].copy_from_slice(&0xfff8u16.to_le_bytes())
    });

    let volume = RawVolume::open(bytes);
    let scan = at_record_slots_or_damaged(carve_all(&volume, &fixture.boot), &fixture.map);
    for offset in [torn, broken] {
        let candidate = scan
            .records
            .iter()
            .find(|r| r.evidence.offset == offset)
            .expect("a damaged candidate is still reported");
        assert!(candidate.evidence.fixed.is_none());
        assert!(!candidate.evidence.issues.is_empty());
    }
    // A bitmap that calls every cluster free disagrees with every claim.
    let free = vec![0u8; fixture.clusters.div_ceil(8) as usize];
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &scan, Some(&free))
        .unwrap();
    assert!(rebuilt.unusable.contains(&torn) && rebuilt.unusable.contains(&broken));
    let slot = rebuilt.conflicts.iter().find(|c| c.record == 1).unwrap();
    assert!(!slot.identical);
    assert_eq!(slot.offsets.len(), 2);
    assert!(rebuilt.names.iter().any(|link| link.record == number
        && link.name == name
        && link.parent == ReferenceState::StaleSequence));
    assert!(!rebuilt.bitmap.unwrap().claimed_but_free.is_empty());

    // The same clusters claimed under a second record number: cross-linked;
    // a volume cut short: runs out of range.
    let mut doubled = scan.clone();
    let mut twin = doubled
        .records
        .iter()
        .find(|r| r.evidence.record_number == Some(2))
        .unwrap()
        .clone();
    twin.evidence.record_number = Some(1 << 40);
    doubled.records.push(twin);
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &doubled, None)
        .unwrap();
    assert!(rebuilt
        .cross_links
        .iter()
        .any(|link| link.records.contains(&2) && link.records.contains(&(1 << 40))));
    let short = BootParams {
        total_sectors: fixture.boot.total_sectors / 64,
        ..fixture.boot
    };
    let rebuilt = volume
        .reconstruct_relationships(&short, &scan, None)
        .unwrap();
    assert!(!rebuilt.outside.is_empty());
}

/// [`at_record_slots`], keeping the candidates too damaged to say a number.
fn at_record_slots_or_damaged(scan: CarveScan, map: &MftMap) -> CarveScan {
    let damaged: Vec<_> = scan
        .records
        .iter()
        .filter(|r| r.evidence.fixed.is_none())
        .cloned()
        .collect();
    let mut kept = at_record_slots(scan, map);
    kept.records.retain(|r| r.evidence.fixed.is_some());
    kept.records.extend(damaged);
    kept
}

#[test]
fn competing_extension_candidates_and_a_stale_base_are_all_reported() {
    let fixture = fixture();
    let volume = RawVolume::open(fixture.bytes.clone());
    let scan = at_record_slots(carve_all(&volume, &fixture.boot), &fixture.map);
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &scan, None)
        .unwrap();
    // Windows spread the fixture's long run lists and links over extensions.
    let extension = *rebuilt
        .extensions
        .iter()
        .find(|link| link.base == ReferenceState::Present)
        .expect("an extension record whose base is present");
    let original = scan
        .records
        .iter()
        .find(|r| r.evidence.offset == extension.offset)
        .unwrap();
    let number = original.evidence.record_number.unwrap();

    // An older copy of that extension record, naming a base sequence that has
    // moved on, left in a cluster Windows calls free.
    let bitmap = windows_bitmap(&fixture);
    let free = (0..fixture.clusters)
        .rev()
        .find(|cluster| bitmap[(cluster / 8) as usize] & (1 << (cluster % 8)) == 0)
        .unwrap()
        * fixture.boot.cluster_size;
    let mut copy = original.evidence.fixed.clone().unwrap();
    copy[0x26] ^= 0x40; // the high word of the base reference: its sequence
    apply_fixup_on_write(&mut copy, fixture.boot.bytes_per_sector).unwrap();
    let mut bytes = fixture.bytes.clone();
    bytes.write(free, &copy);

    let volume = RawVolume::open(bytes);
    let mut scan = carve_all(&volume, &fixture.boot);
    scan.records.retain(|r| {
        r.evidence.offset == free
            || r.source == CarveSource::Mirror
            || r.evidence
                .record_number
                .is_some_and(|n| fixture.map.record_offset(n) == Some(r.evidence.offset))
    });
    let rebuilt = volume
        .reconstruct_relationships(&fixture.boot, &scan, None)
        .unwrap();
    let slot = rebuilt
        .conflicts
        .iter()
        .find(|c| c.record == number)
        .expect("the two candidates for the extension's slot");
    assert!(!slot.identical);
    assert!(slot.offsets.contains(&extension.offset) && slot.offsets.contains(&free));
    for (offset, expected) in [
        (extension.offset, ReferenceState::Present),
        (free, ReferenceState::StaleSequence),
    ] {
        let link = rebuilt
            .extensions
            .iter()
            .find(|link| link.offset == offset)
            .unwrap();
        assert_eq!(link.base, expected, "the extension at {offset}");
    }
}

#[test]
fn a_carve_is_bounded_and_says_where_to_go_on() {
    let fixture = fixture();
    let volume = RawVolume::open(fixture.bytes.clone());
    let start = fixture.boot.mft_lcn * fixture.boot.cluster_size;
    let size = fixture.boot.file_record_size;
    let mut request = CarveRequest::new(start, start + 64 * size);
    request.max_items = 3;
    let scan = volume.carve_file_records(&fixture.boot, request).unwrap();
    assert_eq!(scan.records.len(), 3);
    assert_eq!(scan.next, Some(start + 3 * size));
    request.max_items = 1000;
    request.max_bytes = 8 * size;
    let scan = volume.carve_file_records(&fixture.boot, request).unwrap();
    assert_eq!(scan.records.len(), 8);
    assert_eq!(scan.next, Some(start + 8 * size));
    request.max_bytes = 0;
    assert!(volume.carve_file_records(&fixture.boot, request).is_err());
}
