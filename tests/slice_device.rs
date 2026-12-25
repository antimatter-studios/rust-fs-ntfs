//! Borrowed images, through both the file layers and the low-level reader (#1684).

use crate::common::ScratchVolume;
use fs_core::layers::{FileAPI, VolumeAPI};
use fs_core::BlockRead;
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::block_io::{BlockIo, SliceDevice};
use fs_ntfs::file::NtfsFileAPI;
use fs_ntfs::layers::NtfsVolume;
use fs_ntfs::volume::{NtfsVolumeAPI, Volume};
use std::fs::File;
use std::sync::Arc;

#[test]
fn both_readers_are_exact_and_writes_are_refused() {
    let source = [10, 20, 30, 40, 50];
    let mut device = SliceDevice::new(&source[1..4]);
    assert_eq!(device.size_bytes(), 3);
    assert_eq!(device.size(), 3);
    let mut buffer = [0; 2];
    device.read_at(1, &mut buffer).unwrap();
    assert_eq!(buffer, [30, 40]);
    device.read_exact_at(0, &mut buffer).unwrap();
    assert_eq!(buffer, [20, 30]);
    for offset in [2, 4, u64::MAX] {
        assert!(matches!(device.read_at(offset, &mut buffer),
            Err(fs_core::Error::ShortRead { offset: at, want: 2, got: 0 }) if at == offset));
        assert!(device.read_exact_at(offset, &mut buffer).is_err());
        assert_eq!(buffer, [20, 30]);
    }
    device.read_at(3, &mut []).unwrap();
    assert!(device.read_at(4, &mut []).is_err());
    assert_eq!(
        device.write_all_at(0, &[99]).unwrap_err(),
        "device is read-only"
    );
    assert!(device.write_all_at(3, &[]).is_err());
    assert!(!device.can_sync());
    device.sync().unwrap();
    assert_eq!(source, [10, 20, 30, 40, 50]);
    assert!(NtfsVolume::open_slice(&source).is_err());
}

#[test]
fn borrowed_mapping_opens_a_real_file_and_serves_a_low_level_stat() {
    const SIZE: u64 = 8 << 20;
    let mut disk = ScratchVolume::new("borrowed-slice", SIZE);
    fs_ntfs::mkfs::format_filesystem(&mut disk, SIZE, 4096, 1024, None, Some(1)).unwrap();
    let disk = Arc::new(disk);
    // Non-resident data and a resident control file exercise both read paths.
    let payload: Vec<u8> = (0..12013).map(|i| (i * 37 % 251) as u8).collect();
    let record = {
        let volume = Volume::open_writable(Arc::clone(&disk)).unwrap();
        let record = volume.create_file("/", "payload.bin").unwrap();
        volume.write_file_at("/payload.bin", 0, &payload).unwrap();
        volume.create_file("/", "small.txt").unwrap();
        volume
            .write_file_at("/small.txt", 0, b"resident data")
            .unwrap();
        volume.flush().unwrap();
        record
    };
    let file = File::open(disk.path()).unwrap();
    // SAFETY: this test exclusively owns the scratch file. No one truncates
    // or writes it while the mapping is alive, and the mapping drops first.
    let map = unsafe { memmap2::Mmap::map(&file) }.unwrap();
    let volume = NtfsVolume::open_slice(&map).unwrap();
    assert_eq!(VolumeAPI::size_bytes(&volume), SIZE);
    assert!(!volume.volume().is_writable());
    assert!(volume.volume().write_volume_bytes(0, b"no").is_err());
    let entries = volume.read_dir(&volume.root().unwrap()).unwrap();
    let small = entries
        .iter()
        .find(|entry| entry.name == "small.txt")
        .unwrap();
    let mut buffer = [0; 32];
    let length = volume.read_at(&small.node, 0, &mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"resident data");
    let entry = entries
        .into_iter()
        .find(|entry| entry.name == "payload.bin")
        .unwrap();
    let mut buffer = vec![0; payload.len()];
    let length = volume.read_at(&entry.node, 0, &mut buffer).unwrap();
    assert_eq!(&buffer[..length], payload);
    assert_eq!(
        volume.metadata(&entry.node).unwrap().size,
        payload.len() as u64
    );
    assert_eq!(
        volume
            .read_at(&entry.node, 4000, &mut buffer[..300])
            .unwrap(),
        300
    );
    assert_eq!(&buffer[..300], &payload[4000..4300]);
    assert_eq!(
        volume
            .read_at(&entry.node, payload.len() as u64, &mut buffer)
            .unwrap(),
        0
    );
    let mut device = SliceDevice::new(&map);
    let stat = fs_ntfs::read::read_stat(&mut device, record).unwrap();
    assert_eq!(
        fs_ntfs::read::read_attribute_value(&mut device, record, AttrType::Data, None).unwrap(),
        payload
    );
    assert_eq!(stat.size, payload.len() as u64);
    assert!(!stat.is_dir);
}

#[test]
fn every_small_range_matches_the_slice_or_fails_without_modifying_output() {
    // The device is a subslice, not necessarily aligned, and does not
    // require sector-aligned byte reads.
    let bytes: Vec<u8> = (0..65).map(|i| i ^ 0x5a).collect();
    for length in 0..=32 {
        let slice = &bytes[1..1 + length];
        let mut device = SliceDevice::new(slice);
        let offsets = (0..length as u64 + 2).chain([u32::MAX as u64 + 1, u64::MAX - 1, u64::MAX]);
        for offset in offsets {
            for len in 0..=33 {
                let mut typed = vec![0xcc; len];
                let mut low_level = typed.clone();
                let expected = usize::try_from(offset).ok().and_then(|start| {
                    let end = start.checked_add(len)?;
                    slice.get(start..end)
                });
                let result = device.read_at(offset, &mut typed);
                let low_result = device.read_exact_at(offset, &mut low_level);
                if let Some(expected) = expected {
                    result.unwrap();
                    low_result.unwrap();
                    assert_eq!(typed, expected);
                    assert_eq!(low_level, expected);
                } else {
                    assert!(matches!(result, Err(fs_core::Error::ShortRead {
                        offset: at, want, got: 0
                    }) if at == offset && want == len));
                    assert_eq!(
                        low_result.unwrap_err(),
                        fs_core::Error::ShortRead {
                            offset,
                            want: len,
                            got: 0,
                        }
                        .to_string()
                    );
                    assert!(typed.iter().all(|&b| b == 0xcc));
                    assert!(low_level.iter().all(|&b| b == 0xcc));
                }
            }
        }
        assert_eq!(device.size_bytes(), length as u64);
    }
}

#[test]
fn invalid_and_truncated_images_are_refused_or_bounded() {
    // Invalid bytes and a boot-sector prefix alone must not open.
    for image in [&[][..], &[0u8; 512][..], &[0xffu8; 512][..]] {
        assert!(NtfsVolume::open_slice(image).is_err());
    }
    const SIZE: u64 = 8 << 20;
    let mut disk = ScratchVolume::new("borrowed-truncated", SIZE);
    fs_ntfs::mkfs::format_filesystem(&mut disk, SIZE, 4096, 1024, None, None).unwrap();
    // SAFETY: this test is the only owner of the file. The mapping is
    // read-only, no writes occur to the scratch file after formatting,
    // and the mapping drops before the scratch file is removed.
    let file = File::open(disk.path()).unwrap();
    let map = unsafe { memmap2::Mmap::map(&file) }.unwrap();
    for size in [0, 1, 511, 512] {
        assert!(NtfsVolume::open_slice(&map[..size]).is_err());
    }
    // A readable prefix can be a valid truncated view, just as on disk.
    // It must never claim or read bytes beyond the supplied source.
    let cropped = &map[..map.len() - 512];
    let volume = NtfsVolume::open_slice(cropped).unwrap();
    assert_eq!(VolumeAPI::size_bytes(&volume), cropped.len() as u64);
    let mut last = [0; 1];
    volume
        .read_volume_bytes(cropped.len() as u64 - 1, &mut last)
        .unwrap();
    assert_eq!(last[0], cropped[cropped.len() - 1]);
    assert!(volume
        .read_volume_bytes(cropped.len() as u64, &mut last)
        .is_err());
}
