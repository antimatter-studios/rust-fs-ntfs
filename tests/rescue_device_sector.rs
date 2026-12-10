//! On a block device the rescue scan works in the logical sector size the
//! device reports (#1400, RESCUE-03).
//!
//! The device here is a test double that behaves as a raw 4096-byte logical
//! sector device does: it reports its sector size and refuses a read that is
//! not a whole number of those sectors. It grades the scan's choices, not the
//! operating system's report of the size, which needs a real device.

use fs_ntfs::rescue::{
    resume, scan_to_new_archive, FileSource, ReadFailure, RescueSource, ScanOptions,
};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

const SECTOR: usize = 4096;
const SECTORS: usize = 64;

struct Device {
    data: Vec<u8>,
    /// What the device reports; `None` is an image file.
    logical: Option<u32>,
    /// Sectors, of `SECTOR` bytes, the medium cannot return.
    bad: Vec<u64>,
}

impl Device {
    /// A patterned source whose first sector is zero: no boot sector.
    fn new(logical: Option<u32>) -> Self {
        let mut data: Vec<u8> = (0..SECTORS * SECTOR).map(|i| (i % 251) as u8).collect();
        data[..SECTOR].fill(0);
        Self {
            data,
            logical,
            bad: Vec::new(),
        }
    }

    /// Give the first sector an NTFS boot sector naming `bps` bytes per
    /// sector.
    fn boot_names(mut self, bps: u16) -> Self {
        self.data[3..11].copy_from_slice(b"NTFS    ");
        self.data[11..13].copy_from_slice(&bps.to_le_bytes());
        self
    }
}

impl RescueSource for Device {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn logical_sector_size(&self) -> Option<u32> {
        self.logical
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ReadFailure> {
        if let Some(sector) = self.logical {
            let sector = u64::from(sector);
            if !offset.is_multiple_of(sector) || !(buf.len() as u64).is_multiple_of(sector) {
                return Err(ReadFailure::Failed(format!(
                    "unaligned read of {} bytes at {offset}",
                    buf.len()
                )));
            }
        }
        let (start, end) = (offset as usize, offset as usize + buf.len());
        let lost = |s: &u64| {
            let at = *s as usize * SECTOR;
            at < end && at + SECTOR > start
        };
        if self.bad.iter().any(lost) {
            return Err(ReadFailure::Unreadable(format!("injected at {offset}")));
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }
}

/// The sector size in the archive header, at byte 12 as
/// `docs/rescue-archive.md` lays it out.
fn header_sector(archive: &str) -> u32 {
    let mut head = [0u8; 32];
    File::open(archive)
        .and_then(|mut f| f.read_exact(&mut head))
        .expect("the archive header");
    u32::from_le_bytes(head[12..16].try_into().unwrap())
}

/// The unreadable records, as (offset, length), walked by the documented
/// record layout.
fn holes(archive: &str) -> Vec<(u64, u64)> {
    let mut file = File::open(archive).expect("open the archive");
    let mut head = [0u8; 32];
    file.read_exact(&mut head).expect("the archive header");
    let mut found = Vec::new();
    let mut record = [0u8; 28];
    while file.read_exact(&mut record).is_ok() {
        let offset = u64::from_le_bytes(record[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(record[8..16].try_into().unwrap());
        match u32::from_le_bytes(record[16..20].try_into().unwrap()) {
            1 => {
                let skipped = std::io::copy(&mut (&mut file).take(len), &mut std::io::sink())
                    .expect("skip the payload");
                assert_eq!(skipped, len, "a short payload at {offset}");
            }
            2 => found.push((offset, len)),
            kind => panic!("record kind {kind} at {offset}"),
        }
    }
    found
}

fn digest(path: &str) -> (u64, u32) {
    let mut file = File::open(path).expect("open");
    let mut crc = crc32fast::Hasher::new();
    let mut buf = [0u8; SECTOR];
    let mut len = 0u64;
    loop {
        let n = file.read(&mut buf).expect("read");
        if n == 0 {
            return (len, crc.finalize());
        }
        crc.update(&buf[..n]);
        len += n as u64;
    }
}

fn scan_new(device: &mut Device, options: ScanOptions) -> (String, Result<(), String>) {
    let archive = crate::common::temp_image_path("rescue_device_sector");
    let result = scan_to_new_archive(device, Path::new(&archive), options).map(|_| ());
    (archive, result)
}

fn assert_names_both(error: &str) {
    assert!(
        error.contains("512") && error.contains("4096") && error.contains("device"),
        "the refusal names both sizes and the device: {error}"
    );
}

#[test]
fn a_zero_boot_sector_device_is_scanned_in_its_own_sector_size() {
    let mut device = Device::new(Some(SECTOR as u32));
    device.bad = vec![5];
    let (archive, result) = scan_new(&mut device, ScanOptions::default());
    result.expect("scan");
    assert_eq!(header_sector(&archive), 4096);
    assert_eq!(holes(&archive), [(5 * 4096, 4096)]);
}

#[test]
fn an_unreadable_boot_sector_device_is_scanned_in_its_own_sector_size() {
    let mut device = Device::new(Some(SECTOR as u32));
    device.bad = vec![0];
    let (archive, result) = scan_new(&mut device, ScanOptions::default());
    result.expect("scan");
    assert_eq!(header_sector(&archive), 4096);
    assert_eq!(holes(&archive), [(0, 4096)]);
}

#[test]
fn a_boot_sector_disagreeing_with_the_device_is_refused_naming_both() {
    let mut device = Device::new(Some(SECTOR as u32)).boot_names(512);
    let (archive, result) = scan_new(&mut device, ScanOptions::default());
    assert_names_both(&result.expect_err("a disagreeing boot sector is refused"));
    assert!(
        !Path::new(&archive).exists(),
        "a refusal creates no archive"
    );
}

#[test]
fn a_given_size_disagreeing_with_the_device_is_refused_naming_both() {
    let mut device = Device::new(Some(SECTOR as u32));
    let options = ScanOptions {
        sector_size: Some(512),
        ..ScanOptions::default()
    };
    let (archive, result) = scan_new(&mut device, options);
    assert_names_both(&result.expect_err("a disagreeing sector size is refused"));
    assert!(
        !Path::new(&archive).exists(),
        "a refusal creates no archive"
    );
}

#[test]
fn a_resume_on_a_device_of_another_sector_size_is_refused_untouched() {
    let mut image = Device::new(None);
    let (archive, result) = scan_new(&mut image, ScanOptions::default());
    result.expect("scan the image");
    assert_eq!(header_sector(&archive), 512);
    let before = digest(&archive);

    let mut device = Device::new(Some(SECTOR as u32));
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&archive)
        .expect("open the archive");
    let error = resume(&mut device, &mut out, ScanOptions::default())
        .expect_err("a 512-byte archive is refused on a 4096-byte device");
    assert_names_both(&error);
    assert_eq!(digest(&archive), before, "a refused resume changes nothing");
}

#[test]
fn a_regular_file_reports_no_logical_sector_size() {
    let path = crate::common::temp_image_path("rescue_device_sector_file");
    std::fs::write(&path, [0u8; 512]).expect("write the file");
    let source = FileSource::open(Path::new(&path)).expect("open");
    assert_eq!(source.logical_sector_size(), None);
}
