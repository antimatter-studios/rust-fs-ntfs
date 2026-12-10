//! An in-place repair writes only the volume its plan was made from, only
//! through a journal it may use (#1397, RECOVERY-13). Every refusal here
//! must leave the device and the journal byte for byte as they were.

#![cfg(feature = "plan-file")]

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::repair_journal::{
    applied_record, apply_in_place, header_record, intent_record, resume_in_place, InPlaceError,
    JournalBinding,
};
use fs_ntfs::repair_plan::{PlanSourceError, PlanUnit, PlannedWrite, SavedPlan};

const SIZE: usize = 4096;
const SERIAL_AT: usize = 0x48;
const SERIAL: u64 = 0x1122_3344_5566_7788;
const SHA: [u8; 32] = [0x35; 32];

/// A device or a journal in memory; a write past its end grows it.
#[derive(Clone)]
struct Memory(Vec<u8>);

impl BlockIo for Memory {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let at = offset as usize;
        buf.copy_from_slice(self.0.get(at..at + buf.len()).ok_or("read past the end")?);
        Ok(())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        let end = offset as usize + buf.len();
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self.0[offset as usize..end].copy_from_slice(buf);
        Ok(())
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

fn device(size: usize, serial: u64) -> Memory {
    let mut bytes = vec![0; size];
    bytes[SERIAL_AT..SERIAL_AT + 8].copy_from_slice(&serial.to_le_bytes());
    Memory(bytes)
}

/// A device that reads as NTFS with an empty root folder, so the look for
/// hibernation shows there is no `hiberfil.sys` (#137): one 512-byte
/// sector per cluster, 512-byte MFT records at cluster 1, and record 5,
/// the root folder, holding an empty `$I30`.
///
/// It is no repaired volume: the audit that follows the last unit cannot
/// read it as one. A repair that must reach that audit needs this, and a
/// device no look can be made on is refused before anything is written.
fn readable_device(size: usize, serial: u64) -> Memory {
    let mut bytes = device(size, serial).0;
    bytes[0x03..0x0B].copy_from_slice(b"NTFS    ");
    bytes[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    bytes[0x0D] = 1;
    bytes[0x28..0x30].copy_from_slice(&(size as u64 / 512).to_le_bytes());
    bytes[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
    bytes[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
    bytes[0x40] = 0xF7; // -9: 512-byte MFT records
    bytes[0x44] = 1; // one cluster per index block
    let mut root = vec![0u8; 512];
    root[0..4].copy_from_slice(b"FILE");
    root[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    root[6..8].copy_from_slice(&2u16.to_le_bytes());
    root[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    root[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
    root[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
    root[0x16..0x18].copy_from_slice(&3u16.to_le_bytes()); // in use, folder
    root[0x18..0x1C].copy_from_slice(&0x8Cu32.to_le_bytes());
    root[0x1C..0x20].copy_from_slice(&512u32.to_le_bytes());
    let attr = 0x38;
    root[attr..attr + 4].copy_from_slice(&0x90u32.to_le_bytes());
    root[attr + 4..attr + 8].copy_from_slice(&0x50u32.to_le_bytes());
    root[attr + 9] = 4; // "$I30"
    root[attr + 0x0A..attr + 0x0C].copy_from_slice(&0x18u16.to_le_bytes());
    root[attr + 0x0E..attr + 0x10].copy_from_slice(&1u16.to_le_bytes());
    root[attr + 0x10..attr + 0x14].copy_from_slice(&0x30u32.to_le_bytes());
    root[attr + 0x14..attr + 0x16].copy_from_slice(&0x20u16.to_le_bytes());
    for (i, unit) in "$I30".encode_utf16().enumerate() {
        root[attr + 0x18 + 2 * i..attr + 0x1A + 2 * i].copy_from_slice(&unit.to_le_bytes());
    }
    let value = attr + 0x20;
    root[value + 4..value + 8].copy_from_slice(&512u32.to_le_bytes());
    root[value + 8] = 1;
    root[value + 0x10..value + 0x14].copy_from_slice(&0x10u32.to_le_bytes());
    root[value + 0x14..value + 0x18].copy_from_slice(&0x20u32.to_le_bytes());
    root[value + 0x18..value + 0x1C].copy_from_slice(&0x20u32.to_le_bytes());
    let last = value + 0x20;
    root[last + 8..last + 0x0A].copy_from_slice(&0x10u16.to_le_bytes());
    root[last + 0x0C..last + 0x0E].copy_from_slice(&0x02u16.to_le_bytes());
    root[attr + 0x50..attr + 0x54].copy_from_slice(&u32::MAX.to_le_bytes());
    fs_ntfs::mft_io::apply_fixup_on_write(&mut root, 512).unwrap();
    // Record 5, at cluster 1's MFT and five records on.
    bytes[512 + 5 * 512..512 + 6 * 512].copy_from_slice(&root);
    Memory(bytes)
}

fn write(offset: u64, before: &[u8], after: &[u8]) -> PlanUnit {
    PlanUnit {
        writes: vec![PlannedWrite {
            offset,
            before: before.to_vec(),
            after: after.to_vec(),
        }],
    }
}

fn plan(units: Vec<PlanUnit>) -> SavedPlan {
    SavedPlan {
        source_size: SIZE as u64,
        volume_serial: SERIAL,
        units,
        clear_dirty_from: None,
    }
}

fn two_units() -> SavedPlan {
    plan(vec![
        write(512, &[0; 4], &[1; 4]),
        write(1024, &[0; 4], &[2; 4]),
    ])
}

fn binding(plan: &SavedPlan) -> JournalBinding {
    JournalBinding {
        plan_sha256: SHA,
        source_size: plan.source_size,
        volume_serial: plan.volume_serial,
    }
}

/// Devices that are not the plan's volume, though every range the plan
/// writes holds its preimage.
fn foreign_devices() -> [(&'static str, Memory); 2] {
    [
        ("another serial", device(SIZE, SERIAL + 1)),
        ("another size", device(SIZE * 2, SERIAL)),
    ]
}

fn is_identity_refusal(error: &InPlaceError) -> bool {
    matches!(
        error,
        InPlaceError::Device(
            PlanSourceError::DeviceSerial { .. } | PlanSourceError::DeviceSize { .. }
        )
    )
}

#[test]
fn an_apply_refuses_a_foreign_device_before_writing_the_device_or_the_journal() {
    // The stand-in is not a volume any look for hibernation could read, and
    // the plan's volume is checked before that look is made: a foreign
    // device is refused as foreign, not as one Windows may be hibernated
    // on, and the C ABI returns EINVAL for it.
    for (what, mut foreign) in foreign_devices() {
        let before = foreign.0.clone();
        let mut journal = Memory(Vec::new());
        let error = apply_in_place(&two_units(), SHA, &mut foreign, &mut journal)
            .expect_err("a foreign device must be refused");
        assert!(is_identity_refusal(&error), "{what}: {error:?}");
        assert_eq!(foreign.0, before, "{what}: the device was written");
        assert!(journal.0.is_empty(), "{what}: the journal was written");
    }
}

#[test]
fn a_resume_refuses_a_foreign_device_wherever_the_journal_stopped() {
    // As the apply: the stand-in is no volume a look for hibernation could
    // read, and the plan's volume is checked before that look is refused.
    let plan = two_units();
    let header = header_record(&binding(&plan));
    let first = intent_record(0, &plan.units[0]);
    let stops = [
        ("an empty journal", Vec::new()),
        ("after the header", header.clone()),
        ("with unit 0 open", [header.clone(), first.clone()].concat()),
        ("after unit 0", [header, first, applied_record(0)].concat()),
    ];
    for (stop, bytes) in stops {
        for (what, mut foreign) in foreign_devices() {
            if stop == "after unit 0" {
                foreign.0[512..516].copy_from_slice(&[1; 4]);
            }
            let before = foreign.0.clone();
            let mut journal = Memory(bytes.clone());
            let error = resume_in_place(&plan, SHA, &mut foreign, &mut journal)
                .expect_err("a foreign device must be refused");
            assert!(is_identity_refusal(&error), "{stop}, {what}: {error:?}");
            assert_eq!(foreign.0, before, "{stop}, {what}: the device was written");
            assert_eq!(journal.0, bytes, "{stop}, {what}: the journal changed");
        }
    }
}

#[test]
fn a_resume_accepts_the_serial_the_plan_itself_left_on_the_device() {
    // A plan may rewrite the serial. Once that unit is applied, open, or
    // torn, the device no longer reads the serial the plan was made from,
    // and it is still the plan's volume.
    let old = SERIAL.to_le_bytes();
    let new = (!SERIAL).to_le_bytes();
    let plan = plan(vec![
        write(SERIAL_AT as u64, &old, &new),
        write(1024, &[0; 4], &[2; 4]),
    ]);
    let header = header_record(&binding(&plan));
    let first = intent_record(0, &plan.units[0]);
    let torn = [&new[..4], &old[4..]].concat();
    let open = [header.clone(), first.clone()].concat();
    let applied = [header, first, applied_record(0)].concat();
    for (stop, journal, held) in [
        ("open, unwritten", open.clone(), old.to_vec()),
        ("open, torn", open.clone(), torn),
        ("open, written", open, new.to_vec()),
        ("applied", applied, new.to_vec()),
    ] {
        // The look for hibernation reads this stand-in as NTFS and finds
        // no `hiberfil.sys`, so the resume reaches the last unit; the
        // audit that follows cannot read the stand-in as a repaired
        // volume, so reaching it is what shows every unit was applied.
        let mut device = readable_device(SIZE, SERIAL);
        device.0[SERIAL_AT..SERIAL_AT + 8].copy_from_slice(&held);
        let mut journal = Memory(journal);
        match resume_in_place(&plan, SHA, &mut device, &mut journal) {
            Err(InPlaceError::Io(message)) => assert!(
                message.starts_with("every unit applied"),
                "{stop}: {message}"
            ),
            other => panic!("{stop}: {other:?}"),
        }
        assert_eq!(device.0[SERIAL_AT..SERIAL_AT + 8], new, "{stop}");
        assert_eq!(device.0[1024..1028], [2; 4], "{stop}");
    }
}

#[test]
fn an_apply_refuses_a_journal_that_already_holds_bytes() {
    // The bytes may be an earlier apply's only copy of its preimages.
    let plan = two_units();
    let header = header_record(&binding(&plan));
    let earlier = [header.clone(), intent_record(0, &plan.units[0])].concat();
    for bytes in [vec![0x5a], header, earlier] {
        let mut target = device(SIZE, SERIAL);
        let before = target.0.clone();
        let mut journal = Memory(bytes.clone());
        apply_in_place(&plan, SHA, &mut target, &mut journal)
            .expect_err("a used journal must be refused");
        assert_eq!(target.0, before, "the device was written");
        assert_eq!(journal.0, bytes, "the journal was written");
    }
}

/// The C ABI's resume, over real files.
#[cfg(unix)]
mod c_abi {
    use super::*;
    use fs_ntfs::block_io::PathIo;
    use fs_ntfs::fsck::{FsckReport, LogfileState};
    use fs_ntfs::repair_plan::{load_plan, save_plan, RepairPlan};
    use fs_ntfs::{fs_ntfs_last_errno, fs_ntfs_repair_resume_in_place};
    use sha2::{Digest, Sha256};
    use std::ffi::{c_int, CString};
    use std::path::{Path, PathBuf};

    /// Each path comes from the shared temp-image primitive, which removes
    /// it when the test ends, panicking or not.
    struct Files {
        device: PathBuf,
        plan: PathBuf,
        journal: PathBuf,
    }

    /// A one-write plan made from a volume of serial [`SERIAL`], its
    /// journal stopped after the header, and a device of `serial`.
    fn files(name: &str, serial: u64) -> Files {
        let path = |part: &str| {
            PathBuf::from(crate::common::temp_image_path(format!(
                "in-place-identity-{name}-{part}"
            )))
        };
        let files = Files {
            device: path("device"),
            plan: path("plan"),
            journal: path("journal"),
        };
        let repair = RepairPlan {
            units: vec![write(512, &[0; 4], &[1; 4])],
            clear_dirty_from: None,
            report: FsckReport {
                logfile: LogfileState::Empty,
                dirty_cleared: false,
                dirty: true,
            },
        };
        let saved = save_plan(&repair, &mut device(SIZE, SERIAL)).unwrap();
        let sha: [u8; 32] = Sha256::digest(&saved).into();
        let mut binding = binding(&load_plan(&saved).unwrap());
        binding.plan_sha256 = sha;
        std::fs::write(&files.plan, saved).unwrap();
        std::fs::write(&files.device, device(SIZE, serial).0).unwrap();
        std::fs::write(&files.journal, header_record(&binding)).unwrap();
        files
    }

    fn resume(files: &Files) -> c_int {
        let c = |p: &Path| CString::new(p.to_str().unwrap()).unwrap();
        let (device, plan, journal) = (c(&files.device), c(&files.plan), c(&files.journal));
        fs_ntfs_repair_resume_in_place(
            device.as_ptr(),
            plan.as_ptr(),
            journal.as_ptr(),
            None,
            None,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    }

    fn held(files: &Files) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(&files.device).unwrap(),
            std::fs::read(&files.journal).unwrap(),
        )
    }

    #[test]
    fn a_c_abi_resume_refuses_a_foreign_device_as_einval() {
        // The device is refused by its serial before the look for
        // hibernation is made, as the C ABI's apply refuses the plan's
        // source before that look: EINVAL, not the EIO a refused look
        // gives.
        let files = files("foreign", SERIAL + 1);
        let before = held(&files);
        assert_eq!(resume(&files), -1);
        assert_eq!(fs_ntfs_last_errno(), libc::EINVAL);
        assert_eq!(held(&files), before);
    }

    #[test]
    fn a_c_abi_resume_refuses_a_journal_another_holder_has() {
        let files = files("held", SERIAL);
        let before = held(&files);
        let holder = PathIo::open_exclusive(&files.journal).unwrap();
        assert_eq!(resume(&files), -1);
        assert_eq!(held(&files), before, "the contender wrote");
        drop(holder);
    }
}
