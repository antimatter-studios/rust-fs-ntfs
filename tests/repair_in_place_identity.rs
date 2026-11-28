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
        let mut device = device(SIZE, SERIAL);
        device.0[SERIAL_AT..SERIAL_AT + 8].copy_from_slice(&held);
        let mut journal = Memory(journal);
        // The audit that follows the last unit cannot read this stand-in
        // as NTFS, so reaching it is what shows every unit was applied.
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

    struct Files {
        dir: PathBuf,
        device: PathBuf,
        plan: PathBuf,
        journal: PathBuf,
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A one-write plan made from a volume of serial [`SERIAL`], its
    /// journal stopped after the header, and a device of `serial`.
    fn files(name: &str, serial: u64) -> Files {
        let dir = std::env::temp_dir().join(format!(
            "fs-ntfs-in-place-identity-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let files = Files {
            device: dir.join("device"),
            plan: dir.join("plan"),
            journal: dir.join("journal"),
            dir,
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
