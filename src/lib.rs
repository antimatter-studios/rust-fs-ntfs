// fs_ntfs — C FFI bridge for the ntfs Rust crate.
//
// Exposes a Swift-friendly C API matching the pattern of ext4_bridge.
//
// MIT License — see LICENSE
//
// Device exclusivity contract
// ---------------------------
// fs_ntfs assumes exclusive access to the backing device/image for the
// lifetime of a mount handle and performs no device locking itself.
// A single process / single thread that mounts and mutates one volume
// is safe. Two writers against the same image at once — a second
// fs_ntfs caller, the same image opened by another process, or the
// volume mounted concurrently by another NTFS driver — is UNDEFINED
// BEHAVIOUR: mutations read-modify-write MFT records and an interleaved
// external write tears the update and silently corrupts the volume.
// Exclusivity is the caller's (or host's) responsibility:
//   - callback / `fs_core` transports: the host owns the device; there
//     is no fd here to lock and the host already serializes access.
//   - path transport (`fs_ntfs_mount`): the caller must quiesce the
//     image (e.g. avoid concurrent CLI invocations on the same file).
// See `fs_ntfs.h` for the consumer-facing statement and `mft_io` for
// the record-level rationale.

// FFI entry points intentionally take *mut/*const pointers and
// dereference them without marking the function `unsafe`. Marking
// them `unsafe extern "C"` is an ABI-visible change for consumers;
// until we're ready to bundle that with the other ABI-breaking
// changes (§1.3 + §1.4 + §4.3 struct growth), suppress the lint.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// NTFS record builders take many geometry parameters by necessity
// (record_size, sequence, parent_ref, name, time, sector geometry,
// ...). Clippy's "too many arguments" limit flags these but any
// struct wrapper is purely cosmetic and worsens call-site clarity.
#![allow(clippy::too_many_arguments)]
// The mapping-pairs zero-fill loops index `record` by range and
// conditionally write. Clippy prefers an iterator but the readable
// loop form matches the NTFS on-disk layout doc.
#![allow(clippy::needless_range_loop)]

use crate::block_io::{BlockIo as BlockIoTrait, PathIo as RwPathIo};
use crate::error::Error;

pub mod access_check;
pub mod attr_io;
mod attr_list;
pub mod attr_resize;
pub mod bad_clusters;
pub mod bitmap;
pub mod block_io;
// C ABI exports — surface defined in `include/fs_ntfs.h`.
// Off by default, so a Rust crate depending on this one never compiles
// core's `#[no_mangle]` symbols a second time (rust-fs-core#639, #641).
#[cfg(feature = "ffi")]
pub mod capi;
#[cfg(feature = "ffi")]
pub use capi::*;
#[cfg(all(test, any(unix, windows), feature = "ffi"))]
mod c_abi_layout;
#[cfg(all(test, feature = "ffi"))]
mod capi_callback_faults;
#[cfg(all(test, feature = "ffi"))]
mod capi_contracts;
// C views over a caller-held security descriptor; part of the C ABI.
#[cfg(feature = "ffi")]
pub mod capi_sd;
pub mod compression;
pub mod data_runs;
pub mod descriptor_edit;
pub mod ea_io;
pub mod error;
pub mod evidence;
pub mod facade;
pub mod file;
pub mod fs_core_bridge;
pub mod fsck;
pub mod idx_block;
pub mod index_io;
mod index_slack;
pub mod layers;
pub mod logfile;
pub mod logfile_replay;
pub mod logfile_write;
pub mod metadata_manifest;
pub mod mft_bitmap;
pub mod mft_inventory;
pub mod mft_io;
pub mod mkfs;
pub mod posix_mode;
pub mod primitives;
pub mod quota;
pub mod read;
pub mod record_build;
#[cfg(feature = "plan-file")]
pub mod repair_journal;
pub mod repair_plan;
pub mod rescue;
pub mod sds;
pub mod security_descriptor;
pub mod sparse;
pub mod unix_metadata;
pub mod upcase;
pub mod usn;
pub mod usn_cursor;
pub mod usn_image;
pub mod view_index;
pub mod volume;
pub mod write;

pub use file::NtfsFileAPI;
pub use primitives::NtfsPrimitiveAPI;
pub use volume::{NtfsVolumeAPI, RawVolume, Volume};
#[allow(deprecated)]
pub use {file::FileAPI, primitives::PrimitiveAPI, volume::VolumeAPI};

#[cfg(test)]
mod test_extend_decoy;
#[cfg(test)]
mod test_image;
#[cfg(test)]
mod test_scratch;

/// Decode the PrintName field from a SymbolicLinkReparseBuffer
/// (MS-FSCC 2.1.2.4). `data` is the tag-specific payload (not including
/// the 8-byte reparse header).
fn decode_symlink_print_name(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let print_name_offset = u16::from_le_bytes([data[4], data[5]]) as usize;
    let print_name_length = u16::from_le_bytes([data[6], data[7]]) as usize;
    let header = 12usize; // to PathBuffer start
    if header + print_name_offset + print_name_length > data.len() {
        return None;
    }
    let start = header + print_name_offset;
    utf16_le_bytes_to_string(&data[start..start + print_name_length])
}

/// Decode the PrintName field from a MountPointReparseBuffer
/// (MS-FSCC 2.1.2.5). Same layout but no Flags field, so the PathBuffer
/// starts at header offset 8.
fn decode_mount_point_print_name(data: &[u8]) -> Option<String> {
    if data.len() < 8 {
        return None;
    }
    let print_name_offset = u16::from_le_bytes([data[4], data[5]]) as usize;
    let print_name_length = u16::from_le_bytes([data[6], data[7]]) as usize;
    let header = 8usize;
    if header + print_name_offset + print_name_length > data.len() {
        return None;
    }
    let start = header + print_name_offset;
    utf16_le_bytes_to_string(&data[start..start + print_name_length])
}

/// A mount point's substitute name: its offset and length at 0x00 and
/// 0x02 of the data, relative to the path buffer at 0x08 (MS-FSCC
/// 2.1.2.5). A junction New-Item -ItemType Junction made has no print
/// name, and Windows reports this as its target.
fn decode_mount_point_substitute_name(data: &[u8]) -> Option<String> {
    if data.len() < 8 {
        return None;
    }
    let offset = u16::from_le_bytes([data[0], data[1]]) as usize;
    let length = u16::from_le_bytes([data[2], data[3]]) as usize;
    let start = 8 + offset;
    utf16_le_bytes_to_string(data.get(start..start + length)?)
}

/// The target a `$REPARSE_POINT` value names, when it is a link: a
/// symbolic link's or a mount point's print name, with any `\??\` NT
/// prefix removed -- what `fs_ntfs_readlink` returns. A relative symbolic
/// link's target has its `\` separators turned into `/`, so a POSIX host
/// can walk it; an absolute one keeps its Windows form. `None` for another
/// reparse tag, a value too short to hold its header, or a link with no
/// print name. For callers that already hold the value (a listing, which
/// reads each entry's reparse point anyway).
pub fn reparse_link_target(reparse: &[u8]) -> Option<String> {
    if reparse.len() < 8 {
        return None;
    }
    let tag = u32::from_le_bytes([reparse[0], reparse[1], reparse[2], reparse[3]]);
    let data_len = u16::from_le_bytes([reparse[4], reparse[5]]) as usize;
    let data = reparse.get(8..8 + data_len)?;
    let target = match tag {
        0xA000_000C /* SYMLINK */ => decode_symlink_print_name(data),
        0xA000_0003 /* MOUNT_POINT */ => decode_mount_point_print_name(data)
            .or_else(|| decode_mount_point_substitute_name(data)),
        _ => None,
    }?;
    // A RELATIVE TARGET IS A PATH THE HOST WALKS, so it gets the host's
    // separator. `mklink link ..\d\small` came back as one component full
    // of backslashes, which resolves to nothing on a POSIX host (#505). An
    // absolute target names a drive no POSIX host has, and keeps its
    // Windows form.
    const SYMLINK_FLAG_RELATIVE: u32 = 1;
    let relative = tag == 0xA000_000C
        && data.get(8..12).is_some_and(|f| {
            u32::from_le_bytes([f[0], f[1], f[2], f[3]]) & SYMLINK_FLAG_RELATIVE != 0
        });
    if relative {
        return Some(target.replace('\\', "/"));
    }
    Some(
        target
            .strip_prefix(r"\??\")
            .map(String::from)
            .unwrap_or(target),
    )
}

/// Decode disk-sourced UTF-16LE. `None` means there is no name here --
/// zero length, or a byte count that cannot be UTF-16 at all.
///
/// LOSSY, BECAUSE THE VOLUME IS THE AUTHORITY ON WHAT THE NAME IS. NTFS
/// stores names as UTF-16 code units and does not require them to be
/// well-formed: an unpaired surrogate is storable, and Windows will show
/// such a link. This used to be `String::from_utf16(..).ok()`, so one
/// unpaired surrogate turned into `None` and `fs_ntfs_readlink` reported
/// "reparse print name is empty" -- a different failure from the one that
/// happened, about a name that was present. The entry stayed a SYMLINK to
/// `fs_ntfs_stat`, which dispatches on the reparse tag and never decodes
/// the name, so the link was permanently unresolvable and the error sent
/// the reader looking for an empty field that was not empty (#184).
///
/// `$VOLUME_NAME` (`read.rs`) and `$ATTRIBUTE_LIST` names already decoded
/// lossily; this makes the three agree.
fn utf16_le_bytes_to_string(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let u16s: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if u16s.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&u16s))
}

/// Make a volume ready for a read-write mount, and refuse a dirty volume or
/// a log that cannot be read, with nothing written (#137). A `$LogFile`
/// holding work is replayed first, as Windows does when it mounts a volume
/// after a crash, when `replay` asks for it, and refused otherwise: see
/// [`fsck::prepare_rw_mount_io`]. Windows 8 and later record an unclean
/// shutdown in the log alone and leave the dirty flag clear, so the log is
/// read whatever the flag says.
pub(crate) fn prepare_rw_mount<T: BlockIoTrait>(io: &mut T, replay: bool) -> Result<(), Error> {
    mft_io::refuse_unmeasured_geometry(&mft_io::read_boot_params_io(io)?)?;
    if replay {
        fsck::prepare_rw_mount_replaying_io(io).map(|_| ())
    } else {
        fsck::prepare_rw_mount_io(io).map(|_| ())
    }
}

/// [`prepare_rw_mount`] for an image at a path. The image is opened for
/// writing only when the log holds work to replay, so a read-only file
/// whose log holds nothing mounts as it always has.
pub(crate) fn prepare_rw_mount_path(path: &std::path::Path, replay: bool) -> Result<(), Error> {
    let mut ro = RwPathIo::open_ro(path)
        .map_err(|e| Error::io(format!("open '{}': {e}", path.display())))?;
    let pending = fsck::logfile_state_io(&mut ro).is_ok_and(|s| s.needs_replay());
    if !pending || !replay {
        // Refuses a dirty volume, an unreadable log, or one holding work
        // the caller did not ask to replay; writes nothing.
        return prepare_rw_mount(&mut ro, false);
    }
    drop(ro);
    prepare_rw_mount(&mut fsck::PathIo::open(path)?, true)
}
