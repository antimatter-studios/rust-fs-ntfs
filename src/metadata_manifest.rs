//! Versioned, checksummed WSL metadata manifests (#603, ACCESS-11).
//!
//! A manifest snapshots supported WSL metadata (`$LXUID`, `$LXGID`,
//! `$LXMOD` on regular files and directories) bound to the volume serial
//! number and to the identity of each object: its sequence-bearing MFT file
//! reference and its creation time. Restore matches that identity, never a
//! pathname, and writes only fields that are missing, leaving deliberate
//! updates, unrelated EAs, reparse tags and native security descriptors as
//! they are. Prune drops entries whose record is deleted or reused, so a
//! restored manifest never applies a stale entry to a new object. Nothing
//! restores automatically on mount.

use std::path::Path;

use crate::error::Error;
use crate::unix_metadata::UnixMetadata;

/// The manifest format version this module writes and reads.
pub const MANIFEST_VERSION: u32 = 1;

/// A snapshot of one object's supported WSL metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Full sequence-bearing MFT file reference: record number in the low 48
    /// bits, sequence number in the high 16.
    pub file_reference: u64,
    /// The object's creation time from `$STANDARD_INFORMATION`.
    pub creation_time: u64,
    /// The owned fields; unset fields were absent at snapshot time.
    pub metadata: UnixMetadata,
}

/// A versioned manifest bound to one volume serial number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub volume_serial: u64,
    /// Entries sorted by `file_reference`, at most one per object.
    pub entries: Vec<ManifestEntry>,
}

/// What a restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Records whose missing fields were written.
    pub restored: Vec<u64>,
    /// Records that already carried every field the manifest held.
    pub already_present: Vec<u64>,
}

/// What a prune removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_deleted: Vec<u64>,
    pub pruned_reused: Vec<u64>,
    pub kept: Vec<u64>,
}

/// Snapshot every supported object under `root`.
pub fn snapshot(_image: &Path, _root: &str) -> Result<Manifest, Error> {
    Err(Error::refused(
        "metadata manifest snapshot is not implemented",
    ))
}

/// Serialize a manifest as versioned, checksummed bytes.
pub fn encode(_manifest: &Manifest) -> Result<Vec<u8>, Error> {
    Err(Error::refused(
        "metadata manifest encode is not implemented",
    ))
}

/// Parse a versioned, checksummed manifest, refusing any damage.
pub fn decode(_bytes: &[u8]) -> Result<Manifest, Error> {
    Err(Error::refused(
        "metadata manifest decode is not implemented",
    ))
}

/// Remove entries whose record was deleted or reused on `image`.
pub fn prune(_image: &Path, _manifest: &Manifest) -> Result<(Manifest, PruneReport), Error> {
    Err(Error::refused("metadata manifest prune is not implemented"))
}

/// Restore only missing supported metadata to the matching object identity.
pub fn restore(_image: &Path, _manifest: &Manifest) -> Result<RestoreReport, Error> {
    Err(Error::refused(
        "metadata manifest restore is not implemented",
    ))
}

/// Parse `bytes` and restore them; a damaged manifest writes nothing.
pub fn restore_bytes(_image: &Path, _bytes: &[u8]) -> Result<RestoreReport, Error> {
    Err(Error::refused(
        "metadata manifest restore is not implemented",
    ))
}
