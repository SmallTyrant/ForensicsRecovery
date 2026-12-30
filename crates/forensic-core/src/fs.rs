use std::collections::BTreeMap;
use std::io::Write;

use serde::{Deserialize, Serialize};

use crate::device::{BlockDevice, ByteRange, PhysicalExtent};
use crate::error::CoreResult;

/// Indicates whether a file system timestamp carries explicit UTC semantics
/// or comes from a timezone-unqualified format (e.g., legacy FAT local time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampQualification {
    Utc,
    LocalUnqualified,
}

/// Forensic timestamp value paired with its timezone qualification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TimestampEntry {
    pub value: String,
    pub qualification: TimestampQualification,
}

impl TimestampEntry {
    pub fn utc(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            qualification: TimestampQualification::Utc,
        }
    }

    pub fn local_unqualified(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            qualification: TimestampQualification::LocalUnqualified,
        }
    }
}

/// Metadata entry discovered by a [`FileSystemAdapter`] during directory / MFT / inode scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedEntry {
    pub entry_id: String,
    pub discovery_method: String,
    pub original_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub is_deleted: bool,
    pub physical_extents: Vec<PhysicalExtent>,
    pub timestamps_utc: BTreeMap<String, TimestampEntry>,
    pub extra_attributes: BTreeMap<String, String>,
}

/// Result metrics produced while streaming file contents from a [`FileSystemAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadOutcome {
    pub recovered_bytes: u64,
    pub readable_bytes: u64,
    pub bad_sector_count: u64,
    pub bad_substituted_bytes: u64,
    pub bad_ranges: Vec<ByteRange>,
    pub all_bytes_zero: bool,
}

/// Read-only file system adapter interface (FAT32, exFAT, NTFS, ext4, etc.).
pub trait FileSystemAdapter: Send + Sync {
    /// Canonical file system adapter identifier (e.g., `"FAT32"`, `"exFAT"`, `"NTFS"`, `"ext4"`).
    fn name(&self) -> &'static str;

    /// Checks whether `device` (typically a partition slice) contains this file system.
    fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool>;

    /// Enumerates allocated and deleted file entries discoverable on `device`.
    fn scan_entries(&self, device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>>;

    /// Streams the data runs of `entry` from `device` into `writer`.
    fn read_file(
        &self,
        device: &dyn BlockDevice,
        entry: &ScannedEntry,
        writer: &mut dyn Write,
    ) -> CoreResult<FileReadOutcome>;
}
