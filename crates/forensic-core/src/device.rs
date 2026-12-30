use serde::{Deserialize, Serialize};

use crate::error::CoreResult;

/// Contiguous byte range `[offset, offset + len)` on a block device or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ByteRange {
    pub offset: u64,
    pub len: u64,
}

impl ByteRange {
    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }

    pub const fn end_exclusive(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    pub const fn overlaps(&self, other: &Self) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        self.offset < other.end_exclusive() && other.offset < self.end_exclusive()
    }
}

/// Physical disk/partition extent mapped to a recovered artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PhysicalExtent {
    pub physical_offset: u64,
    pub length_bytes: u64,
}

impl PhysicalExtent {
    pub const fn new(physical_offset: u64, length_bytes: u64) -> Self {
        Self {
            physical_offset,
            length_bytes,
        }
    }

    pub const fn as_byte_range(&self) -> ByteRange {
        ByteRange::new(self.physical_offset, self.length_bytes)
    }
}

/// Outcome of a read operation on a [`BlockDevice`].
///
/// When `BadSector` occurs, unreadable sector bytes in the caller buffer MUST be
/// zero-filled (`0x00`) to preserve LBA alignment while recording exact `bad_ranges`
/// so bad sectors are never confused with legitimate `ZeroedInSource` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadStatus {
    /// All requested bytes (`buf.len()`) were read cleanly without media errors.
    Full,
    /// Fewer bytes than requested (`0 < bytes_read < buf.len()`) were read cleanly before EOF.
    Partial { bytes_read: usize },
    /// One or more sectors encountered a read error; bad ranges were `0x00`-filled.
    BadSector {
        readable_bytes: usize,
        bad_ranges: Vec<ByteRange>,
    },
    /// Offset is at or beyond the end of the device (`0` bytes read).
    Eof,
}

impl ReadStatus {
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }

    pub const fn is_eof(&self) -> bool {
        matches!(self, Self::Eof)
    }

    pub const fn has_bad_sector(&self) -> bool {
        matches!(self, Self::BadSector { .. })
    }

    /// Number of bytes actually read from intact source media (excluding `0x00`-substituted bad sectors).
    pub const fn readable_bytes(&self, requested_len: usize) -> usize {
        match self {
            Self::Full => requested_len,
            Self::Partial { bytes_read } => *bytes_read,
            Self::BadSector { readable_bytes, .. } => *readable_bytes,
            Self::Eof => 0,
        }
    }

    /// Total number of `0x00`-substituted bytes due to bad sectors in this read.
    pub fn substituted_bad_bytes(&self) -> u64 {
        match self {
            Self::BadSector { bad_ranges, .. } => bad_ranges
                .iter()
                .fold(0u64, |acc, r| acc.saturating_add(r.len)),
            Self::Full | Self::Partial { .. } | Self::Eof => 0,
        }
    }
}

/// Strictly read-only block storage abstraction (`O_RDONLY` / `GENERIC_READ`).
///
/// Implementations must never expose or perform write operations on source media.
pub trait BlockDevice: Send + Sync {
    /// Total logical capacity of the device or image in bytes.
    fn size_bytes(&self) -> u64;

    /// Logical sector size in bytes (typically `512` or `4096`).
    fn sector_size(&self) -> u32;

    /// Stable human/audit identifier for the underlying source device or image.
    fn device_id(&self) -> &str;

    /// Reads up to `buf.len()` bytes starting at byte `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus>;
}
