use forensic_core::{BlockDevice, ByteRange, CoreResult, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::error::{PartitionError, PartitionResult};

/// Origin scheme through which a partition was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionSourceScheme {
    MbrPrimary,
    MbrLogicalEbr,
    GptPrimary,
    GptBackupRecovered,
    VbrSuperblockHunter,
}

/// Unified partition descriptor usable by downstream file-system adapters and carvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPartition {
    pub index: usize,
    pub source_scheme: PartitionSourceScheme,
    pub start_offset_bytes: u64,
    pub size_bytes: u64,
    pub type_label: String,
    pub name: Option<String>,
    /// Confidence score in `0..=100` (`100` for CRC-verified GPT / intact MBR, `0..=100` for hunted candidates).
    pub confidence_score: u8,
    pub notes: Vec<String>,
}

impl DiscoveredPartition {
    pub const fn end_offset_exclusive(&self) -> u64 {
        self.start_offset_bytes.saturating_add(self.size_bytes)
    }

    pub const fn as_byte_range(&self) -> ByteRange {
        ByteRange::new(self.start_offset_bytes, self.size_bytes)
    }
}

/// Formats a 16-byte mixed-endian UEFI GUID (`u32 LE - u16 LE - u16 LE - [u8;2] BE - [u8;6] BE`)
/// into uppercase canonical string form `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
pub fn format_uefi_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Read-only [`BlockDevice`] view scoped to `[base_offset, base_offset + length_bytes)` of a parent device.
///
/// Automatically translates partition-relative offsets to parent physical offsets and shifts any
/// `ReadStatus::BadSector` ranges into partition-relative coordinates.
pub struct PartitionSliceDevice<'a> {
    parent: &'a dyn BlockDevice,
    base_offset: u64,
    length_bytes: u64,
    slice_id: String,
}

impl<'a> PartitionSliceDevice<'a> {
    pub fn new(
        parent: &'a dyn BlockDevice,
        base_offset: u64,
        length_bytes: u64,
        label: impl Into<String>,
    ) -> PartitionResult<Self> {
        let end =
            base_offset
                .checked_add(length_bytes)
                .ok_or(PartitionError::SliceOutOfBounds {
                    offset: base_offset,
                    end: u64::MAX,
                    device_size: parent.size_bytes(),
                })?;
        if end > parent.size_bytes() {
            return Err(PartitionError::SliceOutOfBounds {
                offset: base_offset,
                end,
                device_size: parent.size_bytes(),
            });
        }

        let slice_id = format!(
            "{}@[{base_offset}..{end}):{}",
            parent.device_id(),
            label.into()
        );
        Ok(Self {
            parent,
            base_offset,
            length_bytes,
            slice_id,
        })
    }

    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }
}

impl BlockDevice for PartitionSliceDevice<'_> {
    fn size_bytes(&self) -> u64 {
        self.length_bytes
    }

    fn sector_size(&self) -> u32 {
        self.parent.sector_size()
    }

    fn device_id(&self) -> &str {
        &self.slice_id
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        if offset >= self.length_bytes {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let available = (self.length_bytes - offset).min(buf.len() as u64) as usize;
        let phys_offset = self.base_offset.saturating_add(offset);
        let status = self.parent.read_at(phys_offset, &mut buf[..available])?;

        match status {
            ReadStatus::Full => {
                if available == buf.len() {
                    Ok(ReadStatus::Full)
                } else {
                    Ok(ReadStatus::Partial {
                        bytes_read: available,
                    })
                }
            }
            ReadStatus::Partial { bytes_read } => Ok(ReadStatus::Partial { bytes_read }),
            ReadStatus::Eof => Ok(ReadStatus::Eof),
            ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            } => {
                let shifted = bad_ranges
                    .into_iter()
                    .map(|r| ByteRange::new(r.offset.saturating_sub(self.base_offset), r.len))
                    .collect();
                Ok(ReadStatus::BadSector {
                    readable_bytes,
                    bad_ranges: shifted,
                })
            }
        }
    }
}
