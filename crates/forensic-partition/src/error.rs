use forensic_core::ForensicError;
use thiserror::Error;

pub type PartitionResult<T> = Result<T, PartitionError>;

#[derive(Debug, Error)]
pub enum PartitionError {
    #[error("storage read error: {0}")]
    Core(#[from] ForensicError),

    #[error("device logical sector size ({sector_size}) is invalid; expected >= 512 power of two")]
    InvalidSectorSize { sector_size: u32 },

    #[error("MBR signature 0x55AA not found at LBA 0 (found 0x{found:04X})")]
    MissingMbrSignature { found: u16 },

    #[error("both primary and backup GPT headers are missing or invalid: {reason}")]
    InvalidGpt { reason: String },

    #[error("partition slice [{offset}, {end}) exceeds parent device size {device_size}")]
    SliceOutOfBounds {
        offset: u64,
        end: u64,
        device_size: u64,
    },
}
