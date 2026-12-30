use thiserror::Error;

pub type CoreResult<T> = Result<T, ForensicError>;

#[derive(Debug, Error)]
pub enum ForensicError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("write protection violation: {reason}")]
    WriteProtectionViolation { reason: String },

    #[error("invalid offset or alignment: offset={offset}, len={len}, reason={reason}")]
    InvalidRange {
        offset: u64,
        len: u64,
        reason: String,
    },

    #[error("unsupported or unrecognized file system: {reason}")]
    UnsupportedFileSystem { reason: String },

    #[error("corrupted file system metadata: {reason}")]
    CorruptedMetadata { reason: String },

    #[error("invalid parameter: {reason}")]
    InvalidParameter { reason: String },
}
