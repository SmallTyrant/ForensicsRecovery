use forensic_core::ForensicError;
use forensic_io::IoError;
use thiserror::Error;

pub type FsResult<T> = Result<T, FsError>;

#[derive(Debug, Error)]
pub enum FsError {
    #[error("core storage error: {0}")]
    Core(#[from] ForensicError),

    #[error("I/O engine error: {0}")]
    IoEngine(#[from] IoError),

    #[error("host file I/O error: {0}")]
    HostIo(#[from] std::io::Error),
}
