use forensic_core::ForensicError;
use forensic_io::IoError;
use thiserror::Error;

pub type CarverResult<T> = Result<T, CarverError>;

#[derive(Debug, Error)]
pub enum CarverError {
    #[error("core storage error: {0}")]
    Core(#[from] ForensicError),

    #[error("I/O engine error: {0}")]
    IoEngine(#[from] IoError),

    #[error("host file I/O error: {0}")]
    HostIo(#[from] std::io::Error),

    #[error("signature matcher build error: {0}")]
    PatternBuild(String),
}
