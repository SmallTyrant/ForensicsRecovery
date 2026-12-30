#![forbid(unsafe_code)]

use forensic_audit::AuditError;
use forensic_core::ForensicError;
use thiserror::Error;

pub type IoResult<T> = Result<T, IoError>;

#[derive(Debug, Error)]
pub enum IoError {
    #[error("core storage error: {0}")]
    Core(#[from] ForensicError),

    #[error("audit log error: {0}")]
    Audit(#[from] AuditError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid aligned buffer size ({requested} bytes): {reason}")]
    InvalidBufferSize { requested: usize, reason: String },

    #[error(
        "write-protection / output safety violation (source='{source_desc}', output='{output_desc}'): {reason}"
    )]
    OutputSafetyViolation {
        source_desc: String,
        output_desc: String,
        reason: String,
    },

    #[error("invalid mapfile state or range: {reason}")]
    InvalidMapfile { reason: String },

    #[error("invalid split image configuration ({split_bytes} bytes): {reason}")]
    InvalidSplitSize { split_bytes: u64, reason: String },

    #[error(
        "target device fingerprint mismatch for '{device_id}': expected confirm token '{expected_token}', actual '{actual_token}'"
    )]
    TargetFingerprintMismatch {
        device_id: String,
        expected_token: String,
        actual_token: String,
    },

    #[error(
        "insufficient target disk capacity: source requires {source_bytes} bytes, target has {target_bytes} bytes"
    )]
    InsufficientTargetCapacity {
        source_bytes: u64,
        target_bytes: u64,
    },

    #[error(
        "read-back hash verification failed: expected sha256={expected_sha256}, observed sha256={actual_sha256}"
    )]
    ReadBackVerificationFailed {
        expected_sha256: String,
        actual_sha256: String,
    },

    #[error("raw device error on '{device}': {reason}")]
    RawDevice {
        device: String,
        reason: String,
        remediation: Option<String>,
    },
}
