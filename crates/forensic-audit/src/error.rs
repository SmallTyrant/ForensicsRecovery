use thiserror::Error;

pub type AuditResult<T> = Result<T, AuditError>;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("non-deterministic floating-point value forbidden in canonical JSON payload")]
    FloatingPointForbidden,

    #[error("audit log destination already exists and is non-empty for a new session: {path}")]
    LogAlreadyExists { path: String },

    #[error("malformed JSONL audit event at line {line_number}: {reason}")]
    MalformedEventLine { line_number: u64, reason: String },

    #[error("non-canonical raw JSONL line tampering detected at line {line_number}")]
    RawLineTampered { line_number: u64 },

    #[error("sequence gap or deletion detected at line {line_number}: expected seq {expected_seq}, got {actual_seq}")]
    SequenceMismatch {
        line_number: u64,
        expected_seq: u64,
        actual_seq: u64,
    },

    #[error("hash chain link broken at seq {seq}: expected prev_event_hash {expected_prev}, got {actual_prev}")]
    PrevHashMismatch {
        seq: u64,
        expected_prev: String,
        actual_prev: String,
    },

    #[error(
        "event hash tampering detected at seq {seq}: expected {expected_hash}, got {actual_hash}"
    )]
    EventHashMismatch {
        seq: u64,
        expected_hash: String,
        actual_hash: String,
    },

    #[error("invalid initial SESSION_START event: {reason}")]
    InvalidSessionStart { reason: String },

    #[error("tail truncation detected: manifest expects last_seq={manifest_last_seq} (total={manifest_total}), observed last_seq={observed_last_seq} (total={observed_total})")]
    TailTruncationDetected {
        manifest_last_seq: u64,
        observed_last_seq: u64,
        manifest_total: u64,
        observed_total: u64,
    },

    #[error("manifest seal mismatch: {reason}")]
    ManifestSealMismatch { reason: String },

    #[error("missing or tampered legal disclaimer in manifest")]
    InvalidLegalDisclaimer,

    #[error("CSPRNG failure while generating Ed25519 keypair: {reason}")]
    RngFailure { reason: String },

    #[error("manifest is not signed")]
    MissingSignature,

    #[error("invalid Ed25519 key or signature format: {reason}")]
    InvalidCryptoFormat { reason: String },

    #[error("Ed25519 signature verification failed: {reason}")]
    SignatureVerificationFailed { reason: String },

    #[error("RFC 3161 trusted timestamp verification failed: {reason}")]
    Rfc3161VerificationFailed { reason: String },
}
