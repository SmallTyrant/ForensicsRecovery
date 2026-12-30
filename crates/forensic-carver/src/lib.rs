#![forbid(unsafe_code)]

//! Phase 4: Two-Stage Parallel & Streaming Forensic File Carver (`rayon` + `aho-corasick`/`memchr`),
//! featuring EXIF-thumbnail-safe JPEG marker parsing, PNG chunk CRC32 + `IEND` verification,
//! ZIP/DOCX/XLSX Local Header + EOCD + CRC32 verification, PDF `%PDF-`..`%%EOF` verification,
//! MP4 `ftyp` + top-level atom chain verification, bounded `max_carve_size`, and `Mapfile` integration.

pub mod crc32;
pub mod engine;
pub mod error;
pub mod stage1;
pub mod validators;

pub use crc32::Crc32Hasher;
pub use engine::{carve_device_to_dir, CarveSessionReport, CarverConfig, MaxCarveSizes};
pub use error::{CarverError, CarverResult};
pub use forensic_core::{BlockDevice, ForensicError, RecoveryStatus};
pub use stage1::{
    compute_scan_windows, scan_headers_parallel, CarveScope, HeaderCandidate, SignatureFamily,
    DEFAULT_STAGE1_CHUNK_SIZE, STAGE1_OVERLAP_BYTES,
};
pub use validators::{validate_candidate_stream, CarvedFileType, ValidationOutcome};
