use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::device::PhysicalExtent;
use crate::fs::TimestampEntry;
use crate::status::{
    compute_coverage_bps, format_coverage_percent, RecoveryStatus, StructuralCheckState,
};

/// Canonical forensic file/artifact record shared across CSV, JSONL, and SQLite exports (`AGENTS.md` Section 5).
///
/// `HashMap` and raw floating-point numbers (`f64` / `f32`) are strictly excluded to guarantee
/// deterministic serialization and reproducible cryptographic hashing across platforms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Sequential or deterministic identifier (e.g., `"ART-000001"`).
    pub artifact_id: String,
    /// Seven-state recovery judgment.
    pub status: RecoveryStatus,
    /// Integer coverage ratio in basis points (`0..=10000`, `10000` = `100.00%`).
    pub coverage_bps: u16,
    /// Human-readable percentage string derived deterministically from `coverage_bps` (e.g., `"100.00%"`).
    pub coverage_percent: String,
    /// Discovery source (e.g., `"FAT32_Deleted"`, `"exFAT_Deleted"`, `"NTFS_MFT_Deleted"`, `"Carving_JPEG"`).
    pub discovery_method: String,
    /// Original path from on-disk metadata as-is, or `"[Unallocated]"` for carved artifacts.
    pub original_path: String,
    /// Safe sanitized local path where recovered bytes were stored, if written.
    pub recovered_local_path: Option<String>,
    /// Original file name recorded in metadata (or generated carving file name).
    pub file_name: String,
    /// Expected logical file size in bytes.
    pub size_bytes: u64,
    /// Total bytes written to the recovered output file.
    pub recovered_bytes: u64,
    /// Physical extents on the source device/image.
    pub physical_extents: Vec<PhysicalExtent>,
    /// Deterministic sorted map of timestamp labels (`"created"`, `"modified"`, `"accessed"`, etc.)
    /// with explicit `utc` vs `local_unqualified` qualification.
    pub timestamps_utc: BTreeMap<String, TimestampEntry>,
    /// Number of bad sectors overlapping this artifact's physical extents.
    pub bad_sector_count: u64,
    /// Total `0x00` bytes substituted due to bad sectors.
    pub bad_substituted_bytes: u64,
    /// Lowercase hex SHA-256 of the recovered output bytes, if extracted.
    pub sha256_recovered: Option<String>,
    /// Format structural verification outcome.
    pub structural_check: StructuralCheckState,
    /// Optional forensic examiner / pipeline note.
    pub notes: Option<String>,
    /// Optional machine-readable error code when recovery is degraded or failed.
    pub error_code: Option<String>,
    /// Deterministic sorted map of extra format-specific metadata attributes.
    pub extra_metadata: BTreeMap<String, String>,
}

/// Parameters for constructing an [`ArtifactRecord`] with consistent `coverage_bps` and `coverage_percent`.
#[derive(Debug, Clone)]
pub struct ArtifactRecordInit {
    pub artifact_id: String,
    pub status: RecoveryStatus,
    pub readable_bytes: u64,
    pub discovery_method: String,
    pub original_path: String,
    pub recovered_local_path: Option<String>,
    pub file_name: String,
    pub size_bytes: u64,
    pub recovered_bytes: u64,
    pub physical_extents: Vec<PhysicalExtent>,
    pub timestamps_utc: BTreeMap<String, TimestampEntry>,
    pub bad_sector_count: u64,
    pub bad_substituted_bytes: u64,
    pub sha256_recovered: Option<String>,
    pub structural_check: StructuralCheckState,
    pub notes: Option<String>,
    pub error_code: Option<String>,
    pub extra_metadata: BTreeMap<String, String>,
}

impl ArtifactRecord {
    pub fn new(init: ArtifactRecordInit) -> Self {
        let coverage_bps = compute_coverage_bps(init.readable_bytes, init.size_bytes, &init.status);
        let coverage_percent = format_coverage_percent(coverage_bps);
        Self {
            artifact_id: init.artifact_id,
            status: init.status,
            coverage_bps,
            coverage_percent,
            discovery_method: init.discovery_method,
            original_path: init.original_path,
            recovered_local_path: init.recovered_local_path,
            file_name: init.file_name,
            size_bytes: init.size_bytes,
            recovered_bytes: init.recovered_bytes,
            physical_extents: init.physical_extents,
            timestamps_utc: init.timestamps_utc,
            bad_sector_count: init.bad_sector_count,
            bad_substituted_bytes: init.bad_substituted_bytes,
            sha256_recovered: init.sha256_recovered,
            structural_check: init.structural_check,
            notes: init.notes,
            error_code: init.error_code,
            extra_metadata: init.extra_metadata,
        }
    }
}
