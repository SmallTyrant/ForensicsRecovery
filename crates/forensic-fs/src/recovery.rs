use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use forensic_core::{
    build_safe_recovery_path, evaluate_recovery_status, ArtifactRecord, ArtifactRecordInit,
    BlockDevice, FileReadOutcome, FileSystemAdapter, PhysicalExtent, RecoveryStatus, ScannedEntry,
    StatusEvaluationInput, StructuralCheckState,
};
use forensic_io::Mapfile;

use crate::common::{
    stream_entry_with_mapfile, HashingWriter, ATTR_ERROR_CODE, ATTR_FORENSIC_NOTES,
    ATTR_UNRECOVERABLE_RUN,
};
use crate::error::FsResult;

/// Optional callback signature for format-specific internal structural verification (`VerifiedFull` vs `CompleteUnverified`).
pub type StructuralVerifierFn = dyn Fn(&ScannedEntry, &[u8]) -> StructuralCheckState + Send + Sync;

/// Mapfile-integrated forensic file recovery engine that enforces the strict 7-state [`RecoveryStatus`]
/// precedence order (`AGENTS.md` Section 4), streams SHA-256 without loading huge files into RAM,
/// and enforces path-traversal-proof local extraction (`AGENTS.md` Section 5).
pub struct MapfileRecoveryReader<'a> {
    device: &'a dyn BlockDevice,
    adapter: &'a dyn FileSystemAdapter,
    mapfile: Option<&'a Mapfile>,
    partition_base_offset: u64,
}

impl<'a> MapfileRecoveryReader<'a> {
    pub fn new(
        device: &'a dyn BlockDevice,
        adapter: &'a dyn FileSystemAdapter,
        mapfile: Option<&'a Mapfile>,
        partition_base_offset: u64,
    ) -> Self {
        Self {
            device,
            adapter,
            mapfile,
            partition_base_offset,
        }
    }

    fn classify_outcome(
        entry: &ScannedEntry,
        outcome: &FileReadOutcome,
        structural_check: StructuralCheckState,
    ) -> RecoveryStatus {
        let mut fatal_error: Option<String> = None;

        if entry
            .extra_attributes
            .get(ATTR_UNRECOVERABLE_RUN)
            .is_some_and(|v| v == "true")
        {
            let reason = entry
                .extra_attributes
                .get(ATTR_FORENSIC_NOTES)
                .cloned()
                .unwrap_or_else(|| {
                    String::from("data run lost or ambiguous; cannot extract valid bytes")
                });
            fatal_error = Some(reason);
        } else if entry.size_bytes > 0
            && outcome.readable_bytes == 0
            && !outcome.bad_ranges.is_empty()
        {
            // Entire file extent is unreadable bad sectors (0 readable bytes -> Rank 1 `Failed` per AGENTS.md 4.1,
            // never misclassified as `ZeroedOrTrimmed` despite 0x00 bad-sector padding!).
            fatal_error = Some(String::from(
                "entire file extent consists of unreadable bad sectors (0 readable bytes)",
            ));
        } else if entry.size_bytes > 0 && outcome.recovered_bytes == 0 {
            fatal_error = Some(String::from(
                "zero bytes recovered from non-empty file allocation",
            ));
        }

        evaluate_recovery_status(&StatusEvaluationInput {
            fatal_error,
            expected_bytes: entry.size_bytes,
            recovered_bytes: outcome.recovered_bytes,
            readable_bytes: outcome.readable_bytes,
            bad_ranges: outcome.bad_ranges.clone(),
            all_bytes_zero: outcome.all_bytes_zero,
            carve_conflict_reason: None,
            structural_check,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_record(
        &self,
        artifact_id: &str,
        entry: &ScannedEntry,
        outcome: FileReadOutcome,
        status: RecoveryStatus,
        recovered_local_path: Option<String>,
        sha256_recovered: Option<String>,
        structural_check: StructuralCheckState,
    ) -> ArtifactRecord {
        let shifted_extents: Vec<PhysicalExtent> = entry
            .physical_extents
            .iter()
            .map(|e| {
                PhysicalExtent::new(
                    self.partition_base_offset.saturating_add(e.physical_offset),
                    e.length_bytes,
                )
            })
            .collect();

        let notes = entry.extra_attributes.get(ATTR_FORENSIC_NOTES).cloned();
        let error_code = entry
            .extra_attributes
            .get(ATTR_ERROR_CODE)
            .cloned()
            .or_else(|| match &status {
                RecoveryStatus::Failed { .. } => Some(String::from("E_RECOVERY_FAILED")),
                RecoveryStatus::PartialBadSector { .. } => {
                    Some(String::from("E_BAD_SECTOR_OVERLAP"))
                }
                RecoveryStatus::PartialTruncated { .. } => {
                    Some(String::from("E_TRUNCATED_DATA_RUN"))
                }
                _ => None,
            });

        ArtifactRecord::new(ArtifactRecordInit {
            artifact_id: String::from(artifact_id),
            status,
            readable_bytes: outcome.readable_bytes,
            discovery_method: entry.discovery_method.clone(),
            original_path: entry.original_path.clone(),
            recovered_local_path,
            file_name: entry.file_name.clone(),
            size_bytes: entry.size_bytes,
            recovered_bytes: outcome.recovered_bytes,
            physical_extents: shifted_extents,
            timestamps_utc: entry.timestamps_utc.clone(),
            bad_sector_count: outcome.bad_sector_count,
            bad_substituted_bytes: outcome.bad_substituted_bytes,
            sha256_recovered,
            structural_check,
            notes,
            error_code,
            extra_metadata: entry.extra_attributes.clone(),
        })
    }

    /// Streams `entry` into an arbitrary `writer`, querying `Mapfile::query_bad_ranges()` first,
    /// computing streaming SHA-256 on the fly, and returning the classified [`ArtifactRecord`].
    pub fn recover_entry_to_writer<W: Write>(
        &self,
        artifact_id: &str,
        entry: &ScannedEntry,
        writer: W,
        structural_check: StructuralCheckState,
    ) -> FsResult<(ArtifactRecord, W)> {
        let mut hashing_writer = HashingWriter::new(writer);

        let unrecoverable = entry
            .extra_attributes
            .get(ATTR_UNRECOVERABLE_RUN)
            .is_some_and(|v| v == "true");

        let outcome = if unrecoverable {
            FileReadOutcome {
                recovered_bytes: 0,
                readable_bytes: 0,
                bad_sector_count: 0,
                bad_substituted_bytes: 0,
                bad_ranges: Vec::new(),
                all_bytes_zero: false,
            }
        } else if let Some(mf) = self.mapfile {
            stream_entry_with_mapfile(
                self.device,
                entry,
                Some((mf, self.partition_base_offset)),
                &mut hashing_writer,
            )?
        } else {
            self.adapter
                .read_file(self.device, entry, &mut hashing_writer)?
        };

        let (inner_writer, digest_hex, bytes_written) = hashing_writer.finalize()?;
        let status = Self::classify_outcome(entry, &outcome, structural_check.clone());

        let sha256_recovered = if matches!(status, RecoveryStatus::Failed { .. })
            && bytes_written == 0
            && entry.size_bytes > 0
        {
            None
        } else {
            Some(digest_hex)
        };

        let record = self.build_record(
            artifact_id,
            entry,
            outcome,
            status,
            None,
            sha256_recovered,
            structural_check,
        );
        Ok((record, inner_writer))
    }

    /// Recovers `entry` to `<output_dir>/files/<artifact_id>__<sanitized_name>` using path-traversal-proof
    /// sanitization, streaming SHA-256, `Mapfile` bad-range consultation, and strict `RecoveryStatus` ranking.
    pub fn recover_entry_to_dir(
        &self,
        artifact_id: &str,
        entry: &ScannedEntry,
        output_dir: &Path,
        structural_check: StructuralCheckState,
    ) -> FsResult<ArtifactRecord> {
        let safe_dest = build_safe_recovery_path(output_dir, artifact_id, &entry.file_name);
        if let Some(parent) = safe_dest.parent() {
            fs::create_dir_all(parent)?;
        }

        let unrecoverable = entry
            .extra_attributes
            .get(ATTR_UNRECOVERABLE_RUN)
            .is_some_and(|v| v == "true");

        if unrecoverable {
            let outcome = FileReadOutcome {
                recovered_bytes: 0,
                readable_bytes: 0,
                bad_sector_count: 0,
                bad_substituted_bytes: 0,
                bad_ranges: Vec::new(),
                all_bytes_zero: false,
            };
            let status = Self::classify_outcome(entry, &outcome, structural_check.clone());
            return Ok(self.build_record(
                artifact_id,
                entry,
                outcome,
                status,
                None,
                None,
                structural_check,
            ));
        }

        let file = File::create(&safe_dest)?;
        let buf_writer = BufWriter::with_capacity(64 * 1024, file);
        let (mut record, mut inner_buf) =
            self.recover_entry_to_writer(artifact_id, entry, buf_writer, structural_check)?;
        inner_buf.flush()?;
        drop(inner_buf);

        record.recovered_local_path = Some(safe_dest.display().to_string());
        Ok(record)
    }
}
