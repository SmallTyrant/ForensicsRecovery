use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use rayon::prelude::*;

use crate::binary_hash::compute_file_sha256;
use crate::chain::{AuditEvent, SessionStartPayload, ACTION_SESSION_START, GENESIS_PREV_HASH};
use crate::error::{AuditError, AuditResult};
use crate::manifest::{normalize_json_str, CaseManifest};
use crate::signing::verify_manifest_signature;

/// Verifies every physical file sealed inside `manifest.exported_artifact_hashes` relative to `base_dir`
/// in parallel across CPU cores (preserving deterministic `BTreeMap` error reporting order).
///
/// Detects:
/// 1. Any 1-byte post-session modification to a recovered file (`files/*`), acquired image (`.dd`/`.001`),
///    mapfile, summary report, HTML certificate, or exported CSV/JSONL/SQLite catalog.
/// 2. Deletion of any mandatory sealed artifact file under `base_dir`.
pub fn verify_exported_files_on_disk(
    base_dir: &Path,
    manifest: &CaseManifest,
) -> AuditResult<usize> {
    let items: Vec<(&String, &String)> = manifest
        .exported_artifact_hashes
        .iter()
        .filter(|(rel_key, _)| !rel_key.starts_with("target_readback_"))
        .collect();

    let outcomes: Vec<AuditResult<usize>> = items
        .par_iter()
        .map(|(rel_key, expected_sha256)| {
            let direct_candidate = base_dir.join(rel_key);
            let resolved_path = if direct_candidate.is_file() {
                Some(direct_candidate)
            } else if let Some(export_name) = rel_key.strip_prefix("exports/") {
                let flat_candidate = base_dir.join(export_name);
                if flat_candidate.is_file() {
                    Some(flat_candidate)
                } else {
                    None
                }
            } else if Path::new(rel_key).is_absolute() && Path::new(rel_key).is_file() {
                Some(Path::new(rel_key).to_path_buf())
            } else {
                None
            };

            match resolved_path {
                Some(path) => {
                    let actual_sha256 = compute_file_sha256(&path)?;
                    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
                        return Err(AuditError::ManifestSealMismatch {
                            reason: format!(
                                "on-disk SHA-256 mismatch for '{}': manifest sealed {}, actual file has {}",
                                rel_key, expected_sha256, actual_sha256
                            ),
                        });
                    }
                    Ok(1)
                }
                None => {
                    // External `--export-*` paths may live outside `base_dir`, whereas all primary artifacts
                    // (`files/*`, image segments, `.mapfile.json`, `.sha256`, `recovery_summary.txt`, `evidence_certificate.html`)
                    // reside inside `base_dir` and must not be missing.
                    if !rel_key.starts_with("exports/") {
                        return Err(AuditError::ManifestSealMismatch {
                            reason: format!(
                                "sealed artifact '{}' is missing from '{}'",
                                rel_key,
                                base_dir.display()
                            ),
                        });
                    }
                    Ok(0)
                }
            }
        })
        .collect();

    let mut verified_count = 0usize;
    for res in outcomes {
        verified_count += res?;
    }
    Ok(verified_count)
}

/// Summary produced when an audit JSONL chain and its [`CaseManifest`] pass full cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub verified_events: u64,
    pub last_seq: u64,
    pub last_event_hash: String,
    pub signature_verified: bool,
}

/// Verifies an append-only JSONL hash-chain file against a sealed [`CaseManifest`].
///
/// Checks performed:
/// 1. Legal disclaimer & optional Ed25519 manifest signature integrity.
/// 2. Chain linkage (`GENESIS_PREV_HASH` -> `prev_event_hash == prior.event_hash`).
/// 3. 1-byte tampering anywhere on any JSONL line (strict schema + canonical JSON line check + SHA-256 preimage verification).
/// 4. Middle-line deletion or reordering (`seq` contiguous `1..=N` + `prev_event_hash` chain check).
/// 5. Tail truncation (last N lines deleted from `.jsonl`, caught by comparing `observed_total`, `last_seq`, and `last_event_hash` against `manifest`).
pub fn verify_chain_with_manifest(
    jsonl_path: &Path,
    manifest: &CaseManifest,
) -> AuditResult<ChainVerificationReport> {
    let file = File::open(jsonl_path)?;
    let reader = BufReader::new(file);
    verify_chain_reader_with_manifest(reader, manifest)
}

/// Verifies an in-memory JSONL string against a sealed [`CaseManifest`].
pub fn verify_chain_str_with_manifest(
    jsonl_content: &str,
    manifest: &CaseManifest,
) -> AuditResult<ChainVerificationReport> {
    verify_chain_reader_with_manifest(jsonl_content.as_bytes(), manifest)
}

/// Streaming [`BufRead`] implementation of [`verify_chain_with_manifest`].
pub fn verify_chain_reader_with_manifest<R: BufRead>(
    reader: R,
    manifest: &CaseManifest,
) -> AuditResult<ChainVerificationReport> {
    manifest.validate_legal_disclaimer()?;

    let signature_verified = if manifest.signature.is_some() {
        verify_manifest_signature(manifest, None)?;
        true
    } else {
        false
    };

    if manifest.total_events == 0 || manifest.last_seq == 0 {
        return Err(AuditError::ManifestSealMismatch {
            reason: String::from("manifest must seal at least 1 event (SESSION_START)"),
        });
    }
    if manifest.total_events != manifest.last_seq {
        return Err(AuditError::ManifestSealMismatch {
            reason: format!(
                "manifest total_events ({}) disagrees with last_seq ({})",
                manifest.total_events, manifest.last_seq
            ),
        });
    }

    let mut expected_prev_hash = String::from(GENESIS_PREV_HASH);
    let mut observed_total: u64 = 0;
    let mut observed_last_seq: u64 = 0;

    for (idx, line_result) in reader.lines().enumerate() {
        let line_number = (idx as u64).saturating_add(1);
        let raw_line = line_result?;
        let trimmed_line = raw_line.trim_end_matches('\r');

        if trimmed_line.is_empty() {
            return Err(AuditError::MalformedEventLine {
                line_number,
                reason: String::from("empty line inside JSONL audit log"),
            });
        }

        let event: AuditEvent =
            serde_json::from_str(trimmed_line).map_err(|err| AuditError::MalformedEventLine {
                line_number,
                reason: err.to_string(),
            })?;

        // Detect any raw 1-byte whitespace or formatting mutation on the line.
        let canonical_line = serde_json::to_string(&event)?;
        if trimmed_line != canonical_line {
            return Err(AuditError::RawLineTampered { line_number });
        }

        // Verify payload_canonical_json itself is valid canonical JSON without floating-point numbers.
        let normalized_payload =
            normalize_json_str(&event.payload_canonical_json).map_err(|err| {
                AuditError::MalformedEventLine {
                    line_number,
                    reason: format!("invalid payload_canonical_json: {err}"),
                }
            })?;
        if normalized_payload != event.payload_canonical_json {
            return Err(AuditError::RawLineTampered { line_number });
        }

        // Check ③: Contiguous sequence number (detects middle-line deletion immediately).
        let expected_seq = observed_total.saturating_add(1);
        if event.seq != expected_seq {
            return Err(AuditError::SequenceMismatch {
                line_number,
                expected_seq,
                actual_seq: event.seq,
            });
        }

        // Check ①: Hash chain linkage.
        if event.prev_event_hash != expected_prev_hash {
            return Err(AuditError::PrevHashMismatch {
                seq: event.seq,
                expected_prev: expected_prev_hash,
                actual_prev: event.prev_event_hash,
            });
        }

        // Check ②: Recompute SHA-256 event_hash to detect any 1-byte value/hash modification.
        let recomputed_hash = AuditEvent::compute_hash(
            event.seq,
            &event.timestamp_utc,
            &event.operator,
            &event.action,
            &event.payload_canonical_json,
            &event.prev_event_hash,
        )?;
        if recomputed_hash != event.event_hash {
            return Err(AuditError::EventHashMismatch {
                seq: event.seq,
                expected_hash: recomputed_hash,
                actual_hash: event.event_hash,
            });
        }

        // Anchor SESSION_START tool_version & binary_sha256 against CaseManifest.
        if event.seq == 1 {
            if event.action != ACTION_SESSION_START {
                return Err(AuditError::InvalidSessionStart {
                    reason: format!(
                        "first event must have action {ACTION_SESSION_START}, got {}",
                        event.action
                    ),
                });
            }
            let start_info: SessionStartPayload =
                serde_json::from_str(&event.payload_canonical_json).map_err(|err| {
                    AuditError::InvalidSessionStart {
                        reason: format!("malformed SESSION_START payload: {err}"),
                    }
                })?;
            if start_info.tool_version != manifest.environment.tool_version
                || start_info.binary_sha256 != manifest.environment.binary_sha256
                || start_info.git_commit_hash != manifest.environment.git_commit_hash
            {
                return Err(AuditError::InvalidSessionStart {
                    reason: String::from(
                        "SESSION_START tool_version/git_commit_hash/binary_sha256 does not match CaseManifest",
                    ),
                });
            }
        }

        observed_total = expected_seq;
        observed_last_seq = event.seq;
        expected_prev_hash = event.event_hash;
    }

    // Check ④: Tail truncation detection (last N lines deleted from `.jsonl`).
    if observed_total < manifest.total_events || observed_last_seq < manifest.last_seq {
        return Err(AuditError::TailTruncationDetected {
            manifest_last_seq: manifest.last_seq,
            observed_last_seq,
            manifest_total: manifest.total_events,
            observed_total,
        });
    }

    // Also catch unsealed extra trailing lines or final hash mismatch.
    if observed_total != manifest.total_events
        || observed_last_seq != manifest.last_seq
        || expected_prev_hash != manifest.last_event_hash
    {
        return Err(AuditError::ManifestSealMismatch {
            reason: format!(
                "observed (total={}, last_seq={}, last_hash={}) != manifest (total={}, last_seq={}, last_hash={})",
                observed_total,
                observed_last_seq,
                expected_prev_hash,
                manifest.total_events,
                manifest.last_seq,
                manifest.last_event_hash
            ),
        });
    }

    Ok(ChainVerificationReport {
        verified_events: observed_total,
        last_seq: observed_last_seq,
        last_event_hash: expected_prev_hash,
        signature_verified,
    })
}
