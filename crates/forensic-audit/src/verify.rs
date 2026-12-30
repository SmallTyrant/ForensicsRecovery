use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::chain::{AuditEvent, SessionStartPayload, ACTION_SESSION_START, GENESIS_PREV_HASH};
use crate::error::{AuditError, AuditResult};
use crate::manifest::{normalize_json_str, CaseManifest};
use crate::signing::verify_manifest_signature;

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
