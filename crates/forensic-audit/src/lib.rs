#![forbid(unsafe_code)]

//! Cryptographic audit logging, compile-time Git provenance, self-binary SHA-256 caching,
//! `CaseManifest` tail-truncation sealing, and Ed25519 signing/verification.

pub mod binary_hash;
pub mod chain;
pub mod error;
pub mod manifest;
pub mod rfc3161;
pub mod signing;
pub mod verify;

pub use binary_hash::{compute_file_sha256, current_binary_sha256};
pub use chain::{
    AuditEvent, AuditLogger, AuditSessionConfig, SessionStartPayload, ACTION_SESSION_END,
    ACTION_SESSION_START, GENESIS_PREV_HASH,
};
pub use error::{AuditError, AuditResult};
pub use manifest::{
    normalize_json_str, to_canonical_json, CaseInfo, CaseManifest, ManifestSignature,
    ToolEnvironment, LEGAL_DISCLAIMER,
};
pub use rfc3161::{
    build_rfc3161_sha256_query_der, verify_rfc3161_tsr, write_rfc3161_query_for_file,
    Rfc3161VerificationSummary,
};
pub use signing::{
    canonical_manifest_signing_bytes, sign_manifest, verify_manifest_signature, Ed25519KeyPair,
    SIGNATURE_ALGORITHM_ED25519,
};
pub use verify::{
    verify_chain_reader_with_manifest, verify_chain_str_with_manifest, verify_chain_with_manifest,
    verify_exported_files_on_disk, ChainVerificationReport,
};

/// Compile-time Git commit hash injected by `build.rs` (falls back to `"nogit"`).
pub const GIT_COMMIT_HASH: &str = env!("GIT_COMMIT_HASH");

/// Crate semantic version from Cargo metadata.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Combined version string (`"<version>+<git_commit_hash>"`).
pub fn full_tool_version() -> String {
    format!("{TOOL_VERSION}+{GIT_COMMIT_HASH}")
}

/// Formats a Unix epoch second count as an ISO-8601 UTC timestamp (`"YYYY-MM-DDTHH:MM:SSZ"`).
pub fn format_unix_secs_utc_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the current system wall-clock time formatted as ISO-8601 UTC (`"YYYY-MM-DDTHH:MM:SSZ"`).
pub fn current_utc_iso8601() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc_iso8601(secs)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    use serde::Serialize;
    use tempfile::TempDir;

    use super::*;

    #[derive(Serialize)]
    struct SampleActionPayload {
        artifact_id: String,
        recovered_bytes: u64,
        status: String,
    }

    fn create_sample_chain_and_manifest(dir: &TempDir) -> AuditResult<(PathBuf, CaseManifest)> {
        let log_path = dir.path().join("audit.jsonl");
        let bin_hash = current_binary_sha256()?;

        let mut logger = AuditLogger::start_session(
            &log_path,
            AuditSessionConfig {
                case_id: String::from("CASE-2026-001"),
                evidence_id: String::from("EVID-DISK-01"),
                operator: String::from("examiner_kim"),
                tool_name: String::from("forensic-cli"),
                binary_sha256: bin_hash,
                cli_args: vec![
                    String::from("forensic-cli"),
                    String::from("recover"),
                    String::from("--input"),
                    String::from("evidence.dd"),
                ],
                start_timestamp_utc: String::from("2026-12-30T00:00:00Z"),
            },
        )?;

        logger.append_event(
            "2026-12-30T00:00:01Z",
            "ARTIFACT_RECOVERED",
            &SampleActionPayload {
                artifact_id: String::from("ART-000001"),
                recovered_bytes: 4096,
                status: String::from("VerifiedFull"),
            },
        )?;

        logger.append_event(
            "2026-12-30T00:00:02Z",
            "ARTIFACT_RECOVERED",
            &SampleActionPayload {
                artifact_id: String::from("ART-000002"),
                recovered_bytes: 8192,
                status: String::from("PartialBadSector"),
            },
        )?;

        let mut end_summary = BTreeMap::new();
        end_summary.insert(String::from("recovered_files"), 2u64);
        logger.append_event("2026-12-30T00:00:03Z", ACTION_SESSION_END, &end_summary)?;

        let mut exported_hashes = BTreeMap::new();
        exported_hashes.insert(String::from("files/ART-000001__doc.pdf"), "11".repeat(32));
        exported_hashes.insert(String::from("files/ART-000002__img.jpg"), "22".repeat(32));

        let manifest = logger.build_manifest(
            "2026-12-30T00:00:04Z",
            Some(String::from("Phase 1 test run")),
            exported_hashes,
        )?;

        Ok((log_path, manifest))
    }

    #[test]
    fn build_rs_git_hash_and_startup_binary_sha256_are_valid() -> AuditResult<()> {
        assert!(!GIT_COMMIT_HASH.is_empty());
        assert!(
            GIT_COMMIT_HASH == "nogit" || GIT_COMMIT_HASH.chars().all(|c| c.is_ascii_hexdigit())
        );

        let first = current_binary_sha256()?;
        let second = current_binary_sha256()?;
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn valid_chain_and_manifest_pass_verification() -> AuditResult<()> {
        let dir = TempDir::new()?;
        let (log_path, manifest) = create_sample_chain_and_manifest(&dir)?;

        assert_eq!(manifest.legal_disclaimer, LEGAL_DISCLAIMER);
        assert_eq!(manifest.total_events, 4);
        assert_eq!(manifest.last_seq, 4);

        // Verify individual JSONL lines do not duplicate tool_version/binary_sha256 after line 1
        let content = fs::read_to_string(&log_path)?;
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("binary_sha256"));
        assert!(!lines[1].contains("binary_sha256"));
        assert!(!lines[2].contains("binary_sha256"));

        let report = verify_chain_with_manifest(&log_path, &manifest)?;
        assert_eq!(report.verified_events, 4);
        assert_eq!(report.last_seq, 4);
        assert_eq!(report.last_event_hash, manifest.last_event_hash);
        assert!(!report.signature_verified);
        Ok(())
    }

    #[test]
    fn single_character_tampering_in_jsonl_fails_verification() -> AuditResult<()> {
        let dir = TempDir::new()?;
        let (log_path, manifest) = create_sample_chain_and_manifest(&dir)?;

        let original = fs::read_to_string(&log_path)?;
        // Mutate exactly 1 character (`ART-000001` -> `ART-000009`) on line 2
        let tampered_payload = original.replacen("ART-000001", "ART-000009", 1);
        assert_ne!(original, tampered_payload);

        let err = verify_chain_str_with_manifest(&tampered_payload, &manifest);
        assert!(
            matches!(err, Err(AuditError::EventHashMismatch { seq: 2, .. })),
            "expected EventHashMismatch at seq 2, got {err:?}"
        );

        // Also mutate 1 hex character in event_hash on line 3
        let mut lines: Vec<String> = original.lines().map(String::from).collect();
        let mut event3: AuditEvent = serde_json::from_str(&lines[2])?;
        let flipped_char = if event3.event_hash.ends_with('a') {
            'b'
        } else {
            'a'
        };
        event3.event_hash.pop();
        event3.event_hash.push(flipped_char);
        lines[2] = serde_json::to_string(&event3)?;
        let tampered_hash_jsonl = lines.join("\n") + "\n";

        let err_hash = verify_chain_str_with_manifest(&tampered_hash_jsonl, &manifest);
        assert!(
            matches!(err_hash, Err(AuditError::EventHashMismatch { seq: 3, .. })),
            "expected EventHashMismatch at seq 3, got {err_hash:?}"
        );
        Ok(())
    }

    #[test]
    fn middle_line_deletion_fails_verification() -> AuditResult<()> {
        let dir = TempDir::new()?;
        let (log_path, manifest) = create_sample_chain_and_manifest(&dir)?;

        let original = fs::read_to_string(&log_path)?;
        let mut lines: Vec<&str> = original.lines().collect();
        assert_eq!(lines.len(), 4);
        // Delete middle line (index 1 -> seq 2)
        lines.remove(1);
        let deleted_middle = lines.join("\n") + "\n";

        let err = verify_chain_str_with_manifest(&deleted_middle, &manifest);
        assert!(
            matches!(
                err,
                Err(AuditError::SequenceMismatch {
                    line_number: 2,
                    expected_seq: 2,
                    actual_seq: 3,
                })
            ),
            "expected SequenceMismatch on middle-line deletion, got {err:?}"
        );

        // Even if an attacker re-numbers seq 3 -> seq 2 after deleting line 2,
        // prev_event_hash linkage check immediately catches the broken hash chain.
        let mut event3_renumbered: AuditEvent = serde_json::from_str(lines[1])?;
        event3_renumbered.seq = 2;
        let renumbered_line2 = serde_json::to_string(&event3_renumbered)?;
        let forged_middle = format!("{}\n{}\n{}\n", lines[0], renumbered_line2, lines[2]);
        let err_chain = verify_chain_str_with_manifest(&forged_middle, &manifest);
        assert!(
            matches!(err_chain, Err(AuditError::PrevHashMismatch { seq: 2, .. })),
            "expected PrevHashMismatch at seq 2, got {err_chain:?}"
        );
        Ok(())
    }

    #[test]
    fn tail_truncation_last_line_deletion_fails_verification() -> AuditResult<()> {
        let dir = TempDir::new()?;
        let (log_path, manifest) = create_sample_chain_and_manifest(&dir)?;

        let original = fs::read_to_string(&log_path)?;
        let mut lines: Vec<&str> = original.lines().collect();
        // Delete the last line (seq 4). Remaining prefix (seq 1..=3) is internally hash-valid,
        // so only CaseManifest seal comparison can detect this tail truncation!
        lines.pop();
        let truncated_jsonl = lines.join("\n") + "\n";

        let err = verify_chain_str_with_manifest(&truncated_jsonl, &manifest);
        assert!(
            matches!(
                err,
                Err(AuditError::TailTruncationDetected {
                    manifest_last_seq: 4,
                    observed_last_seq: 3,
                    manifest_total: 4,
                    observed_total: 3,
                })
            ),
            "expected TailTruncationDetected, got {err:?}"
        );

        // Delete last 2 lines (seq 3 and seq 4) -> still detected as tail truncation.
        lines.pop();
        let truncated_two_jsonl = lines.join("\n") + "\n";
        let err_two = verify_chain_str_with_manifest(&truncated_two_jsonl, &manifest);
        assert!(
            matches!(
                err_two,
                Err(AuditError::TailTruncationDetected {
                    manifest_last_seq: 4,
                    observed_last_seq: 2,
                    manifest_total: 4,
                    observed_total: 2,
                })
            ),
            "expected TailTruncationDetected for 2-line truncation, got {err_two:?}"
        );
        Ok(())
    }

    #[test]
    fn ed25519_manifest_signing_and_verification_detects_tampering() -> AuditResult<()> {
        let dir = TempDir::new()?;
        let (log_path, mut manifest) = create_sample_chain_and_manifest(&dir)?;

        let keypair = Ed25519KeyPair::generate()?;
        let pub_hex = keypair.public_key_hex();
        let sig = sign_manifest(&mut manifest, &keypair)?;
        assert_eq!(sig.algorithm, SIGNATURE_ALGORITHM_ED25519);

        // Valid signed manifest passes both standalone signature check and full chain check.
        verify_manifest_signature(&manifest, Some(&pub_hex))?;
        let report = verify_chain_with_manifest(&log_path, &manifest)?;
        assert!(report.signature_verified);

        // Tampering with manifest (e.g. trying to downgrade last_seq after tail truncation) breaks Ed25519 verification.
        let mut tampered_manifest = manifest.clone();
        tampered_manifest.last_seq = 3;
        tampered_manifest.total_events = 3;
        let sig_err = verify_manifest_signature(&tampered_manifest, Some(&pub_hex));
        assert!(matches!(
            sig_err,
            Err(AuditError::SignatureVerificationFailed { .. })
        ));

        // Re-signing tampered manifest with an attacker's rogue keypair fails against trusted public key.
        let rogue_keypair = Ed25519KeyPair::generate()?;
        sign_manifest(&mut tampered_manifest, &rogue_keypair)?;
        let rogue_err = verify_manifest_signature(&tampered_manifest, Some(&pub_hex));
        assert!(matches!(
            rogue_err,
            Err(AuditError::SignatureVerificationFailed { .. })
        ));

        Ok(())
    }
}
