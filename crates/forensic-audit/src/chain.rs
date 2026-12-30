use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AuditError, AuditResult};
use crate::manifest::{
    to_canonical_json, CaseInfo, CaseManifest, ToolEnvironment, LEGAL_DISCLAIMER,
};

/// Fixed 64-zero SHA-256 predecessor hash used by event `seq == 1` (`SESSION_START`).
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Mandatory action tag for the very first event (`seq == 1`) in every audit chain.
pub const ACTION_SESSION_START: &str = "SESSION_START";

/// Optional conventional action tag for closing an audit session before manifest sealing.
pub const ACTION_SESSION_END: &str = "SESSION_END";

/// Canonical payload recorded in the initial `SESSION_START` event so `tool_version` and
/// `binary_sha256` are anchored at chain genesis without repeating them on every JSONL line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionStartPayload {
    pub case_id: String,
    pub evidence_id: String,
    pub tool_name: String,
    pub tool_version: String,
    pub git_commit_hash: String,
    pub binary_sha256: String,
    pub cli_args: Vec<String>,
}

/// Single line record in an append-only `.jsonl` forensic audit hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_utc: String,
    pub operator: String,
    pub action: String,
    pub payload_canonical_json: String,
    pub prev_event_hash: String,
    pub event_hash: String,
}

#[derive(Serialize)]
struct AuditEventHashPreimage<'a> {
    seq: u64,
    timestamp_utc: &'a str,
    operator: &'a str,
    action: &'a str,
    payload_canonical_json: &'a str,
    prev_event_hash: &'a str,
}

impl AuditEvent {
    /// Deterministically computes the SHA-256 `event_hash` over all event fields except `event_hash`.
    pub fn compute_hash(
        seq: u64,
        timestamp_utc: &str,
        operator: &str,
        action: &str,
        payload_canonical_json: &str,
        prev_event_hash: &str,
    ) -> AuditResult<String> {
        let preimage = AuditEventHashPreimage {
            seq,
            timestamp_utc,
            operator,
            action,
            payload_canonical_json,
            prev_event_hash,
        };
        let encoded = serde_json::to_vec(&preimage)?;
        let mut hasher = Sha256::new();
        hasher.update(b"FORENSIC-AUDIT-EVENT-V1\0");
        hasher.update(&encoded);
        Ok(hex::encode(hasher.finalize()))
    }

    /// Constructs a new [`AuditEvent`] with canonicalized payload JSON and computed `event_hash`.
    pub fn new<P: Serialize>(
        seq: u64,
        timestamp_utc: impl Into<String>,
        operator: impl Into<String>,
        action: impl Into<String>,
        payload: &P,
        prev_event_hash: impl Into<String>,
    ) -> AuditResult<Self> {
        let timestamp_utc = timestamp_utc.into();
        let operator = operator.into();
        let action = action.into();
        let prev_event_hash = prev_event_hash.into();
        let payload_canonical_json = to_canonical_json(payload)?;
        let event_hash = Self::compute_hash(
            seq,
            &timestamp_utc,
            &operator,
            &action,
            &payload_canonical_json,
            &prev_event_hash,
        )?;

        Ok(Self {
            seq,
            timestamp_utc,
            operator,
            action,
            payload_canonical_json,
            prev_event_hash,
            event_hash,
        })
    }
}

/// Configuration for starting a new append-only audit session.
#[derive(Debug, Clone)]
pub struct AuditSessionConfig {
    pub case_id: String,
    pub evidence_id: String,
    pub operator: String,
    pub tool_name: String,
    pub binary_sha256: String,
    pub cli_args: Vec<String>,
    pub start_timestamp_utc: String,
}

/// Append-only JSONL hash-chain audit logger that enforces `SESSION_START` at `seq == 1`
/// and produces a sealed [`CaseManifest`] at session end.
pub struct AuditLogger {
    path: PathBuf,
    writer: BufWriter<File>,
    case_id: String,
    evidence_id: String,
    operator: String,
    environment: ToolEnvironment,
    cli_args: Vec<String>,
    last_seq: u64,
    last_event_hash: String,
    total_events: u64,
}

impl AuditLogger {
    /// Creates a new append-only JSONL audit log at `path` and immediately writes the `SESSION_START` event (`seq = 1`).
    pub fn start_session(path: &Path, config: AuditSessionConfig) -> AuditResult<Self> {
        if path.exists() && path.metadata()?.len() > 0 {
            return Err(AuditError::LogAlreadyExists {
                path: path.display().to_string(),
            });
        }

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let writer = BufWriter::new(file);
        let environment =
            ToolEnvironment::capture(config.tool_name.clone(), config.binary_sha256.clone());

        let mut logger = Self {
            path: path.to_path_buf(),
            writer,
            case_id: config.case_id.clone(),
            evidence_id: config.evidence_id.clone(),
            operator: config.operator.clone(),
            environment: environment.clone(),
            cli_args: config.cli_args.clone(),
            last_seq: 0,
            last_event_hash: String::from(GENESIS_PREV_HASH),
            total_events: 0,
        };

        let start_payload = SessionStartPayload {
            case_id: config.case_id,
            evidence_id: config.evidence_id,
            tool_name: environment.tool_name,
            tool_version: environment.tool_version,
            git_commit_hash: environment.git_commit_hash,
            binary_sha256: environment.binary_sha256,
            cli_args: config.cli_args,
        };

        logger.append_event(
            config.start_timestamp_utc,
            ACTION_SESSION_START,
            &start_payload,
        )?;

        Ok(logger)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn last_event_hash(&self) -> &str {
        &self.last_event_hash
    }

    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    /// Appends a new hash-chained [`AuditEvent`] as a single canonical JSON line and flushes immediately.
    pub fn append_event<P: Serialize>(
        &mut self,
        timestamp_utc: impl Into<String>,
        action: impl Into<String>,
        payload: &P,
    ) -> AuditResult<AuditEvent> {
        let next_seq = self.last_seq.saturating_add(1);
        let event = AuditEvent::new(
            next_seq,
            timestamp_utc,
            self.operator.clone(),
            action,
            payload,
            self.last_event_hash.clone(),
        )?;

        let json_line = serde_json::to_string(&event)?;
        self.writer.write_all(json_line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;

        self.last_seq = event.seq;
        self.last_event_hash = event.event_hash.clone();
        self.total_events = self.total_events.saturating_add(1);

        Ok(event)
    }

    /// Seals the current hash-chain state and exported artifact SHA-256 map into an unsigned [`CaseManifest`].
    pub fn build_manifest(
        &mut self,
        created_at_utc: impl Into<String>,
        notes: Option<String>,
        exported_artifact_hashes: BTreeMap<String, String>,
    ) -> AuditResult<CaseManifest> {
        self.writer.flush()?;
        Ok(CaseManifest {
            case_info: CaseInfo {
                case_id: self.case_id.clone(),
                evidence_id: self.evidence_id.clone(),
                examiner: self.operator.clone(),
                created_at_utc: created_at_utc.into(),
                notes,
            },
            environment: self.environment.clone(),
            cli_args: self.cli_args.clone(),
            last_seq: self.last_seq,
            last_event_hash: self.last_event_hash.clone(),
            total_events: self.total_events,
            exported_artifact_hashes,
            signature: None,
            legal_disclaimer: String::from(LEGAL_DISCLAIMER),
        })
    }
}
