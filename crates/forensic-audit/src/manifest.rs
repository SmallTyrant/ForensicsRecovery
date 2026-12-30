use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{AuditError, AuditResult};

/// Mandatory legal scope notice required at the bottom of every manifest and report (`AGENTS.md` Section 1.5).
pub const LEGAL_DISCLAIMER: &str = "본 도구는 기술적 복제·복구 및 해시·로그 기록을 보조하며, 법적 증거능력은 수집 절차의 적법성(권한, 참여권 등)과 관할 법원의 판단에 따른다";

/// Case metadata recorded in [`CaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseInfo {
    pub case_id: String,
    pub evidence_id: String,
    pub examiner: String,
    pub created_at_utc: String,
    pub notes: Option<String>,
}

/// Tool binary identity and host OS environment recorded once in [`CaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEnvironment {
    pub tool_name: String,
    pub tool_version: String,
    pub git_commit_hash: String,
    pub binary_sha256: String,
    pub os_name: String,
    pub os_arch: String,
    pub os_family: String,
}

impl ToolEnvironment {
    pub fn capture(tool_name: impl Into<String>, binary_sha256: impl Into<String>) -> Self {
        Self {
            tool_name: tool_name.into(),
            tool_version: String::from(crate::TOOL_VERSION),
            git_commit_hash: String::from(crate::GIT_COMMIT_HASH),
            binary_sha256: binary_sha256.into(),
            os_name: String::from(std::env::consts::OS),
            os_arch: String::from(std::env::consts::ARCH),
            os_family: String::from(std::env::consts::FAMILY),
        }
    }
}

/// Optional Ed25519 signature sealing a [`CaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// End-of-session manifest sealing the append-only audit chain against tail truncation
/// and binding all exported artifact SHA-256 digests (`AGENTS.md` Sections 1.4 & 1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseManifest {
    pub case_info: CaseInfo,
    pub environment: ToolEnvironment,
    pub cli_args: Vec<String>,
    pub last_seq: u64,
    pub last_event_hash: String,
    pub total_events: u64,
    pub exported_artifact_hashes: BTreeMap<String, String>,
    pub signature: Option<ManifestSignature>,
    pub legal_disclaimer: String,
}

impl CaseManifest {
    pub fn validate_legal_disclaimer(&self) -> AuditResult<()> {
        if self.legal_disclaimer != LEGAL_DISCLAIMER {
            return Err(AuditError::InvalidLegalDisclaimer);
        }
        Ok(())
    }
}

/// Converts any `Serialize` value into deterministic canonical compact JSON,
/// recursively sorting map keys via `BTreeMap` and rejecting raw floating-point numbers.
pub fn to_canonical_json<T: Serialize>(value: &T) -> AuditResult<String> {
    let raw_val = serde_json::to_value(value)?;
    let normalized = normalize_json_value(raw_val)?;
    Ok(serde_json::to_string(&normalized)?)
}

/// Normalizes an arbitrary JSON string into canonical compact JSON and rejects floating-point numbers.
pub fn normalize_json_str(raw_json: &str) -> AuditResult<String> {
    let parsed: serde_json::Value = serde_json::from_str(raw_json)?;
    let normalized = normalize_json_value(parsed)?;
    Ok(serde_json::to_string(&normalized)?)
}

fn normalize_json_value(value: serde_json::Value) -> AuditResult<serde_json::Value> {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            Ok(value)
        }
        serde_json::Value::Number(ref num) => {
            if num.is_i64() || num.is_u64() {
                Ok(value)
            } else {
                Err(AuditError::FloatingPointForbidden)
            }
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_json_value(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, normalize_json_value(v)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Ok(serde_json::Value::Object(out))
        }
    }
}
