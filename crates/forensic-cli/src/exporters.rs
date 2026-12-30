use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use forensic_audit::{to_canonical_json, AuditError, ToolEnvironment, LEGAL_DISCLAIMER};
use forensic_core::{ArtifactRecord, StructuralCheckState};
use rusqlite::{params, Connection};

use crate::CliError;

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        String::from(field)
    }
}

fn format_structural_check(state: &StructuralCheckState) -> String {
    match state {
        StructuralCheckState::Passed => String::from("passed"),
        StructuralCheckState::Failed { reason } => format!("failed:{reason}"),
        StructuralCheckState::Unverified => String::from("unverified"),
        StructuralCheckState::NotApplicable => String::from("not_applicable"),
    }
}

/// Exports [`ArtifactRecord`] items to an RFC 4180 CSV file adhering to the `AGENTS.md` Section 5 common schema.
pub fn export_artifacts_csv(path: &Path, records: &[ArtifactRecord]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);

    writeln!(
        writer,
        "artifact_id,status,status_detail_json,coverage_bps,coverage_percent,discovery_method,original_path,recovered_local_path,file_name,size_bytes,recovered_bytes,physical_extents_json,timestamps_utc_json,bad_sector_count,bad_substituted_bytes,sha256_recovered,structural_check,notes,error_code"
    )?;

    for rec in records {
        let status_json = to_canonical_json(&rec.status)?;
        let extents_json = to_canonical_json(&rec.physical_extents)?;
        let timestamps_json = to_canonical_json(&rec.timestamps_utc)?;
        let structural_str = format_structural_check(&rec.structural_check);

        let columns = [
            csv_escape(&rec.artifact_id),
            csv_escape(rec.status.code()),
            csv_escape(&status_json),
            rec.coverage_bps.to_string(),
            csv_escape(&rec.coverage_percent),
            csv_escape(&rec.discovery_method),
            csv_escape(&rec.original_path),
            csv_escape(rec.recovered_local_path.as_deref().unwrap_or("")),
            csv_escape(&rec.file_name),
            rec.size_bytes.to_string(),
            rec.recovered_bytes.to_string(),
            csv_escape(&extents_json),
            csv_escape(&timestamps_json),
            rec.bad_sector_count.to_string(),
            rec.bad_substituted_bytes.to_string(),
            csv_escape(rec.sha256_recovered.as_deref().unwrap_or("")),
            csv_escape(&structural_str),
            csv_escape(rec.notes.as_deref().unwrap_or("")),
            csv_escape(rec.error_code.as_deref().unwrap_or("")),
        ];

        writeln!(writer, "{}", columns.join(","))?;
    }

    writer.flush()?;
    Ok(())
}

/// Exports [`ArtifactRecord`] items to deterministic canonical JSONL (`AGENTS.md` Sections 1.3 & 5).
pub fn export_artifacts_jsonl(path: &Path, records: &[ArtifactRecord]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);

    for rec in records {
        let line = to_canonical_json(rec).map_err(CliError::Audit)?;
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
    }

    writer.flush()?;
    Ok(())
}

/// Exports [`ArtifactRecord`] items and session provenance + legal disclaimer into a bundled SQLite database.
pub fn export_artifacts_sqlite(
    path: &Path,
    records: &[ArtifactRecord],
    case_id: &str,
    env_info: &ToolEnvironment,
) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if path.exists() {
        fs::remove_file(path)?;
    }

    let mut conn = Connection::open(path)?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = OFF;
        PRAGMA synchronous = FULL;

        CREATE TABLE artifacts (
            artifact_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            status_detail_json TEXT NOT NULL,
            coverage_bps INTEGER NOT NULL,
            coverage_percent TEXT NOT NULL,
            discovery_method TEXT NOT NULL,
            original_path TEXT NOT NULL,
            recovered_local_path TEXT,
            file_name TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            recovered_bytes INTEGER NOT NULL,
            physical_extents_json TEXT NOT NULL,
            timestamps_utc_json TEXT NOT NULL,
            bad_sector_count INTEGER NOT NULL,
            bad_substituted_bytes INTEGER NOT NULL,
            sha256_recovered TEXT,
            structural_check TEXT NOT NULL,
            notes TEXT,
            error_code TEXT,
            extra_metadata_json TEXT NOT NULL
        );

        CREATE TABLE report_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        ",
    )?;

    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO artifacts (
                artifact_id, status, status_detail_json, coverage_bps, coverage_percent,
                discovery_method, original_path, recovered_local_path, file_name,
                size_bytes, recovered_bytes, physical_extents_json, timestamps_utc_json,
                bad_sector_count, bad_substituted_bytes, sha256_recovered,
                structural_check, notes, error_code, extra_metadata_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;

        for rec in records {
            let status_json = to_canonical_json(&rec.status).map_err(CliError::Audit)?;
            let extents_json = to_canonical_json(&rec.physical_extents).map_err(CliError::Audit)?;
            let ts_json = to_canonical_json(&rec.timestamps_utc).map_err(CliError::Audit)?;
            let extra_json = to_canonical_json(&rec.extra_metadata).map_err(CliError::Audit)?;
            let structural_str = format_structural_check(&rec.structural_check);

            stmt.execute(params![
                rec.artifact_id,
                rec.status.code(),
                status_json,
                i64::from(rec.coverage_bps),
                rec.coverage_percent,
                rec.discovery_method,
                rec.original_path,
                rec.recovered_local_path,
                rec.file_name,
                rec.size_bytes as i64,
                rec.recovered_bytes as i64,
                extents_json,
                ts_json,
                rec.bad_sector_count as i64,
                rec.bad_substituted_bytes as i64,
                rec.sha256_recovered,
                structural_str,
                rec.notes,
                rec.error_code,
                extra_json,
            ])?;
        }
    }

    let meta_pairs = [
        ("case_id", case_id),
        ("tool_name", &env_info.tool_name),
        ("tool_version", &env_info.tool_version),
        ("git_commit_hash", &env_info.git_commit_hash),
        ("binary_sha256", &env_info.binary_sha256),
        ("os_name", &env_info.os_name),
        ("os_arch", &env_info.os_arch),
        ("legal_disclaimer", LEGAL_DISCLAIMER),
    ];
    for (k, v) in meta_pairs {
        tx.execute(
            "INSERT INTO report_metadata (key, value) VALUES (?1, ?2)",
            params![k, v],
        )?;
    }

    tx.commit()?;
    conn.close().map_err(|(_, err)| CliError::Sqlite(err))?;

    Ok(())
}

/// Formats the mandatory bottom summary footer containing Tool / OS / Environment provenance and `LEGAL_DISCLAIMER`.
pub fn format_provenance_and_legal_footer(env_info: &ToolEnvironment) -> String {
    format!(
        "\n--- Tool & Host Environment ---\n\
         Tool: {} v{}+{}\n\
         Binary SHA-256: {}\n\
         Host OS: {} ({}, {})\n\
         --- Legal Scope Notice ---\n\
         {}\n",
        env_info.tool_name,
        env_info.tool_version,
        env_info.git_commit_hash,
        env_info.binary_sha256,
        env_info.os_name,
        env_info.os_arch,
        env_info.os_family,
        LEGAL_DISCLAIMER
    )
}

#[allow(dead_code)]
fn _assert_audit_err_convertible(e: AuditError) -> CliError {
    CliError::Audit(e)
}
