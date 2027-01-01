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

/// Metadata header rendered into the printable A4 Court / Chain-of-Custody HTML Evidence Certificate.
pub struct CourtCertificateMeta<'a> {
    pub case_id: &'a str,
    pub evidence_id: &'a str,
    pub operator: &'a str,
    pub source_description: &'a str,
    /// Authoritative SHA-256 digest of the source disk image file (binds Chain of Custody to the exact input evidence).
    pub source_sha256: Option<&'a str>,
    /// 64-char hex Ed25519 public key used to seal `CaseManifest` (if Forensic Recovery Mode).
    pub manifest_pubkey_hex: Option<&'a str>,
    /// Human-readable signing key provenance (`Persistent Examiner Key` vs `Ephemeral Session Key`).
    pub key_mode_label: Option<&'a str>,
    /// Event sequence number of `audit_chain_head_hash` (preceding `EXPORT_CERTIFICATE_SEALED` and `SESSION_END`).
    pub audit_chain_head_seq: Option<u64>,
    /// SHA-256 head hash of the append-only audit log chain prior to certificate sealing.
    pub audit_chain_head_hash: Option<&'a str>,
    pub generated_at_utc: &'a str,
    pub env_info: &'a ToolEnvironment,
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Exports an A4 print-ready HTML/PDF Evidence & SHA-256 Hash Integrity Certificate (`evidence_certificate.html`)
/// with Case/Tool provenance, 7-state recovery summary, per-artifact SHA-256 schedule,
/// Examiner / Witness / Custodian wet-ink signature blocks, and mandatory `LEGAL_DISCLAIMER`.
pub fn export_court_certificate_html(
    path: &Path,
    meta: &CourtCertificateMeta<'_>,
    records: &[ArtifactRecord],
) -> Result<(), CliError> {
    use std::collections::BTreeMap;

    const MAX_INLINE_HTML_ROWS: usize = 2_000;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total_recovered_bytes = 0u64;
    for rec in records {
        *counts.entry(rec.status.code()).or_insert(0) += 1;
        total_recovered_bytes = total_recovered_bytes.saturating_add(rec.recovered_bytes);
    }

    let file = File::create(path)?;
    let mut w = BufWriter::new(file);

    writeln!(
        w,
        "<!DOCTYPE html>\n<html lang=\"ko\">\n<head>\n<meta charset=\"UTF-8\">\n\
         <title>디지털 증거 복구 및 해시 무결성 확인서 — {}</title>\n\
         <style>\n\
         @page {{ size: A4; margin: 14mm; }}\n\
         body {{ font-family: 'Malgun Gothic', 'Apple SD Gothic Neo', 'Noto Sans KR', sans-serif; color: #0f172a; margin: 24px auto; max-width: 980px; line-height: 1.45; font-size: 12.5px; }}\n\
         h1 {{ font-size: 20px; text-align: center; margin: 4px 0 2px 0; letter-spacing: -0.3px; }}\n\
         .subtitle {{ text-align: center; color: #475569; font-size: 12px; margin-bottom: 16px; border-bottom: 2px solid #0f172a; padding-bottom: 10px; }}\n\
         h2 {{ font-size: 14px; margin: 18px 0 6px 0; padding-left: 8px; border-left: 4px solid #1d4ed8; color: #0f172a; }}\n\
         table {{ width: 100%; border-collapse: collapse; margin-bottom: 12px; table-layout: fixed; }}\n\
         th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; vertical-align: top; word-wrap: break-word; overflow-wrap: anywhere; }}\n\
         th {{ background: #f1f5f9; font-weight: 700; text-align: left; color: #1e293b; }}\n\
         .mono {{ font-family: Consolas, 'Courier New', monospace; font-size: 11px; }}\n\
         .badge-ok {{ color: #166534; font-weight: 700; }}\n\
         .badge-warn {{ color: #b45309; font-weight: 700; }}\n\
         .badge-err {{ color: #b91c1c; font-weight: 700; }}\n\
         .sig-grid td {{ height: 68px; }}\n\
         .legal-box {{ margin-top: 16px; padding: 10px 12px; background: #f8fafc; border: 1px solid #94a3b8; font-size: 11.5px; color: #334155; }}\n\
         .toolbar {{ text-align: right; margin-bottom: 12px; }}\n\
         .print-btn {{ background: #1d4ed8; color: #ffffff; border: none; border-radius: 6px; padding: 8px 16px; font-size: 13px; font-weight: 700; cursor: pointer; }}\n\
         @media print {{ .no-print {{ display: none !important; }} body {{ margin: 0; max-width: none; }} }}\n\
         </style>\n</head>\n<body>",
        html_escape(meta.case_id)
    )?;

    writeln!(
        w,
        "<div class=\"toolbar no-print\"><button class=\"print-btn\" onclick=\"window.print()\">인쇄 / PDF 저장 (Ctrl+P)</button></div>\n\
         <h1>디지털 증거 복구 및 해시 무결성 확인서</h1>\n\
         <div class=\"subtitle\">Digital Forensics Recovery &amp; SHA-256 Hash Integrity Certificate</div>"
    )?;

    let audit_seq_label = match meta.audit_chain_head_seq {
        Some(seq) => format!("감사 체인 직전 해시<br>(Event seq=#{seq})"),
        None => String::from("감사 체인 직전 해시"),
    };
    let audit_seq_note = match meta.audit_chain_head_seq {
        Some(seq) => format!(
            "<div style=\"font-size:11px;color:#475569;margin-top:3px;\">※ 본 확인서 자체의 SHA-256이 후속 이벤트(EXPORT_CERTIFICATE_SEALED: seq=#{}, SESSION_END: seq=#{})로 봉인되므로, 최종 verify-audit의 Last Event Hash(seq=#{})와 순번이 구별됩니다.</div>",
            seq.saturating_add(1),
            seq.saturating_add(2),
            seq.saturating_add(2)
        ),
        None => String::new(),
    };

    writeln!(
        w,
        "<h2>1. 사건 및 분석 도구 증명 정보 (Case &amp; Tool Provenance)</h2>\n\
         <table>\n\
         <tr><th style=\"width:20%\">사건 번호 (Case ID)</th><td style=\"width:30%\">{}</td>\
             <th style=\"width:20%\">증거물 번호 (Evidence ID)</th><td style=\"width:30%\">{}</td></tr>\n\
         <tr><th>분석·복구 수행자</th><td>{}</td>\
             <th>확인서 생성 시각 (UTC)</th><td class=\"mono\">{}</td></tr>\n\
         <tr><th>원본 매체 / 이미지</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>원본 이미지 SHA-256</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>매니페스트 Ed25519 공개키</th><td class=\"mono\">{}</td>\
             <th>서명 키 유형</th><td>{}</td></tr>\n\
         <tr><th>{audit_seq_label}</th><td colspan=\"3\" class=\"mono\">{}{audit_seq_note}</td></tr>\n\
         <tr><th>분석 도구 및 버전</th><td>{} v{}+{}</td>\
             <th>분석 호스트 OS</th><td>{} ({}, {})</td></tr>\n\
         <tr><th>실행 도구 자체 SHA-256</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         </table>",
        html_escape(meta.case_id),
        html_escape(meta.evidence_id),
        html_escape(meta.operator),
        html_escape(meta.generated_at_utc),
        html_escape(meta.source_description),
        html_escape(
            meta.source_sha256
                .unwrap_or("N/A (Live Volume / Raw Physical Disk — Acquire CaseManifest 참조)")
        ),
        html_escape(
            meta.manifest_pubkey_hex
                .unwrap_or("N/A (일반 복구 모드 — 정식 봉인은 포렌식 복구 모드 사용)")
        ),
        html_escape(meta.key_mode_label.unwrap_or("N/A")),
        html_escape(meta.audit_chain_head_hash.unwrap_or("N/A")),
        html_escape(&meta.env_info.tool_name),
        html_escape(&meta.env_info.tool_version),
        html_escape(&meta.env_info.git_commit_hash),
        html_escape(&meta.env_info.os_name),
        html_escape(&meta.env_info.os_arch),
        html_escape(&meta.env_info.os_family),
        html_escape(&meta.env_info.binary_sha256),
    )?;

    writeln!(
        w,
        "<h2>2. 복구 분류 집계 (Recovery Status Summary)</h2>\n\
         <table>\n\
         <tr><th>총 식별·복구 아티팩트</th><td><strong>{} 개</strong> (총 복구 바이트: {} bytes)</td>\
             <th>원본 매체 접근 방식</th><td><strong>100% 읽기 전용 (Read-Only)</strong></td></tr>\n\
         <tr><th>상태별 세부 건수</th><td colspan=\"3\">",
        records.len(),
        total_recovered_bytes
    )?;

    if counts.is_empty() {
        write!(w, "복구 항목 없음 (0)")?;
    } else {
        let summary_parts: Vec<String> = counts
            .iter()
            .map(|(code, cnt)| format!("{}: <strong>{}</strong>", html_escape(code), cnt))
            .collect();
        write!(w, "{}", summary_parts.join(" &nbsp;|&nbsp; "))?;
    }
    writeln!(w, "</td></tr>\n</table>")?;

    let shown = records.len().min(MAX_INLINE_HTML_ROWS);
    writeln!(
        w,
        "<h2>3. 복구 파일별 SHA-256 해시 명세표 (Artifact SHA-256 Schedule — 표시 {}/{} 건)</h2>\n\
         <table>\n\
         <thead><tr>\
         <th style=\"width:10%\">ID</th>\
         <th style=\"width:20%\">파일명</th>\
         <th style=\"width:19%\">원본 경로</th>\
         <th style=\"width:11%\">발견 방식</th>\
         <th style=\"width:12%\">상태 (복구율)</th>\
         <th style=\"width:8%\">크기(B)</th>\
         <th style=\"width:20%\">복구 파일 SHA-256</th>\
         </tr></thead>\n<tbody>",
        shown,
        records.len()
    )?;

    for rec in records.iter().take(MAX_INLINE_HTML_ROWS) {
        let code = rec.status.code();
        let css = if matches!(code, "VerifiedFull" | "CompleteUnverified") {
            "badge-ok"
        } else if matches!(code, "Failed" | "ZeroedOrTrimmed") {
            "badge-err"
        } else {
            "badge-warn"
        };
        writeln!(
            w,
            "<tr>\
             <td class=\"mono\">{}</td>\
             <td>{}</td>\
             <td class=\"mono\">{}</td>\
             <td>{}</td>\
             <td class=\"{css}\">{} ({})</td>\
             <td class=\"mono\">{}</td>\
             <td class=\"mono\">{}</td>\
             </tr>",
            html_escape(&rec.artifact_id),
            html_escape(&rec.file_name),
            html_escape(&rec.original_path),
            html_escape(&rec.discovery_method),
            html_escape(code),
            html_escape(&rec.coverage_percent),
            rec.recovered_bytes,
            html_escape(rec.sha256_recovered.as_deref().unwrap_or("-")),
        )?;
    }
    writeln!(w, "</tbody>\n</table>")?;

    if records.len() > MAX_INLINE_HTML_ROWS {
        writeln!(
            w,
            "<p style=\"color:#475569;font-size:11.5px;\">※ 인쇄 가독성을 위해 상위 {}건만 본 확인서에 표기하였으며, 전체 {}건의 무결성 해시 명세는 동봉된 <code>artifacts.csv</code> / <code>artifacts.sqlite</code> 및 <code>recover.manifest.json</code>에 전수 봉인되어 있습니다.</p>",
            MAX_INLINE_HTML_ROWS,
            records.len()
        )?;
    }

    writeln!(
        w,
        "<h2>4. 확인 및 참관 서명란 (Chain-of-Custody &amp; Witness Attestation)</h2>\n\
         <table class=\"sig-grid\">\n\
         <tr>\
         <th style=\"width:33%\">분석·복구 수행자 (Examiner)</th>\
         <th style=\"width:34%\">제출인 / 피압수자 / 참관인 (Owner / Witness)</th>\
         <th style=\"width:33%\">인수자 / 증거보관책임자 (Custodian)</th>\
         </tr>\n\
         <tr>\
         <td>소속: <br>성명: {} &nbsp;&nbsp;&nbsp;&nbsp;(서명/인)<br>일시: </td>\
         <td>소속/관계: <br>성명: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;(서명/인)<br>일시: </td>\
         <td>소속: <br>성명: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;(서명/인)<br>일시: </td>\
         </tr>\n\
         </table>",
        html_escape(meta.operator)
    )?;

    writeln!(
        w,
        "<div class=\"legal-box\"><strong>법적 범위 고지 (Legal Scope Notice):</strong> {}</div>\n\
         </body>\n</html>",
        html_escape(LEGAL_DISCLAIMER)
    )?;

    w.flush()?;
    Ok(())
}

#[allow(dead_code)]
fn _assert_audit_err_convertible(e: AuditError) -> CliError {
    CliError::Audit(e)
}
