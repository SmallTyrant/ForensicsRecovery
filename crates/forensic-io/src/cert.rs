#![forbid(unsafe_code)]

//! A4 printable Court / Chain-of-Custody HTML Certificate exporter for Mode A (`acquire`)
//! and Mode B (`clone`) sessions, sealed directly inside `CaseManifest.exported_artifact_hashes`.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use forensic_audit::{ToolEnvironment, LEGAL_DISCLAIMER};

use crate::error::IoResult;
use crate::hashing::MultiHashDigests;

/// Provenance and hash metadata rendered into an Acquisition or Clone Court HTML Certificate.
pub struct ImagingCertificateMeta<'a> {
    pub mode_title_ko: &'a str,
    pub mode_title_en: &'a str,
    pub case_id: &'a str,
    pub evidence_id: &'a str,
    pub operator: &'a str,
    pub started_at_utc: &'a str,
    pub finished_at_utc: &'a str,
    pub source_description: &'a str,
    pub target_description: &'a str,
    pub total_bytes: u64,
    pub segment_count: usize,
    pub hash_method_label: &'a str,
    pub digests: &'a MultiHashDigests,
    pub pass1_bad_bytes: u64,
    pub pass2_patched_bytes: u64,
    pub final_bad_bytes: u64,
    pub write_protection_note: &'a str,
    pub manifest_pubkey_hex: &'a str,
    pub key_mode_label: &'a str,
    pub audit_head_seq: u64,
    pub audit_head_hash: &'a str,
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

/// Writes an A4 print/PDF-ready Court HTML Certificate for Disk Imaging (`acquire`) or Cloning (`clone`).
pub fn export_imaging_certificate_html(
    path: &Path,
    meta: &ImagingCertificateMeta<'_>,
) -> IoResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file = File::create(path)?;
    let mut w = BufWriter::new(file);

    writeln!(
        w,
        "<!DOCTYPE html>\n<html lang=\"ko\">\n<head>\n<meta charset=\"UTF-8\">\n\
         <title>{} — {}</title>\n\
         <style>\n\
         @page {{ size: A4; margin: 14mm; }}\n\
         body {{ font-family: 'Malgun Gothic', 'Apple SD Gothic Neo', 'Noto Sans KR', sans-serif; color: #0f172a; margin: 24px auto; max-width: 960px; line-height: 1.45; font-size: 12.5px; }}\n\
         h1 {{ font-size: 20px; text-align: center; margin: 4px 0 2px 0; }}\n\
         .subtitle {{ text-align: center; color: #475569; font-size: 12px; margin-bottom: 16px; border-bottom: 2px solid #0f172a; padding-bottom: 10px; }}\n\
         h2 {{ font-size: 14px; margin: 18px 0 6px 0; padding-left: 8px; border-left: 4px solid #1d4ed8; color: #0f172a; }}\n\
         table {{ width: 100%; border-collapse: collapse; margin-bottom: 12px; table-layout: fixed; }}\n\
         th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; vertical-align: top; word-wrap: break-word; overflow-wrap: anywhere; }}\n\
         th {{ background: #f1f5f9; font-weight: 700; text-align: left; color: #1e293b; }}\n\
         .mono {{ font-family: Consolas, 'Courier New', monospace; font-size: 11px; }}\n\
         .warn {{ color: #b91c1c; font-weight: 700; }}\n\
         .note {{ font-size: 11px; color: #475569; margin-top: 3px; }}\n\
         .sig-grid td {{ height: 68px; }}\n\
         .legal-box {{ margin-top: 16px; padding: 10px 12px; background: #f8fafc; border: 1px solid #94a3b8; font-size: 11.5px; color: #334155; }}\n\
         .toolbar {{ text-align: right; margin-bottom: 12px; }}\n\
         .print-btn {{ background: #1d4ed8; color: #ffffff; border: none; border-radius: 6px; padding: 8px 16px; font-size: 13px; font-weight: 700; cursor: pointer; }}\n\
         @media print {{ .no-print {{ display: none !important; }} body {{ margin: 0; max-width: none; }} }}\n\
         </style>\n</head>\n<body>",
        html_escape(meta.mode_title_ko),
        html_escape(meta.case_id)
    )?;

    writeln!(
        w,
        "<div class=\"toolbar no-print\"><button class=\"print-btn\" onclick=\"window.print()\">인쇄 / PDF 저장 (Ctrl+P)</button></div>\n\
         <h1>{}</h1>\n\
         <div class=\"subtitle\">{}</div>",
        html_escape(meta.mode_title_ko),
        html_escape(meta.mode_title_en)
    )?;

    let wp_class = if meta.write_protection_note.contains("WARNING_") {
        "mono warn"
    } else {
        "mono"
    };

    writeln!(
        w,
        "<h2>1. 사건 · 매체 · 실행 시각 정보 (Case &amp; Media Provenance)</h2>\n\
         <table>\n\
         <tr><th style=\"width:22%\">사건 번호 (Case ID)</th><td style=\"width:28%\">{}</td>\
             <th style=\"width:22%\">증거물 번호 (Evidence ID)</th><td style=\"width:28%\">{}</td></tr>\n\
         <tr><th>수행자 (Operator)</th><td>{}</td>\
             <th>총 처리 용량 / 분할 수</th><td class=\"mono\">{} bytes ({} segment)</td></tr>\n\
         <tr><th>작업 시작 시각 (UTC)</th><td class=\"mono\">{}</td>\
             <th>작업 완료 시각 (UTC)</th><td class=\"mono\">{}</td></tr>\n\
         <tr><th>원본 장치 / 파일</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>출력 사본 / 대상</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>쓰기방지 상태 조회</th><td colspan=\"3\" class=\"{wp_class}\">{}</td></tr>\n\
         </table>",
        html_escape(meta.case_id),
        html_escape(meta.evidence_id),
        html_escape(meta.operator),
        meta.total_bytes,
        meta.segment_count,
        html_escape(meta.started_at_utc),
        html_escape(meta.finished_at_utc),
        html_escape(meta.source_description),
        html_escape(meta.target_description),
        html_escape(meta.write_protection_note),
    )?;

    writeln!(
        w,
        "<h2>2. 암호화 해시 및 배드섹터 무결성 증명 (Cryptographic Hashes &amp; Bad-Sector Audit)</h2>\n\
         <table>\n\
         <tr><th style=\"width:22%\">해시 확정 방식</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>SHA-256</th><td colspan=\"3\" class=\"mono\"><strong>{}</strong></td></tr>\n\
         <tr><th>MD5</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>BLAKE3</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         <tr><th>배드섹터 처리 내역</th><td colspan=\"3\" class=\"mono\">Pass1 Bad: {} B &nbsp;|&nbsp; Pass2 Patched: {} B &nbsp;|&nbsp; Final Unreadable Bad: {} B</td></tr>\n\
         <tr><th>매니페스트 Ed25519 공개키</th><td class=\"mono\">{}</td>\
             <th>서명 키 유형</th><td>{}</td></tr>\n\
         <tr><th>감사 체인 직전 해시<br>(Event seq=#{})</th><td colspan=\"3\" class=\"mono\">{}<div class=\"note\">※ 본 확인서 자체의 SHA-256이 후속 이벤트(SESSION_END) 및 CaseManifest에 봉인되므로, 최종 verify-audit의 Last Event Hash(seq=#{})와 순번이 구별됩니다.</div></td></tr>\n\
         <tr><th>분석 도구 및 버전</th><td>{} v{}+{}</td>\
             <th>분석 호스트 OS</th><td>{} ({}, {})</td></tr>\n\
         <tr><th>실행 도구 자체 SHA-256</th><td colspan=\"3\" class=\"mono\">{}</td></tr>\n\
         </table>",
        html_escape(meta.hash_method_label),
        html_escape(&meta.digests.sha256),
        html_escape(&meta.digests.md5),
        html_escape(&meta.digests.blake3),
        meta.pass1_bad_bytes,
        meta.pass2_patched_bytes,
        meta.final_bad_bytes,
        html_escape(meta.manifest_pubkey_hex),
        html_escape(meta.key_mode_label),
        meta.audit_head_seq,
        html_escape(meta.audit_head_hash),
        meta.audit_head_seq.saturating_add(1),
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
        "<h2>3. 참관인 및 보관 연속성 서명 (Chain of Custody &amp; Wet-Ink Signatures)</h2>\n\
         <table class=\"sig-grid\">\n\
         <tr><th style=\"width:33%\">수행자 / 감정인 (Examiner)</th>\
             <th style=\"width:34%\">피압수자 / 참관인 (Witness / Owner)</th>\
             <th style=\"width:33%\">증거물 보관책임자 (Custodian)</th></tr>\n\
         <tr><td>성명: {}<br><br>서명/날인: ___________________</td>\
             <td>성명: _______________________<br><br>서명/날인: ___________________</td>\
             <td>성명: _______________________<br><br>서명/날인: ___________________</td></tr>\n\
         </table>\n\
         <div class=\"legal-box\"><strong>[법적 범위 고지 / Legal Scope Notice]</strong><br>{}</div>\n\
         </body>\n</html>",
        html_escape(meta.operator),
        html_escape(LEGAL_DISCLAIMER),
    )?;

    w.flush()?;
    Ok(())
}
