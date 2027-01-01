//! Pure-Rust RFC 3161 Trusted Timestamping (`TimeStampReq` `.tsq` generation and
//! `TimeStampResp` `.tsr` DER imprint/timestamp verification), plus optional X.509 CA chain
//! cross-verification via `openssl ts -verify`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::binary_hash::compute_file_sha256;
use crate::error::{AuditError, AuditResult};

/// DER-encoded OID `2.16.840.1.101.3.4.2.1` (`id-sha256`).
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// DER-encoded OID `1.2.840.113549.1.9.16.1.4` (`id-ct-TSTInfo`).
const OID_ID_CT_TSTINFO: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
];

/// Verified metadata extracted from an RFC 3161 `.tsr` (`TimeStampResp`) token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc3161VerificationSummary {
    pub pki_status: u8,
    pub message_imprint_sha256: String,
    pub gen_time_utc: String,
    pub ca_chain_verified: bool,
}

/// Builds a standard RFC 3161 `TimeStampReq` (`.tsq`) DER payload for a 32-byte SHA-256 digest
/// with `certReq = TRUE`.
pub fn build_rfc3161_sha256_query_der(sha256_digest: &[u8; 32]) -> Vec<u8> {
    let mut alg_id = Vec::with_capacity(15);
    alg_id.push(0x30); // SEQUENCE
    alg_id.push(0x0D); // len = 13
    alg_id.push(0x06); // OID
    alg_id.push(OID_SHA256.len() as u8);
    alg_id.extend_from_slice(OID_SHA256);
    alg_id.extend_from_slice(&[0x05, 0x00]); // NULL

    let mut msg_imprint = Vec::with_capacity(51);
    msg_imprint.push(0x30); // SEQUENCE
    msg_imprint.push((alg_id.len() + 2 + 32) as u8);
    msg_imprint.extend_from_slice(&alg_id);
    msg_imprint.push(0x04); // OCTET STRING
    msg_imprint.push(0x20); // 32 bytes
    msg_imprint.extend_from_slice(sha256_digest);

    let version: &[u8] = &[0x02, 0x01, 0x01]; // INTEGER 1
    let cert_req: &[u8] = &[0x01, 0x01, 0xFF]; // BOOLEAN TRUE

    let body_len = version.len() + msg_imprint.len() + cert_req.len();
    let mut req = Vec::with_capacity(2 + body_len);
    req.push(0x30); // SEQUENCE
    req.push(body_len as u8);
    req.extend_from_slice(version);
    req.extend_from_slice(&msg_imprint);
    req.extend_from_slice(cert_req);
    req
}

/// Computes the SHA-256 of `target_file` and writes an RFC 3161 `.tsq` request to `tsq_out_path`.
/// Returns the target file's 64-char hex SHA-256 digest.
pub fn write_rfc3161_query_for_file(
    target_file: &Path,
    tsq_out_path: &Path,
) -> AuditResult<String> {
    let sha_hex = compute_file_sha256(target_file)?;
    let decoded = hex::decode(&sha_hex).map_err(|err| AuditError::Rfc3161VerificationFailed {
        reason: format!("failed to decode computed SHA-256 hex: {err}"),
    })?;
    let digest: [u8; 32] =
        decoded
            .try_into()
            .map_err(|_| AuditError::Rfc3161VerificationFailed {
                reason: String::from("SHA-256 digest must be 32 bytes"),
            })?;
    let der = build_rfc3161_sha256_query_der(&digest);
    if let Some(parent) = tsq_out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(tsq_out_path, der)?;
    Ok(sha_hex)
}

/// Verifies an RFC 3161 `.tsr` response against `target_file` (e.g. `recover.manifest.json`).
///
/// Always performs pure-Rust DER parsing of `PKIStatusInfo` + `TSTInfo` (`messageImprint` SHA-256
/// exact match + `genTime` extraction). When `tsa_ca_pem` is `Some`, also performs full X.509
/// certificate chain & CMS signature verification via `openssl ts -verify`.
pub fn verify_rfc3161_tsr(
    tsr_path: &Path,
    target_file: &Path,
    tsa_ca_pem: Option<&Path>,
) -> AuditResult<Rfc3161VerificationSummary> {
    let tsr_bytes = fs::read(tsr_path)?;
    let actual_sha256 = compute_file_sha256(target_file)?;
    let (pki_status, imprint_hex, gen_time_utc) = parse_tsr_imprint_and_time(&tsr_bytes)?;

    if !actual_sha256.eq_ignore_ascii_case(&imprint_hex) {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: format!(
                "RFC 3161 message imprint mismatch: TSR sealed {}, actual file '{}' has {}",
                imprint_hex,
                target_file.display(),
                actual_sha256
            ),
        });
    }

    let ca_chain_verified = if let Some(ca_path) = tsa_ca_pem {
        verify_tsr_x509_via_openssl(tsr_path, target_file, ca_path)?;
        true
    } else {
        false
    };

    Ok(Rfc3161VerificationSummary {
        pki_status,
        message_imprint_sha256: imprint_hex,
        gen_time_utc,
        ca_chain_verified,
    })
}

fn verify_tsr_x509_via_openssl(
    tsr_path: &Path,
    target_file: &Path,
    ca_path: &Path,
) -> AuditResult<()> {
    let openssl_bin = find_openssl_binary().ok_or_else(|| AuditError::Rfc3161VerificationFailed {
        reason: String::from(
            "OpenSSL binary not found in PATH or Git/usr/bin; required when --tsa-ca is specified for X.509 CA chain verification",
        ),
    })?;

    let output = Command::new(&openssl_bin)
        .args([
            "ts",
            "-verify",
            "-data",
            &target_file.display().to_string(),
            "-in",
            &tsr_path.display().to_string(),
            "-CAfile",
            &ca_path.display().to_string(),
        ])
        .output()
        .map_err(|err| AuditError::Rfc3161VerificationFailed {
            reason: format!("failed to launch openssl ts -verify: {err}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: format!("openssl ts -verify FAILED: {stdout} {stderr}"),
        });
    }
    Ok(())
}

fn find_openssl_binary() -> Option<String> {
    if Command::new("openssl").arg("version").output().is_ok() {
        return Some(String::from("openssl"));
    }
    #[cfg(windows)]
    {
        for candidate in [
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        ] {
            if Path::new(candidate).is_file() {
                return Some(String::from(candidate));
            }
        }
    }
    None
}

/// Minimal safe ASN.1 DER TLV parser (`(tag, value_slice, rest_slice)`).
fn read_der_tlv(input: &[u8]) -> AuditResult<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) =
        input
            .split_first()
            .ok_or_else(|| AuditError::Rfc3161VerificationFailed {
                reason: String::from("unexpected EOF reading DER tag"),
            })?;
    let (&len_byte, after_len0) =
        after_tag
            .split_first()
            .ok_or_else(|| AuditError::Rfc3161VerificationFailed {
                reason: String::from("unexpected EOF reading DER length"),
            })?;

    let (len, content_start) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), after_len0)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || after_len0.len() < count {
            return Err(AuditError::Rfc3161VerificationFailed {
                reason: String::from("invalid or indefinite DER length encoding"),
            });
        }
        let mut acc: usize = 0;
        for &b in &after_len0[..count] {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, &after_len0[count..])
    };

    if content_start.len() < len {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: format!(
                "DER element length {len} exceeds remaining {} bytes",
                content_start.len()
            ),
        });
    }
    Ok((tag, &content_start[..len], &content_start[len..]))
}

/// Extracts `(pki_status, sha256_imprint_hex, gen_time_utc)` from a DER-encoded RFC 3161 `TimeStampResp`.
fn parse_tsr_imprint_and_time(tsr_der: &[u8]) -> AuditResult<(u8, String, String)> {
    let (resp_tag, resp_body, _) = read_der_tlv(tsr_der)?;
    if resp_tag != 0x30 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSR root is not an ASN.1 SEQUENCE"),
        });
    }

    // 1. PKIStatusInfo ::= SEQUENCE { status INTEGER, ... }
    let (status_seq_tag, status_seq_body, after_status) = read_der_tlv(resp_body)?;
    if status_seq_tag != 0x30 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSR missing PKIStatusInfo SEQUENCE"),
        });
    }
    let (int_tag, int_val, _) = read_der_tlv(status_seq_body)?;
    if int_tag != 0x02 || int_val.is_empty() {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("PKIStatusInfo missing status INTEGER"),
        });
    }
    let pki_status = int_val[int_val.len() - 1];
    if pki_status != 0 && pki_status != 1 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: format!("TSA rejected timestamp request (PKIStatus={pki_status})"),
        });
    }

    // 2. Locate `OID id-ct-TSTInfo` inside `timeStampToken` SignedData -> encapContentInfo
    let tst_info_der =
        locate_tst_info_der(after_status).ok_or_else(|| AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSR does not contain an embedded RFC 3161 TSTInfo structure"),
        })?;

    // 3. Parse TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
    let (tst_tag, tst_body, _) = read_der_tlv(tst_info_der)?;
    if tst_tag != 0x30 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo is not an ASN.1 SEQUENCE"),
        });
    }

    let (v_tag, _, rest) = read_der_tlv(tst_body)?; // version INTEGER
    if v_tag != 0x02 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo missing version INTEGER"),
        });
    }
    let (pol_tag, _, rest) = read_der_tlv(rest)?; // policy OID
    if pol_tag != 0x06 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo missing policy OID"),
        });
    }
    let (mi_tag, mi_body, rest) = read_der_tlv(rest)?; // messageImprint SEQUENCE
    if mi_tag != 0x30 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo missing messageImprint SEQUENCE"),
        });
    }

    // Inside messageImprint: hashAlgorithm SEQUENCE { algorithm OID, ... }, hashedMessage OCTET STRING
    let (alg_tag, alg_body, mi_rest) = read_der_tlv(mi_body)?;
    if alg_tag != 0x30 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("messageImprint missing hashAlgorithm SEQUENCE"),
        });
    }
    let (oid_tag, oid_val, _) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 || oid_val != OID_SHA256 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("RFC 3161 messageImprint hashAlgorithm is not SHA-256"),
        });
    }
    let (hash_tag, hash_val, _) = read_der_tlv(mi_rest)?;
    if hash_tag != 0x04 || hash_val.len() != 32 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from(
                "RFC 3161 messageImprint hashedMessage is not a 32-byte OCTET STRING",
            ),
        });
    }
    let imprint_hex = hex::encode(hash_val);

    let (ser_tag, _, rest) = read_der_tlv(rest)?; // serialNumber INTEGER
    if ser_tag != 0x02 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo missing serialNumber INTEGER"),
        });
    }
    let (gt_tag, gt_val, _) = read_der_tlv(rest)?; // genTime GeneralizedTime (0x18)
    if gt_tag != 0x18 {
        return Err(AuditError::Rfc3161VerificationFailed {
            reason: String::from("TSTInfo missing genTime GeneralizedTime"),
        });
    }
    let gen_time_utc = String::from_utf8_lossy(gt_val).to_string();

    Ok((pki_status, imprint_hex, gen_time_utc))
}

/// Recursively walks DER containers in `timeStampToken` to find `encapContentInfo` for `id-ct-TSTInfo`
/// and returns the inner `TSTInfo` DER bytes.
fn locate_tst_info_der(mut slice: &[u8]) -> Option<&[u8]> {
    while !slice.is_empty() {
        let Ok((tag, val, rest)) = read_der_tlv(slice) else {
            return None;
        };
        if tag == 0x06 && val == OID_ID_CT_TSTINFO {
            // Next sibling should be `[0] EXPLICIT OCTET STRING` containing TSTInfo
            let (ctx_tag, ctx_val, _) = read_der_tlv(rest).ok()?;
            if ctx_tag == 0xA0 {
                let (oct_tag, oct_val, _) = read_der_tlv(ctx_val).ok()?;
                if oct_tag == 0x04 {
                    return Some(oct_val);
                }
            }
        }
        // Recurse into constructed tags (bit 5 = 0x20: SEQUENCE, SET, context-specific constructed)
        if (tag & 0x20) != 0 {
            if let Some(found) = locate_tst_info_der(val) {
                return Some(found);
            }
        }
        slice = rest;
    }
    None
}
