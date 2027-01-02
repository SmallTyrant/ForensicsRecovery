#![forbid(unsafe_code)]

//! Phase 4 CLI & End-to-End Forensic Orchestration (`list-devices`, `acquire`, `clone`, `scan`, `recover`, `verify-audit`).

pub mod exporters;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use forensic_audit::{
    compute_file_sha256, current_binary_sha256, current_utc_iso8601, sign_manifest,
    verify_chain_with_manifest, verify_exported_files_on_disk, verify_manifest_signature,
    verify_rfc3161_tsr, write_rfc3161_query_for_file, AuditError, AuditLogger, AuditSessionConfig,
    CaseManifest, Ed25519KeyPair, ToolEnvironment, ACTION_SESSION_END,
};
use forensic_carver::{carve_device_to_dir, CarveScope, CarverConfig, CarverError};
use forensic_core::{
    sanitize_output_filename, ArtifactRecord, BlockDevice, ByteRange, ForensicError,
    StructuralCheckState,
};
use forensic_fs::{detect_adapter, detect_adapter_with_mapfile, FsError, MapfileRecoveryReader};
use forensic_io::{
    acquire_image, clone_disk_to_disk, compute_target_fingerprint_token, enumerate_raw_disks,
    is_linux_whole_disk_name, is_macos_raw_whole_disk_name, is_windows_physical_drive_path,
    open_forensic_image_or_file, probe_os_device_write_protection, validate_output_isolation,
    AcquireConfig, CloneConfig, FileCloneTarget, IoError, Mapfile, OsWriteProtectionStatus,
    RawDiskDevice, TailHandlingPolicy,
};
use forensic_partition::{analyze_disk_partitions, HuntMode, PartitionError, PartitionSliceDevice};
use serde::Serialize;
use thiserror::Error;

use crate::exporters::{
    export_artifacts_csv, export_artifacts_jsonl, export_artifacts_sqlite,
    export_court_certificate_html, format_provenance_and_legal_footer, CourtCertificateMeta,
};

#[derive(Debug, Error)]
pub enum CliError {
    #[error("core error: {0}")]
    Core(#[from] ForensicError),

    #[error("audit error: {0}")]
    Audit(#[from] AuditError),

    #[error("I/O engine error: {0}")]
    IoEngine(#[from] IoError),

    #[error("partition analysis error: {0}")]
    Partition(#[from] PartitionError),

    #[error("file system error: {0}")]
    Fs(#[from] FsError),

    #[error("carver error: {0}")]
    Carver(#[from] CarverError),

    #[error("SQLite export error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("host file I/O error: {0}")]
    HostIo(#[from] std::io::Error),

    #[error("JSON parse/format error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid CLI invocation: {0}")]
    InvalidUsage(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliCarveScope {
    Unallocated,
    Full,
}

#[derive(Debug, Parser)]
#[command(
    name = "forensic-cli",
    version = forensic_audit::TOOL_VERSION,
    about = "Forensic Data Recovery Suite (Read-Only Acquisition, Recovery, Carving & Cryptographic Audit)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Lists connected physical disks with model, capacity, serial, and 8-char confirmation fingerprint token.
    ListDevices,

    /// Generates a persistent examiner Ed25519 keypair (`<output>` secret key + `<output>.pub` public key).
    /// Accepts either `--output <KEY_FILE>` or `--out-dir <DIRECTORY>` (writes `examiner.key` + `examiner.key.pub`).
    Keygen {
        #[arg(long, required_unless_present = "out_dir")]
        output: Option<PathBuf>,
        #[arg(long, conflicts_with = "output")]
        out_dir: Option<PathBuf>,
    },

    /// Generates a standard RFC 3161 SHA-256 Timestamp Query (`.tsq`) for a sealed `CaseManifest` file.
    TsaQuery {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },

    /// Acquires a read-only source disk/image into single or split RAW (.dd/.001...) + sidecars (.manifest.json, .mapfile.json, .sha256).
    Acquire {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        split_bytes: Option<u64>,
        #[arg(long)]
        verify_after_write: bool,
        #[arg(long, default_value = "examiner")]
        operator: String,
        #[arg(long, default_value = "CASE-001")]
        case_id: String,
        #[arg(long, default_value = "EVID-001")]
        evidence_id: String,
        #[arg(long)]
        write_blocker_used: bool,
        /// Optional path to a persistent examiner Ed25519 64-char hex secret key file.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },

    /// Clones a read-only source onto a target device/file verified by 8-char `--confirm-target-id` and mandatory Read-back verification.
    Clone {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        confirm_target_id: String,
        #[arg(long, default_value = "examiner")]
        operator: String,
        #[arg(long, default_value = "CASE-001")]
        case_id: String,
        #[arg(long, default_value = "EVID-CLONE-001")]
        evidence_id: String,
        #[arg(long)]
        metadata_dir: Option<PathBuf>,
        #[arg(long)]
        wipe_tail: bool,
        /// Optional path to a persistent examiner Ed25519 64-char hex secret key file.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },

    /// Scans an image or disk for MBR/EBR, Primary/Backup GPT, or hunted VBR/Superblocks (`--deep-sector-scan`).
    Scan {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        deep_sector_scan: bool,
    },

    /// Recovers active, deleted, and optionally carved files to `<output-dir>/files/` and exports CSV/JSONL/SQLite + sealed CaseManifest.
    Recover {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        mapfile: Option<PathBuf>,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        carve: bool,
        #[arg(long, value_enum, default_value_t = CliCarveScope::Unallocated)]
        carve_scope: CliCarveScope,
        #[arg(long)]
        export_csv: Option<PathBuf>,
        #[arg(long)]
        export_jsonl: Option<PathBuf>,
        #[arg(long)]
        export_sqlite: Option<PathBuf>,
        #[arg(long, default_value = "examiner")]
        operator: String,
        #[arg(long, default_value = "CASE-001")]
        case_id: String,
        #[arg(long, default_value = "EVID-001")]
        evidence_id: String,
        /// Optional path to a persistent examiner Ed25519 64-char hex secret key file.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },

    /// Verifies an append-only `.jsonl` hash-chain audit log against its sealed `CaseManifest`
    /// (and optional Ed25519 `--pubkey` and RFC 3161 `--tsr` / `--tsa-ca`).
    VerifyAudit {
        #[arg(long)]
        audit_log: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional RFC 3161 `.tsr` timestamp response token sealing `manifest`.
        #[arg(long)]
        tsr: Option<PathBuf>,
        /// Optional TSA Root/Intermediate CA PEM bundle for full X.509 signature verification of `--tsr`.
        #[arg(long)]
        tsa_ca: Option<PathBuf>,
    },
}

fn looks_like_os_raw_device(path: &Path) -> bool {
    let s = path.display().to_string();
    if is_windows_physical_drive_path(&s) {
        return true;
    }
    if let Some(name) = s.strip_prefix("/dev/") {
        if is_linux_whole_disk_name(name) || is_macos_raw_whole_disk_name(name) {
            return true;
        }
    }
    false
}

fn open_readonly_source_device(path: &Path) -> Result<Box<dyn BlockDevice>, CliError> {
    if looks_like_os_raw_device(path) {
        let s = path.display().to_string();
        let raw = RawDiskDevice::open_readonly(&s)?;
        Ok(Box::new(raw))
    } else {
        let img_dev = open_forensic_image_or_file(path)?;
        Ok(img_dev)
    }
}

fn current_tool_env() -> Result<ToolEnvironment, CliError> {
    let bin_sha = current_binary_sha256()?;
    Ok(ToolEnvironment::capture("forensic-cli", bin_sha))
}

#[derive(Serialize)]
struct ArtifactAuditPayload {
    artifact_id: String,
    discovery_method: String,
    original_path: String,
    sanitized_output_name: String,
    status: String,
    coverage_bps: u16,
    recovered_bytes: u64,
    sha256_recovered: Option<String>,
}

#[derive(Serialize)]
struct ExportFileAuditPayload {
    format: String,
    path: String,
    sha256: String,
    record_count: usize,
}

#[derive(Serialize)]
struct RecoverEndAuditPayload {
    total_artifacts: usize,
    carve_enabled: bool,
    carve_scope: String,
    source_image_sha256: Option<String>,
    key_mode: String,
}

/// Executes a parsed [`Cli`] command and returns its formatted human-readable report string.
pub fn execute_cli(cli: Cli, raw_cli_args: Vec<String>) -> Result<String, CliError> {
    let env_info = current_tool_env()?;
    let footer = format_provenance_and_legal_footer(&env_info);

    match cli.command {
        Commands::ListDevices => {
            let disks = enumerate_raw_disks()?;
            let mut out = String::from("=== Connected Physical Storage Devices ===\n");
            if disks.is_empty() {
                out.push_str("(No accessible raw physical devices detected)\n");
            } else {
                for d in &disks {
                    let id = d.to_target_identity();
                    let token = compute_target_fingerprint_token(&id);
                    let serial_str = d.serial.as_deref().unwrap_or("none");
                    out.push_str(&format!(
                        "- Device: {} | Model: {} | Size: {} bytes | Sector: {}B | Serial: {} | ConfirmToken: {}\n",
                        d.device_path, d.model, d.size_bytes, d.sector_size, serial_str, token
                    ));
                }
            }
            out.push_str(&footer);
            Ok(out)
        }

        Commands::Keygen { output, out_dir } => {
            let resolved_output = match (output, out_dir) {
                (Some(p), None) => {
                    if p.is_dir() {
                        p.join("examiner.key")
                    } else {
                        p
                    }
                }
                (None, Some(dir)) => {
                    fs::create_dir_all(&dir)?;
                    dir.join("examiner.key")
                }
                (Some(p), Some(_)) => p,
                (None, None) => {
                    return Err(CliError::InvalidUsage(String::from(
                        "either --output <FILE> or --out-dir <DIR> must be specified",
                    )));
                }
            };
            if let Some(parent) = resolved_output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let kp = Ed25519KeyPair::generate()?;
            let secret_hex = kp.secret_key_hex();
            let pub_hex = kp.public_key_hex();
            fs::write(&resolved_output, format!("{secret_hex}\n"))?;
            let mut pub_os = resolved_output.as_os_str().to_os_string();
            pub_os.push(".pub");
            let pub_path = PathBuf::from(pub_os);
            fs::write(&pub_path, format!("{pub_hex}\n"))?;

            let mut out = String::from("=== Persistent Examiner Ed25519 Keypair Generated ===\n");
            out.push_str(&format!(
                "Secret Key File (KEEP PRIVATE): {}\n",
                resolved_output.display()
            ));
            out.push_str(&format!(
                "Public Key File (SHARE/REGISTER): {}\n",
                pub_path.display()
            ));
            out.push_str(&format!("Public Key Hex: {pub_hex}\n"));
            out.push_str(&footer);
            Ok(out)
        }

        Commands::TsaQuery { manifest, output } => {
            let manifest_sha = write_rfc3161_query_for_file(&manifest, &output)?;
            let mut out = String::from("=== RFC 3161 Timestamp Query (.tsq) Generated ===\n");
            out.push_str(&format!("Target Manifest: {}\n", manifest.display()));
            out.push_str(&format!("Manifest SHA-256: {manifest_sha}\n"));
            out.push_str(&format!("TSQ Output File: {}\n", output.display()));
            out.push_str("Submit to a public RFC 3161 TSA (example FreeTSA):\n");
            out.push_str(&format!(
                "  curl -H \"Content-Type: application/timestamp-query\" --data-binary \"@{}\" https://freetsa.org/tsr -o \"{}.tsr\"\n",
                output.display(),
                manifest.display()
            ));
            out.push_str(&footer);
            Ok(out)
        }

        Commands::Acquire {
            source,
            output,
            split_bytes,
            verify_after_write,
            operator,
            case_id,
            evidence_id,
            write_blocker_used,
            signing_key_file,
        } => {
            let src_dev = open_readonly_source_device(&source)?;
            let os_wp = probe_os_device_write_protection(&source.display().to_string());
            let wp_warning =
                if write_blocker_used && os_wp == OsWriteProtectionStatus::WritableMedia {
                    "; WARNING_DECLARED_BLOCKER_BUT_OS_REPORTS_WRITABLE"
                } else {
                    ""
                };
            let signing_key = match signing_key_file {
                Some(ref p) => Some(Ed25519KeyPair::from_secret_file(p)?),
                None => None,
            };

            let mut cfg = AcquireConfig::new(case_id, evidence_id, operator, output);
            cfg.source_path_hint = Some(source);
            cfg.split_size_bytes = split_bytes;
            cfg.verify_after_write = verify_after_write;
            cfg.cli_args = raw_cli_args;
            cfg.signing_key = signing_key;
            cfg.notes = Some(format!(
                "hardware_write_blocker_declared={write_blocker_used}; os_write_protection_probe={}{wp_warning}",
                os_wp.as_str()
            ));

            let report = acquire_image(src_dev.as_ref(), cfg)?;
            let mut out = String::from("=== Forensic Image Acquisition Complete ===\n");
            out.push_str(&format!("Total Bytes: {}\n", report.total_bytes));
            out.push_str(&format!("Segments Written: {}\n", report.image_paths.len()));
            out.push_str(&format!(
                "Write-Protection Probe: {} (UserDeclared={}{wp_warning})\n",
                os_wp.as_str(),
                write_blocker_used
            ));
            out.push_str(&format!(
                "Pass 1 Bad Bytes: {} | Pass 2 Patched Bytes: {} | Remaining Bad Bytes: {}\n",
                report.pass1_bad_bytes, report.pass2_patched_bytes, report.final_bad_bytes
            ));
            out.push_str(&format!(
                "Hash Method: {:?} (FinalVerificationPass={})\n",
                report.hash_method, report.final_verification_pass_executed
            ));
            out.push_str(&format!("SHA-256: {}\n", report.final_digests.sha256));
            out.push_str(&format!("MD5:     {}\n", report.final_digests.md5));
            out.push_str(&format!("BLAKE3:  {}\n", report.final_digests.blake3));
            out.push_str(&format!(
                "Manifest: {}\nMapfile:  {}\nAuditLog: {}\n",
                report.manifest_path.display(),
                report.mapfile_path.display(),
                report.audit_log_path.display()
            ));
            out.push_str(&footer);
            Ok(out)
        }

        Commands::Clone {
            source,
            target,
            confirm_target_id,
            operator,
            case_id,
            evidence_id,
            metadata_dir,
            wipe_tail,
            signing_key_file,
        } => {
            if looks_like_os_raw_device(&target) {
                return Err(CliError::InvalidUsage(String::from(
                    "direct OS physical disk target writes must use locked raw target handles; regular file targets are supported directly",
                )));
            }
            let src_dev = open_readonly_source_device(&source)?;
            if !target.exists() {
                return Err(CliError::InvalidUsage(format!(
                    "clone target '{}' must exist so its capacity and fingerprint token can be verified",
                    target.display()
                )));
            }
            // Open existing target in-place without truncating or loading the file into RAM
            let mut clone_target = FileCloneTarget::open_existing(
                &target,
                "FileBackedTarget",
                None,
                src_dev.sector_size(),
            )?;

            let meta_dir = metadata_dir.unwrap_or_else(|| {
                target
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join("clone_metadata")
            });
            let mut cfg =
                CloneConfig::new(case_id, evidence_id, operator, confirm_target_id, meta_dir);
            cfg.source_path_hint = Some(source);
            cfg.cli_args = raw_cli_args;
            cfg.signing_key = match signing_key_file {
                Some(ref p) => Some(Ed25519KeyPair::from_secret_file(p)?),
                None => None,
            };
            cfg.tail_policy = if wipe_tail {
                TailHandlingPolicy::ZeroWiped
            } else {
                TailHandlingPolicy::Untouched
            };

            let report = clone_disk_to_disk(src_dev.as_ref(), &mut clone_target, cfg)?;
            let mut out = String::from("=== Forensic Disk-to-Disk Clone Complete ===\n");
            out.push_str(&format!(
                "Confirmed Target Fingerprint: {}\n",
                report.confirmed_fingerprint_token
            ));
            out.push_str(&format!(
                "Original Size: {} bytes | Target Size: {} bytes | Tail: {:?} ({} bytes)\n",
                report.original_size_bytes,
                report.target_size_bytes,
                report.tail_status,
                report.tail_bytes
            ));
            out.push_str(&format!(
                "Read-Back Verified: {} | SHA-256: {}\n",
                report.readback_verified, report.readback_digests.sha256
            ));
            out.push_str(&footer);
            Ok(out)
        }

        Commands::Scan {
            input,
            deep_sector_scan,
        } => {
            let dev = open_readonly_source_device(&input)?;
            let hunt_mode = if deep_sector_scan {
                HuntMode::Deep512B
            } else {
                HuntMode::FastAligned1MiB
            };
            let analysis = analyze_disk_partitions(dev.as_ref(), hunt_mode, deep_sector_scan)?;

            let mut out = String::from("=== Forensic Partition & Volume Scan Report ===\n");
            out.push_str(&format!(
                "Input: {} ({} bytes, sector={}B)\n",
                input.display(),
                dev.size_bytes(),
                dev.sector_size()
            ));

            if let Some(ref gpt) = analysis.gpt {
                out.push_str(&format!(
                    "GPT Status: {:?} (Disk GUID: {})\n",
                    gpt.health, gpt.authoritative_header.disk_guid
                ));
            }
            if let Some(ref mbr) = analysis.mbr {
                out.push_str(&format!(
                    "MBR Signature: 0x{:08X} (ProtectiveGPT={}, EbrLoopDetected={})\n",
                    mbr.disk_signature, mbr.has_gpt_protective_partition, mbr.ebr_loop_detected
                ));
            }

            if analysis.partitions.is_empty() {
                if let Some(adapter) = detect_adapter(dev.as_ref())? {
                    out.push_str(&format!(
                        "- Whole-Volume FileSystem at offset 0: {}\n",
                        adapter.name()
                    ));
                } else {
                    out.push_str("(No partitions or known file systems detected)\n");
                }
            } else {
                for p in &analysis.partitions {
                    let fs_label = PartitionSliceDevice::new(
                        dev.as_ref(),
                        p.start_offset_bytes,
                        p.size_bytes,
                        "scan",
                    )
                    .ok()
                    .and_then(|slice| detect_adapter(&slice).ok().flatten())
                    .map_or_else(
                        || String::from("Unrecognized/Raw"),
                        |a| String::from(a.name()),
                    );

                    out.push_str(&format!(
                        "- Partition #{}: scheme={:?} | offset={} | size={} | type={} | detected_fs={} | confidence={}/100\n",
                        p.index,
                        p.source_scheme,
                        p.start_offset_bytes,
                        p.size_bytes,
                        p.type_label,
                        fs_label,
                        p.confidence_score
                    ));
                }
            }

            for enc in &analysis.encrypted_volumes {
                match enc.partition_index {
                    Some(idx) => out.push_str(&format!(
                        "- [ENCRYPTED] Partition #{idx} at offset {}: {} ({})\n",
                        enc.offset_bytes,
                        enc.scheme.display_name(),
                        enc.guidance
                    )),
                    None => out.push_str(&format!(
                        "- [ENCRYPTED] Volume at offset {}: {} ({})\n",
                        enc.offset_bytes,
                        enc.scheme.display_name(),
                        enc.guidance
                    )),
                }
            }

            out.push_str(&footer);
            Ok(out)
        }

        Commands::Recover {
            input,
            mapfile,
            output_dir,
            carve,
            carve_scope,
            export_csv,
            export_jsonl,
            export_sqlite,
            operator,
            case_id,
            evidence_id,
            signing_key_file,
        } => {
            let dev = open_readonly_source_device(&input)?;
            let source_image_sha256 = if !looks_like_os_raw_device(&input) && input.is_file() {
                Some(compute_file_sha256(&input)?)
            } else {
                None
            };
            let (session_kp, key_mode_code, key_mode_label) = match signing_key_file {
                Some(ref key_path) => (
                    Ed25519KeyPair::from_secret_file(key_path)?,
                    "persistent_examiner_key",
                    "Persistent Examiner Key (사전 등록 감정인 개인키)",
                ),
                None => (
                    Ed25519KeyPair::generate()?,
                    "ephemeral_session_key",
                    "Ephemeral Session Key (세션 일회용 키 — 현장 공증/봉인 필요)",
                ),
            };
            let session_pubkey_hex = session_kp.public_key_hex();

            // Enforce source/output isolation on output_dir and all export files BEFORE writing anything
            validate_output_isolation(dev.device_id(), Some(&input), &output_dir)?;
            for opt_export in [&export_csv, &export_jsonl, &export_sqlite]
                .into_iter()
                .flatten()
            {
                validate_output_isolation(dev.device_id(), Some(&input), opt_export)?;
            }

            fs::create_dir_all(&output_dir)?;

            // Load explicit `--mapfile` or auto-discover `<input>.mapfile.json`
            let auto_mapfile_candidate = {
                let mut os = input.as_os_str().to_os_string();
                os.push(".mapfile.json");
                PathBuf::from(os)
            };
            let loaded_mapfile: Option<Arc<Mapfile>> = match mapfile {
                Some(ref mf_path) => Some(Arc::new(Mapfile::load_json(mf_path)?)),
                None if auto_mapfile_candidate.exists() => {
                    Some(Arc::new(Mapfile::load_json(&auto_mapfile_candidate)?))
                }
                None => None,
            };

            let audit_log_path = output_dir.join("recover.audit.jsonl");
            let manifest_path = output_dir.join("recover.manifest.json");
            let summary_report_path = output_dir.join("recovery_summary.txt");

            let mut audit = AuditLogger::start_session(
                &audit_log_path,
                AuditSessionConfig {
                    case_id: case_id.clone(),
                    evidence_id: evidence_id.clone(),
                    operator: operator.clone(),
                    tool_name: String::from("forensic-cli"),
                    binary_sha256: env_info.binary_sha256.clone(),
                    cli_args: raw_cli_args,
                    start_timestamp_utc: current_utc_iso8601(),
                },
            )?;

            let mut all_artifacts: Vec<ArtifactRecord> = Vec::new();
            let mut allocated_ranges: Vec<ByteRange> = Vec::new();
            let mut exported_artifact_hashes: BTreeMap<String, String> = BTreeMap::new();
            let mut next_artifact_seq: u64 = 1;

            // Determine volumes to mount: discovered partitions, or whole image at offset 0 if superfloppy
            let analysis = analyze_disk_partitions(dev.as_ref(), HuntMode::FastAligned1MiB, false)?;
            let volume_targets: Vec<(u64, u64)> = if analysis.partitions.is_empty() {
                vec![(0, dev.size_bytes())]
            } else {
                // Exclude partition table header LBA 0..34 when carving unallocated
                let pt_guard = (34 * u64::from(dev.sector_size())).min(dev.size_bytes());
                if pt_guard > 0 {
                    allocated_ranges.push(ByteRange::new(0, pt_guard));
                }
                analysis
                    .partitions
                    .iter()
                    .filter_map(|p| {
                        let clamped_end = p.end_offset_exclusive().min(dev.size_bytes());
                        if clamped_end > p.start_offset_bytes {
                            Some((p.start_offset_bytes, clamped_end - p.start_offset_bytes))
                        } else {
                            None
                        }
                    })
                    .collect()
            };

            forensic_core::report_progress_bps(500);
            let fs_end_bps: u16 = if carve { 4500 } else { 9200 };
            let total_vols = volume_targets.len().max(1) as u64;
            for (vol_idx, (part_base, part_len)) in volume_targets.into_iter().enumerate() {
                forensic_core::check_io_interrupted()?;
                let vol_start_bps =
                    500 + (((vol_idx as u64) * u64::from(fs_end_bps - 500)) / total_vols) as u16;
                let vol_end_bps = 500
                    + ((((vol_idx as u64) + 1) * u64::from(fs_end_bps - 500)) / total_vols) as u16;
                let slice =
                    PartitionSliceDevice::new(dev.as_ref(), part_base, part_len, "recover-vol")?;

                let Some(adapter_box) =
                    detect_adapter_with_mapfile(&slice, loaded_mapfile.clone(), part_base)?
                else {
                    continue;
                };

                let entries = adapter_box.scan_entries(&slice)?;
                let reader = MapfileRecoveryReader::new(
                    &slice,
                    adapter_box.as_ref(),
                    loaded_mapfile.as_deref(),
                    part_base,
                );

                // Reserve filesystem header / FAT / root metadata area before earliest discovered data extent
                let min_data_off = entries
                    .iter()
                    .flat_map(|e| e.physical_extents.iter().map(|ex| ex.physical_offset))
                    .min()
                    .unwrap_or(0);
                if min_data_off > 0 {
                    allocated_ranges.push(ByteRange::new(part_base, min_data_off));
                }

                let total_entries = entries.len() as u64;
                for (entry_idx, entry) in entries.iter().enumerate() {
                    forensic_core::check_io_interrupted()?;
                    forensic_core::report_progress_stage(
                        vol_start_bps,
                        vol_end_bps,
                        (entry_idx as u64) + 1,
                        total_entries,
                    );
                    if !entry.is_deleted {
                        for ex in &entry.physical_extents {
                            allocated_ranges.push(ByteRange::new(
                                part_base.saturating_add(ex.physical_offset),
                                ex.length_bytes,
                            ));
                        }
                    }

                    let artifact_id = format!("ART-{next_artifact_seq:06}");
                    next_artifact_seq = next_artifact_seq.saturating_add(1);

                    let sanitized_name = sanitize_output_filename(&artifact_id, &entry.file_name);
                    let rec = reader.recover_entry_to_dir(
                        &artifact_id,
                        entry,
                        &output_dir,
                        StructuralCheckState::Unverified,
                    )?;

                    if let (Some(ref local_p), Some(ref sha)) =
                        (&rec.recovered_local_path, &rec.sha256_recovered)
                    {
                        if Path::new(local_p).exists() {
                            exported_artifact_hashes
                                .insert(format!("files/{sanitized_name}"), sha.clone());
                        }
                    }

                    audit.append_event(
                        current_utc_iso8601(),
                        "ARTIFACT_RECOVERED",
                        &ArtifactAuditPayload {
                            artifact_id: rec.artifact_id.clone(),
                            discovery_method: rec.discovery_method.clone(),
                            original_path: rec.original_path.clone(),
                            sanitized_output_name: sanitized_name,
                            status: String::from(rec.status.code()),
                            coverage_bps: rec.coverage_bps,
                            recovered_bytes: rec.recovered_bytes,
                            sha256_recovered: rec.sha256_recovered.clone(),
                        },
                    )?;

                    all_artifacts.push(rec);
                }
            }

            if carve {
                let scope = match carve_scope {
                    CliCarveScope::Full => CarveScope::Full,
                    CliCarveScope::Unallocated => CarveScope::Unallocated {
                        excluded_ranges: allocated_ranges,
                    },
                };
                let carver_cfg = CarverConfig {
                    scope,
                    starting_artifact_seq: next_artifact_seq,
                    ..CarverConfig::default()
                };

                let carve_rep = carve_device_to_dir(
                    dev.as_ref(),
                    loaded_mapfile.as_deref(),
                    &output_dir,
                    &carver_cfg,
                )?;

                for rec in carve_rep.artifacts {
                    let sanitized_name = sanitize_output_filename(&rec.artifact_id, &rec.file_name);
                    if let (Some(ref local_p), Some(ref sha)) =
                        (&rec.recovered_local_path, &rec.sha256_recovered)
                    {
                        if Path::new(local_p).exists() {
                            exported_artifact_hashes
                                .insert(format!("files/{sanitized_name}"), sha.clone());
                        }
                    }

                    audit.append_event(
                        current_utc_iso8601(),
                        "ARTIFACT_CARVED",
                        &ArtifactAuditPayload {
                            artifact_id: rec.artifact_id.clone(),
                            discovery_method: rec.discovery_method.clone(),
                            original_path: rec.original_path.clone(),
                            sanitized_output_name: sanitized_name,
                            status: String::from(rec.status.code()),
                            coverage_bps: rec.coverage_bps,
                            recovered_bytes: rec.recovered_bytes,
                            sha256_recovered: rec.sha256_recovered.clone(),
                        },
                    )?;

                    all_artifacts.push(rec);
                }
            }

            // Export CSV / JSONL / SQLite and bind each exported file's SHA-256 into AuditLogger & CaseManifest!
            if let Some(ref csv_path) = export_csv {
                export_artifacts_csv(csv_path, &all_artifacts)?;
                let sha = compute_file_sha256(csv_path)?;
                let key = csv_path
                    .file_name()
                    .map(|n| format!("exports/{}", n.to_string_lossy()))
                    .unwrap_or_else(|| csv_path.display().to_string());
                exported_artifact_hashes.insert(key, sha.clone());
                audit.append_event(
                    current_utc_iso8601(),
                    "EXPORT_CSV_SEALED",
                    &ExportFileAuditPayload {
                        format: String::from("csv"),
                        path: csv_path.display().to_string(),
                        sha256: sha,
                        record_count: all_artifacts.len(),
                    },
                )?;
            }

            if let Some(ref jsonl_path) = export_jsonl {
                export_artifacts_jsonl(jsonl_path, &all_artifacts)?;
                let sha = compute_file_sha256(jsonl_path)?;
                let key = jsonl_path
                    .file_name()
                    .map(|n| format!("exports/{}", n.to_string_lossy()))
                    .unwrap_or_else(|| jsonl_path.display().to_string());
                exported_artifact_hashes.insert(key, sha.clone());
                audit.append_event(
                    current_utc_iso8601(),
                    "EXPORT_JSONL_SEALED",
                    &ExportFileAuditPayload {
                        format: String::from("jsonl"),
                        path: jsonl_path.display().to_string(),
                        sha256: sha,
                        record_count: all_artifacts.len(),
                    },
                )?;
            }

            if let Some(ref sqlite_path) = export_sqlite {
                export_artifacts_sqlite(sqlite_path, &all_artifacts, &case_id, &env_info)?;
                let sha = compute_file_sha256(sqlite_path)?;
                let key = sqlite_path
                    .file_name()
                    .map(|n| format!("exports/{}", n.to_string_lossy()))
                    .unwrap_or_else(|| sqlite_path.display().to_string());
                exported_artifact_hashes.insert(key, sha.clone());
                audit.append_event(
                    current_utc_iso8601(),
                    "EXPORT_SQLITE_SEALED",
                    &ExportFileAuditPayload {
                        format: String::from("sqlite"),
                        path: sqlite_path.display().to_string(),
                        sha256: sha,
                        record_count: all_artifacts.len(),
                    },
                )?;
            }

            // Build human-readable summary report with mandatory Tool/OS provenance & Legal Scope Notice at bottom
            let mut status_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
            for rec in &all_artifacts {
                let entry = status_counts.entry(rec.status.code()).or_insert(0);
                *entry += 1;
            }

            let mut summary = String::from("=== Forensic Recovery Summary Report ===\n");
            summary.push_str(&format!(
                "Case ID: {case_id} | Evidence ID: {evidence_id} | Operator: {operator}\n"
            ));
            summary.push_str(&format!("Source Input: {}\n", input.display()));
            summary.push_str(&format!("Output Directory: {}\n", output_dir.display()));
            summary.push_str(&format!(
                "Total Artifacts Cataloged: {}\n",
                all_artifacts.len()
            ));
            for (code, cnt) in &status_counts {
                summary.push_str(&format!("  - {code}: {cnt}\n"));
            }
            summary.push_str(&footer);

            fs::write(&summary_report_path, &summary)?;
            let summary_sha = compute_file_sha256(&summary_report_path)?;
            exported_artifact_hashes.insert(String::from("recovery_summary.txt"), summary_sha);

            // Generate A4 print-ready Court / Evidence Hash Certificate (`evidence_certificate.html`) and seal its SHA-256
            let cert_html_path = output_dir.join("evidence_certificate.html");
            let cert_utc = current_utc_iso8601();
            let src_desc = input.display().to_string();
            let audit_head_seq = audit.last_seq();
            let audit_head_before_cert = audit.last_event_hash().to_string();
            export_court_certificate_html(
                &cert_html_path,
                &CourtCertificateMeta {
                    case_id: &case_id,
                    evidence_id: &evidence_id,
                    operator: &operator,
                    source_description: &src_desc,
                    source_sha256: source_image_sha256.as_deref(),
                    manifest_pubkey_hex: Some(&session_pubkey_hex),
                    key_mode_label: Some(key_mode_label),
                    audit_chain_head_seq: Some(audit_head_seq),
                    audit_chain_head_hash: Some(&audit_head_before_cert),
                    generated_at_utc: &cert_utc,
                    env_info: &env_info,
                },
                &all_artifacts,
            )?;
            let cert_sha = compute_file_sha256(&cert_html_path)?;
            exported_artifact_hashes
                .insert(String::from("evidence_certificate.html"), cert_sha.clone());
            audit.append_event(
                cert_utc,
                "EXPORT_CERTIFICATE_SEALED",
                &ExportFileAuditPayload {
                    format: String::from("html_certificate"),
                    path: cert_html_path.display().to_string(),
                    sha256: cert_sha,
                    record_count: all_artifacts.len(),
                },
            )?;

            let scope_label = match carve_scope {
                CliCarveScope::Unallocated => "unallocated",
                CliCarveScope::Full => "full",
            };
            audit.append_event(
                current_utc_iso8601(),
                ACTION_SESSION_END,
                &RecoverEndAuditPayload {
                    total_artifacts: all_artifacts.len(),
                    carve_enabled: carve,
                    carve_scope: String::from(scope_label),
                    source_image_sha256: source_image_sha256.clone(),
                    key_mode: String::from(key_mode_code),
                },
            )?;

            let notes_line = match &source_image_sha256 {
                Some(sha) => format!(
                    "Recovered {} artifacts; source_sha256={sha}; key_mode={key_mode_code}",
                    all_artifacts.len()
                ),
                None => format!(
                    "Recovered {} artifacts; key_mode={key_mode_code}",
                    all_artifacts.len()
                ),
            };
            let mut manifest = audit.build_manifest(
                current_utc_iso8601(),
                Some(notes_line),
                exported_artifact_hashes,
            )?;
            let sig = sign_manifest(&mut manifest, &session_kp)?;
            fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
            let pubkey_path = output_dir.join("recover.manifest.json.pubkey.hex");
            fs::write(&pubkey_path, format!("{}\n", sig.public_key_hex))?;
            forensic_core::report_progress_bps(10_000);

            Ok(summary)
        }

        Commands::VerifyAudit {
            audit_log,
            manifest,
            pubkey,
            tsr,
            tsa_ca,
        } => {
            let manifest_text = fs::read_to_string(&manifest)?;
            let parsed_manifest: CaseManifest = serde_json::from_str(&manifest_text)?;

            if pubkey.is_some() || parsed_manifest.signature.is_some() {
                verify_manifest_signature(&parsed_manifest, pubkey.as_deref())?;
            }

            let report = verify_chain_with_manifest(&audit_log, &parsed_manifest)?;
            let base_dir = manifest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let verified_disk_files = verify_exported_files_on_disk(base_dir, &parsed_manifest)?;

            let tsr_summary = match tsr {
                Some(ref tsr_path) => {
                    Some(verify_rfc3161_tsr(tsr_path, &manifest, tsa_ca.as_deref())?)
                }
                None => None,
            };

            let mut out = String::from("=== Forensic Audit Chain Verification PASSED ===\n");
            out.push_str(&format!(
                "Verified Events: {} (last_seq={}, signature_verified={}, verified_files_on_disk={})\n",
                report.verified_events,
                report.last_seq,
                report.signature_verified,
                verified_disk_files
            ));
            if pubkey.is_some() {
                out.push_str(
                    "Signature Trust Mode: EXTERNAL_TRUSTED_PUBKEY (verified against caller-supplied --pubkey)\n",
                );
            } else if parsed_manifest.signature.is_some() {
                out.push_str(
                    "Signature Trust Mode: EMBEDDED_MANIFEST_PUBKEY_ONLY\n\
                     WARNING: --pubkey was not supplied; signature was verified only against the manifest's self-embedded public key (supply an independently stored trusted --pubkey to prevent rogue re-signing).\n",
                );
            } else {
                out.push_str(
                    "Signature Trust Mode: UNSIGNED (manifest contains no Ed25519 signature)\n",
                );
            }
            if let Some(tsr_info) = tsr_summary {
                out.push_str(&format!(
                    "RFC 3161 Timestamp: VERIFIED (genTime={}, imprint_sha256={}, ca_chain_verified={})\n",
                    tsr_info.gen_time_utc,
                    tsr_info.message_imprint_sha256,
                    tsr_info.ca_chain_verified
                ));
                if !tsr_info.ca_chain_verified {
                    out.push_str(
                        "WARNING: --tsa-ca was not supplied; RFC 3161 message imprint matched, pass --tsa-ca <ca.pem> to also verify X.509 TSA certificate chain.\n",
                    );
                }
            }
            out.push_str(&format!("Last Event Hash: {}\n", report.last_event_hash));
            out.push_str(&footer);
            Ok(out)
        }
    }
}

/// Convenience helper for running CLI commands from string arguments in tests or `main()`.
pub fn run_from_os_args<I, T>(args: I) -> Result<String, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let collected: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let raw_strings: Vec<String> = collected
        .iter()
        .map(|s| s.to_string_lossy().to_string())
        .collect();
    let parsed =
        Cli::try_parse_from(collected).map_err(|err| CliError::InvalidUsage(err.to_string()))?;
    execute_cli(parsed, raw_strings)
}
