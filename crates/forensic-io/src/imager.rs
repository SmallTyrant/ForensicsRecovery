#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use forensic_audit::{
    compute_file_sha256, current_binary_sha256, sign_manifest, AuditLogger, AuditSessionConfig,
    CaseManifest, Ed25519KeyPair, ToolEnvironment, ACTION_SESSION_END,
};
use forensic_core::{BlockDevice, ByteRange, ReadStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::buffer::{AlignedBuffer, DEFAULT_STREAM_BUFFER_SIZE};
use crate::cert::{export_imaging_certificate_html, ImagingCertificateMeta};
use crate::error::{IoError, IoResult};
use crate::hashing::{hash_image_files_end_to_end, MultiHashDigests, MultiHasher};
use crate::mapfile::{Mapfile, SectorState};
use crate::safety::validate_output_isolation;

/// Explains how the final image hashes recorded in the manifest/sidecars were established (`AGENTS.md` Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashDeterminationMethod {
    /// Pass 1 had 0 bad sectors and `--verify-after-write` was off; Pass 1 streaming hash is authoritative.
    Pass1Streaming,
    /// Pass 1 had 0 bad sectors and `--verify-after-write` re-read the written image and matched Pass 1.
    Pass1VerifiedAfterWrite,
    /// Bad sectors occurred in Pass 1 (and/or sectors were patched in Pass 2); Pass 1 streaming hash was
    /// discarded and the final written image was hashed end-to-end via a Final Verification Read Pass.
    FinalVerificationReadPass,
}

/// Configuration for Mode A Multi-Pass Forensic Acquisition (`BlockDevice` -> single or split RAW image + sidecars).
pub struct AcquireConfig {
    pub case_id: String,
    pub evidence_id: String,
    pub operator: String,
    /// Base destination image path (e.g., `/out/evidence.dd`).
    /// If `split_size_bytes` is `Some`, segments are created as `<output_image_path>.001`, `.002`, ...
    pub output_image_path: PathBuf,
    /// Optional filesystem path of the source image/device for strict path-containment blocking.
    pub source_path_hint: Option<PathBuf>,
    /// Pass 1 sequential read chunk size (4096B aligned, defaults to 1 MiB).
    pub chunk_size_bytes: usize,
    /// Optional segment split size in bytes (`.001`, `.002`, ...).
    pub split_size_bytes: Option<u64>,
    /// Enables Pass 2 targeted retry (`4 KiB` -> `sector_size` 512B reverse/forward) on `BadSector` ranges.
    pub enable_retry_pass: bool,
    /// Traverses 512B sectors in reverse order during Pass 2 fine scraping.
    pub retry_reverse_direction: bool,
    /// Forces a full post-write verification read pass even when Pass 1 encountered 0 bad sectors.
    pub verify_after_write: bool,
    /// Timestamp (ISO-8601 UTC) used for deterministic audit logging.
    pub timestamp_utc: String,
    /// Command-line arguments recorded in `SESSION_START` and `CaseManifest`.
    pub cli_args: Vec<String>,
    /// Optional examiner notes stored in `CaseManifest`.
    pub notes: Option<String>,
    /// Optional Ed25519 keypair to cryptographically sign `CaseManifest`.
    pub signing_key: Option<Ed25519KeyPair>,
    /// When `false` (default), mid-session and session-end audit events record real-time UTC wall-clock
    /// timestamps (`current_utc_iso8601()`). Set `true` only in deterministic unit tests.
    pub use_fixed_timestamp: bool,
}

impl AcquireConfig {
    pub fn new(
        case_id: impl Into<String>,
        evidence_id: impl Into<String>,
        operator: impl Into<String>,
        output_image_path: PathBuf,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            evidence_id: evidence_id.into(),
            operator: operator.into(),
            output_image_path,
            source_path_hint: None,
            chunk_size_bytes: DEFAULT_STREAM_BUFFER_SIZE,
            split_size_bytes: None,
            enable_retry_pass: true,
            retry_reverse_direction: true,
            verify_after_write: false,
            timestamp_utc: forensic_audit::current_utc_iso8601(),
            cli_args: vec![String::from("forensic-io"), String::from("acquire")],
            notes: None,
            signing_key: None,
            use_fixed_timestamp: false,
        }
    }

    fn current_event_timestamp(&self) -> String {
        if self.use_fixed_timestamp {
            self.timestamp_utc.clone()
        } else {
            forensic_audit::current_utc_iso8601()
        }
    }
}

/// Complete forensic result of a Mode A Multi-Pass Acquisition session.
#[derive(Debug, Clone)]
pub struct AcquireReport {
    pub image_paths: Vec<PathBuf>,
    pub manifest_path: PathBuf,
    pub mapfile_path: PathBuf,
    pub sha256_sidecar_path: PathBuf,
    pub audit_log_path: PathBuf,
    pub total_bytes: u64,
    pub pass1_bad_bytes: u64,
    pub pass2_patched_bytes: u64,
    pub pass2_patched_sectors: u64,
    pub final_bad_bytes: u64,
    pub final_bad_sector_count: u64,
    pub final_digests: MultiHashDigests,
    pub hash_method: HashDeterminationMethod,
    pub final_verification_pass_executed: bool,
    pub mapfile: Mapfile,
    pub manifest: CaseManifest,
}

fn append_extension(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn format_segment_path(base: &Path, one_based_index: usize) -> PathBuf {
    append_extension(base, &format!(".{one_based_index:03}"))
}

/// Manages sequential streaming writes and random-offset Pass 2 patching across either a single RAW file
/// or split RAW segments (`.001`, `.002`, ...).
struct ImageOutputSink {
    base_path: PathBuf,
    split_size: Option<u64>,
    segment_paths: Vec<PathBuf>,
    segment_sha256_hashers: Vec<Sha256>,
    active_writer: Option<BufWriter<File>>,
    active_seg_bytes: u64,
}

impl ImageOutputSink {
    fn create(base_path: &Path, split_size: Option<u64>, total_expected: u64) -> IoResult<Self> {
        if let Some(parent) = base_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut sink = Self {
            base_path: base_path.to_path_buf(),
            split_size,
            segment_paths: Vec::new(),
            segment_sha256_hashers: Vec::new(),
            active_writer: None,
            active_seg_bytes: 0,
        };

        // Always open the first output file/segment immediately (even if source size is 0 bytes).
        if total_expected == 0 {
            sink.rotate_next_segment()?;
        }

        Ok(sink)
    }

    fn rotate_next_segment(&mut self) -> IoResult<()> {
        if let Some(mut prev) = self.active_writer.take() {
            prev.flush()?;
            prev.get_ref().sync_data()?;
        }

        let next_idx = self.segment_paths.len() + 1;
        let seg_path = match self.split_size {
            None => self.base_path.clone(),
            Some(_) => format_segment_path(&self.base_path, next_idx),
        };

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&seg_path)?;

        self.segment_paths.push(seg_path);
        self.segment_sha256_hashers.push(Sha256::new());
        self.active_writer = Some(BufWriter::with_capacity(256 * 1024, file));
        self.active_seg_bytes = 0;
        Ok(())
    }

    fn append_sequential(&mut self, mut data: &[u8]) -> IoResult<()> {
        while !data.is_empty() {
            let need_open = match self.split_size {
                None => self.active_writer.is_none(),
                Some(limit) => self.active_writer.is_none() || self.active_seg_bytes >= limit,
            };
            if need_open {
                self.rotate_next_segment()?;
            }

            let to_write = match self.split_size {
                None => data.len(),
                Some(limit) => ((limit - self.active_seg_bytes) as usize).min(data.len()),
            };

            if let Some(writer) = self.active_writer.as_mut() {
                writer.write_all(&data[..to_write])?;
            }
            if let Some(seg_hasher) = self.segment_sha256_hashers.last_mut() {
                seg_hasher.update(&data[..to_write]);
            }

            self.active_seg_bytes = self.active_seg_bytes.saturating_add(to_write as u64);
            data = &data[to_write..];
        }
        Ok(())
    }

    fn flush_sequential(&mut self) -> IoResult<()> {
        if let Some(mut writer) = self.active_writer.take() {
            writer.flush()?;
            writer.get_ref().sync_data()?;
        }
        Ok(())
    }

    fn patch_at(&mut self, mut logical_offset: u64, mut data: &[u8]) -> IoResult<()> {
        self.flush_sequential()?;

        match self.split_size {
            None => {
                let path = self
                    .segment_paths
                    .first()
                    .ok_or_else(|| IoError::InvalidMapfile {
                        reason: String::from("no output image file exists to patch"),
                    })?;
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(false)
                    .open(path)?;
                file.seek(SeekFrom::Start(logical_offset))?;
                file.write_all(data)?;
                file.flush()?;
                file.sync_data()?;
            }
            Some(limit) => {
                while !data.is_empty() {
                    let seg_idx = (logical_offset / limit) as usize;
                    let local_off = logical_offset % limit;
                    let seg_path =
                        self.segment_paths
                            .get(seg_idx)
                            .ok_or_else(|| IoError::InvalidMapfile {
                                reason: format!(
                                    "patch offset {logical_offset} maps to missing segment index {seg_idx}"
                                ),
                            })?;
                    let can_write = ((limit - local_off) as usize).min(data.len());
                    let mut file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(false)
                        .open(seg_path)?;
                    file.seek(SeekFrom::Start(local_off))?;
                    file.write_all(&data[..can_write])?;
                    file.flush()?;
                    file.sync_data()?;

                    logical_offset = logical_offset.saturating_add(can_write as u64);
                    data = &data[can_write..];
                }
            }
        }
        Ok(())
    }

    fn finalize_pass1_segment_hashes(&mut self) -> Vec<(PathBuf, String)> {
        let hashers = std::mem::take(&mut self.segment_sha256_hashers);
        self.segment_paths
            .iter()
            .cloned()
            .zip(hashers.into_iter().map(|h| hex::encode(h.finalize())))
            .collect()
    }
}

#[derive(Serialize)]
struct AcquireStartAuditPayload {
    source_device_id: String,
    source_size_bytes: u64,
    sector_size: u32,
    output_base_path: String,
    chunk_size_bytes: usize,
    split_size_bytes: Option<u64>,
    verify_after_write: bool,
}

#[derive(Serialize)]
struct BadSectorSkipAuditPayload {
    chunk_offset: u64,
    chunk_len: usize,
    substituted_zero_bytes: u64,
    bad_ranges: Vec<ByteRange>,
}

#[derive(Serialize)]
struct Pass2RetryAuditPayload {
    initial_bad_bytes: u64,
    patched_bytes: u64,
    patched_sectors: u64,
    remaining_bad_bytes: u64,
}

#[derive(Serialize)]
struct AcquireCompleteAuditPayload {
    total_bytes: u64,
    segment_count: usize,
    hash_method: HashDeterminationMethod,
    final_verification_pass_executed: bool,
    sha256: String,
    md5: String,
    blake3: String,
    final_bad_bytes: u64,
    final_bad_sector_count: u64,
}

/// Executes Mode A Multi-Pass Forensic Imaging from read-only `source` to RAW (`.dd`/`.img` or `.001, .002...`)
/// plus `.mapfile.json`, `.sha256`, `.audit.jsonl`, and sealed `.manifest.json`.
pub fn acquire_image(
    source: &dyn BlockDevice,
    mut config: AcquireConfig,
) -> IoResult<AcquireReport> {
    let total_size = source.size_bytes();
    let sector_size = source.sector_size();
    if sector_size == 0 {
        return Err(IoError::InvalidMapfile {
            reason: String::from("source BlockDevice reported sector_size == 0"),
        });
    }
    if config.chunk_size_bytes == 0 {
        return Err(IoError::InvalidBufferSize {
            requested: 0,
            reason: String::from("chunk_size_bytes must be greater than zero"),
        });
    }

    if let Some(split_bytes) = config.split_size_bytes {
        if split_bytes < u64::from(sector_size) {
            return Err(IoError::InvalidSplitSize {
                split_bytes,
                reason: format!(
                    "split_size_bytes must be at least one logical sector ({sector_size} bytes)"
                ),
            });
        }
    }

    let manifest_path = append_extension(&config.output_image_path, ".manifest.json");
    let mapfile_path = append_extension(&config.output_image_path, ".mapfile.json");
    let sha256_sidecar_path = append_extension(&config.output_image_path, ".sha256");
    let audit_log_path = append_extension(&config.output_image_path, ".audit.jsonl");

    // 1. Strict write-protection & output isolation checks BEFORE touching disk
    let src_hint = config.source_path_hint.as_deref();
    for out_candidate in [
        &config.output_image_path,
        &manifest_path,
        &mapfile_path,
        &sha256_sidecar_path,
        &audit_log_path,
        &format_segment_path(&config.output_image_path, 1),
    ] {
        validate_output_isolation(source.device_id(), src_hint, out_candidate)?;
    }

    if let Some(parent) = config.output_image_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // Remove stale audit log if caller is writing to a clean output prefix, or let AuditLogger guard non-empty log
    let bin_sha256 = current_binary_sha256()?;
    let mut audit = AuditLogger::start_session(
        &audit_log_path,
        AuditSessionConfig {
            case_id: config.case_id.clone(),
            evidence_id: config.evidence_id.clone(),
            operator: config.operator.clone(),
            tool_name: String::from("forensic-io::acquire"),
            binary_sha256: bin_sha256,
            cli_args: config.cli_args.clone(),
            start_timestamp_utc: config.timestamp_utc.clone(),
        },
    )?;

    audit.append_event(
        &config.timestamp_utc,
        "ACQUIRE_PASS1_START",
        &AcquireStartAuditPayload {
            source_device_id: String::from(source.device_id()),
            source_size_bytes: total_size,
            sector_size,
            output_base_path: config.output_image_path.display().to_string(),
            chunk_size_bytes: config.chunk_size_bytes,
            split_size_bytes: config.split_size_bytes,
            verify_after_write: config.verify_after_write,
        },
    )?;

    let mut io_buf = AlignedBuffer::new(config.chunk_size_bytes)?;
    let mut mapfile = Mapfile::new(source.device_id(), total_size, sector_size)?;
    let mut sink = ImageOutputSink::create(
        &config.output_image_path,
        config.split_size_bytes,
        total_size,
    )?;
    let mut pass1_hasher = MultiHasher::new();
    let mut pass1_had_bad_sectors = false;

    // ========================================================================
    // Pass 1: Sequential Large-Block Read (1 MiB default)
    // ========================================================================
    let pass1_end_bps = if config.verify_after_write {
        7500
    } else {
        9500
    };
    let mut offset = 0u64;
    while offset < total_size {
        forensic_core::check_io_interrupted()?;
        let to_read = ((total_size - offset) as usize).min(config.chunk_size_bytes);
        let chunk_buf = io_buf.subslice_mut(to_read)?;
        let status = source.read_at(offset, chunk_buf)?;

        match status {
            ReadStatus::Full => {
                sink.append_sequential(chunk_buf)?;
                pass1_hasher.update(chunk_buf);
                mapfile.record_buffer_observation(offset, chunk_buf, sector_size, &[])?;
            }
            ReadStatus::Partial { bytes_read } => {
                let valid = bytes_read.min(to_read);
                if valid > 0 {
                    sink.append_sequential(&chunk_buf[..valid])?;
                    pass1_hasher.update(&chunk_buf[..valid]);
                    mapfile.record_buffer_observation(
                        offset,
                        &chunk_buf[..valid],
                        sector_size,
                        &[],
                    )?;
                }
                if valid < to_read {
                    // Unexpected early EOF before device reported `size_bytes()`: pad with 0x00 & mark BadSector
                    let missing = to_read - valid;
                    chunk_buf[valid..to_read].fill(0x00);
                    sink.append_sequential(&chunk_buf[valid..to_read])?;
                    pass1_hasher.update(&chunk_buf[valid..to_read]);
                    let bad_range = ByteRange::new(offset + valid as u64, missing as u64);
                    mapfile.update_range(
                        bad_range.offset,
                        bad_range.len,
                        SectorState::BadSector,
                    )?;
                    pass1_had_bad_sectors = true;
                    audit.append_event(
                        &config.timestamp_utc,
                        "PASS1_BAD_SECTOR_SKIPPED",
                        &BadSectorSkipAuditPayload {
                            chunk_offset: offset,
                            chunk_len: to_read,
                            substituted_zero_bytes: missing as u64,
                            bad_ranges: vec![bad_range],
                        },
                    )?;
                }
            }
            ReadStatus::BadSector { bad_ranges, .. } => {
                pass1_had_bad_sectors = true;
                let chunk_end = offset + to_read as u64;
                let mut substituted_zero_bytes = 0u64;

                // Enforce 0x00 substitution on every bad sub-range to preserve LBA offset alignment
                for br in &bad_ranges {
                    let s = br.offset.max(offset);
                    let e = br.end_exclusive().min(chunk_end);
                    if e > s {
                        let local_s = (s - offset) as usize;
                        let local_e = (e - offset) as usize;
                        chunk_buf[local_s..local_e].fill(0x00);
                        substituted_zero_bytes = substituted_zero_bytes.saturating_add(e - s);
                    }
                }

                sink.append_sequential(chunk_buf)?;
                pass1_hasher.update(chunk_buf);
                mapfile.record_buffer_observation(offset, chunk_buf, sector_size, &bad_ranges)?;

                audit.append_event(
                    config.current_event_timestamp(),
                    "PASS1_BAD_SECTOR_SKIPPED",
                    &BadSectorSkipAuditPayload {
                        chunk_offset: offset,
                        chunk_len: to_read,
                        substituted_zero_bytes,
                        bad_ranges,
                    },
                )?;
            }
            ReadStatus::Eof => {
                // Unexpected EOF prior to `total_size`: zero-fill and mark BadSector
                pass1_had_bad_sectors = true;
                chunk_buf.fill(0x00);
                sink.append_sequential(chunk_buf)?;
                pass1_hasher.update(chunk_buf);
                let bad_range = ByteRange::new(offset, to_read as u64);
                mapfile.update_range(offset, to_read as u64, SectorState::BadSector)?;
                audit.append_event(
                    config.current_event_timestamp(),
                    "PASS1_BAD_SECTOR_SKIPPED",
                    &BadSectorSkipAuditPayload {
                        chunk_offset: offset,
                        chunk_len: to_read,
                        substituted_zero_bytes: to_read as u64,
                        bad_ranges: vec![bad_range],
                    },
                )?;
            }
        }

        offset = offset.saturating_add(to_read as u64);
        forensic_core::report_progress_stage(0, pass1_end_bps, offset, total_size);
    }

    sink.flush_sequential()?;
    let pass1_digests = pass1_hasher.finalize();
    let pass1_bad_bytes = mapfile.total_bytes_in_state(SectorState::BadSector);

    // ========================================================================
    // Pass 2: Targeted BadSector Retry (4 KiB -> 512B Forward/Reverse) & Patch
    // ========================================================================
    let mut pass2_patched_bytes = 0u64;
    let mut pass2_patched_sectors = 0u64;
    let bad_snapshot = mapfile.bad_extents();

    if config.enable_retry_pass && !bad_snapshot.is_empty() {
        let coarse_step = 4096usize.max(sector_size as usize);
        let fine_step = sector_size as usize;
        let mut retry_4k = AlignedBuffer::new(coarse_step)?;
        let mut retry_sec = AlignedBuffer::new(fine_step)?;

        for bad_ext in &bad_snapshot {
            let ext_end = bad_ext.end_exclusive();
            let mut win_off = bad_ext.offset;

            while win_off < ext_end {
                forensic_core::check_io_interrupted()?;
                let win_len = ((ext_end - win_off) as usize).min(coarse_step);

                // Step A: Try 4 KiB coarse read first whenever window spans more than 1 logical sector
                let mut coarse_recovered = false;
                if win_len > fine_step {
                    let coarse_slice = retry_4k.subslice_mut(win_len)?;
                    let status = source.read_at(win_off, coarse_slice)?;
                    let ok = match status {
                        ReadStatus::Full => true,
                        ReadStatus::Partial { bytes_read } => bytes_read == win_len,
                        ReadStatus::BadSector { .. } | ReadStatus::Eof => false,
                    };
                    if ok {
                        sink.patch_at(win_off, coarse_slice)?;
                        mapfile.record_buffer_observation(
                            win_off,
                            coarse_slice,
                            sector_size,
                            &[],
                        )?;
                        pass2_patched_bytes = pass2_patched_bytes.saturating_add(win_len as u64);
                        pass2_patched_sectors = pass2_patched_sectors
                            .saturating_add((win_len as u64).div_ceil(u64::from(sector_size)));
                        coarse_recovered = true;
                    }
                }

                // Step B: Fine 512B (sector_size) retry in reverse or forward order
                if !coarse_recovered {
                    let mut sector_slices: Vec<(u64, usize)> = Vec::new();
                    let mut cur = win_off;
                    let win_end = win_off + win_len as u64;
                    while cur < win_end {
                        let slen = ((win_end - cur) as usize).min(fine_step);
                        sector_slices.push((cur, slen));
                        cur = cur.saturating_add(slen as u64);
                    }
                    if config.retry_reverse_direction {
                        sector_slices.reverse();
                    }

                    for (sec_off, sec_len) in sector_slices {
                        let fine_slice = retry_sec.subslice_mut(sec_len)?;
                        let status = source.read_at(sec_off, fine_slice)?;
                        let ok = match status {
                            ReadStatus::Full => true,
                            ReadStatus::Partial { bytes_read } => bytes_read == sec_len,
                            ReadStatus::BadSector { .. } | ReadStatus::Eof => false,
                        };
                        if ok {
                            sink.patch_at(sec_off, fine_slice)?;
                            mapfile.record_buffer_observation(
                                sec_off,
                                fine_slice,
                                sector_size,
                                &[],
                            )?;
                            pass2_patched_bytes =
                                pass2_patched_bytes.saturating_add(sec_len as u64);
                            pass2_patched_sectors = pass2_patched_sectors.saturating_add(1);
                        }
                    }
                }

                win_off = win_off.saturating_add(win_len as u64);
            }
        }

        let remaining_bad_bytes = mapfile.total_bytes_in_state(SectorState::BadSector);
        audit.append_event(
            config.current_event_timestamp(),
            "ACQUIRE_PASS2_RETRY_COMPLETE",
            &Pass2RetryAuditPayload {
                initial_bad_bytes: pass1_bad_bytes,
                patched_bytes: pass2_patched_bytes,
                patched_sectors: pass2_patched_sectors,
                remaining_bad_bytes,
            },
        )?;
    }

    let final_bad_bytes = mapfile.total_bytes_in_state(SectorState::BadSector);
    let final_bad_sector_count = mapfile.bad_sector_count();
    let image_paths = sink.segment_paths.clone();

    // ========================================================================
    // Authoritative Hash Determination Rule (`AGENTS.md` Section 3)
    // ========================================================================
    let has_any_bad_or_patch =
        pass1_had_bad_sectors || pass2_patched_bytes > 0 || final_bad_bytes > 0;

    let (final_digests, per_segment_hashes, hash_method, final_verification_pass_executed) =
        if has_any_bad_or_patch {
            // Pass 1 streaming hash MUST be discarded; perform full Final Verification Read Pass
            let (verified_digests, seg_hashes) =
                hash_image_files_end_to_end(&image_paths, io_buf.as_mut_slice())?;
            (
                verified_digests,
                seg_hashes,
                HashDeterminationMethod::FinalVerificationReadPass,
                true,
            )
        } else if config.verify_after_write {
            let (verified_digests, seg_hashes) =
                hash_image_files_end_to_end(&image_paths, io_buf.as_mut_slice())?;
            if verified_digests != pass1_digests {
                return Err(IoError::ReadBackVerificationFailed {
                    expected_sha256: pass1_digests.sha256,
                    actual_sha256: verified_digests.sha256,
                });
            }
            (
                verified_digests,
                seg_hashes,
                HashDeterminationMethod::Pass1VerifiedAfterWrite,
                true,
            )
        } else {
            let seg_hashes = sink.finalize_pass1_segment_hashes();
            (
                pass1_digests,
                seg_hashes,
                HashDeterminationMethod::Pass1Streaming,
                false,
            )
        };

    // ========================================================================
    // Sidecars (`.mapfile.json`, `.sha256`) & Sealed `CaseManifest` (`.manifest.json`)
    // ========================================================================
    mapfile.save_json(&mapfile_path)?;
    write_sha256_sidecar(
        &sha256_sidecar_path,
        &final_digests,
        &per_segment_hashes,
        hash_method,
    )?;

    let mut exported_artifact_hashes = BTreeMap::new();
    for (seg_path, seg_sha) in &per_segment_hashes {
        let key = seg_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| seg_path.display().to_string());
        exported_artifact_hashes.insert(key, seg_sha.clone());
    }

    let mapfile_sha = compute_file_sha256(&mapfile_path)?;
    let mapfile_key = mapfile_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| mapfile_path.display().to_string());
    exported_artifact_hashes.insert(mapfile_key, mapfile_sha);

    let sha256_sidecar_sha = compute_file_sha256(&sha256_sidecar_path)?;
    let sha256_key = sha256_sidecar_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| sha256_sidecar_path.display().to_string());
    exported_artifact_hashes.insert(sha256_key, sha256_sidecar_sha);

    let end_ts = config.current_event_timestamp();
    let (signing_kp, key_mode_tag, key_mode_label) = match config.signing_key.take() {
        Some(kp) => (
            kp,
            "key_mode=persistent_examiner_key",
            "Persistent Examiner Key (사전 등록 감정인 개인키)",
        ),
        None => (
            Ed25519KeyPair::generate()?,
            "key_mode=ephemeral_session_key",
            "Ephemeral Session Key (세션 일회용 키 — 현장 공증/봉인 필요)",
        ),
    };
    let pubkey_hex = signing_kp.public_key_hex();

    // Generate & seal A4 printable Court Acquisition Certificate (`<output>.certificate.html`)
    let cert_path = append_extension(&config.output_image_path, ".certificate.html");
    let bin_sha = current_binary_sha256()?;
    let env_info = ToolEnvironment::capture("forensic-io", bin_sha);
    let src_desc = config
        .source_path_hint
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| String::from(source.device_id()));
    let dst_desc = config.output_image_path.display().to_string();
    let hash_method_label = match hash_method {
        HashDeterminationMethod::Pass1Streaming => "pass1_streaming",
        HashDeterminationMethod::Pass1VerifiedAfterWrite => "pass1_verified_after_write",
        HashDeterminationMethod::FinalVerificationReadPass => "final_verification_read_pass",
    };
    let wp_note = config
        .notes
        .as_deref()
        .unwrap_or("hardware_write_blocker_declared=unspecified");
    export_imaging_certificate_html(
        &cert_path,
        &ImagingCertificateMeta {
            mode_title_ko: "디지털 증거 디스크 이미징 및 해시 무결성 확인서",
            mode_title_en: "Digital Forensics Disk Imaging & Hash Integrity Certificate",
            case_id: &config.case_id,
            evidence_id: &config.evidence_id,
            operator: &config.operator,
            started_at_utc: &config.timestamp_utc,
            finished_at_utc: &end_ts,
            source_description: &src_desc,
            target_description: &dst_desc,
            total_bytes: total_size,
            segment_count: image_paths.len(),
            hash_method_label,
            digests: &final_digests,
            pass1_bad_bytes,
            pass2_patched_bytes,
            final_bad_bytes,
            write_protection_note: wp_note,
            manifest_pubkey_hex: &pubkey_hex,
            key_mode_label,
            audit_head_seq: audit.last_seq(),
            audit_head_hash: audit.last_event_hash(),
            env_info: &env_info,
        },
    )?;
    let cert_sha = compute_file_sha256(&cert_path)?;
    let cert_key = cert_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| cert_path.display().to_string());
    exported_artifact_hashes.insert(cert_key, cert_sha);

    audit.append_event(
        &end_ts,
        ACTION_SESSION_END,
        &AcquireCompleteAuditPayload {
            total_bytes: total_size,
            segment_count: image_paths.len(),
            hash_method,
            final_verification_pass_executed,
            sha256: final_digests.sha256.clone(),
            md5: final_digests.md5.clone(),
            blake3: final_digests.blake3.clone(),
            final_bad_bytes,
            final_bad_sector_count,
        },
    )?;

    let merged_notes = match config.notes.take() {
        Some(n) if !n.trim().is_empty() => Some(format!("{n}; {key_mode_tag}")),
        _ => Some(String::from(key_mode_tag)),
    };

    let mut manifest = audit.build_manifest(end_ts, merged_notes, exported_artifact_hashes)?;
    let sig = sign_manifest(&mut manifest, &signing_kp)?;

    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(&manifest_path, manifest_json)?;
    let pubkey_sidecar_path = append_extension(&manifest_path, ".pubkey.hex");
    fs::write(&pubkey_sidecar_path, format!("{}\n", sig.public_key_hex))?;
    forensic_core::report_progress_bps(10_000);

    Ok(AcquireReport {
        image_paths,
        manifest_path,
        mapfile_path,
        sha256_sidecar_path,
        audit_log_path,
        total_bytes: total_size,
        pass1_bad_bytes,
        pass2_patched_bytes,
        pass2_patched_sectors,
        final_bad_bytes,
        final_bad_sector_count,
        final_digests,
        hash_method,
        final_verification_pass_executed,
        mapfile,
        manifest,
    })
}

fn write_sha256_sidecar(
    sidecar_path: &Path,
    overall: &MultiHashDigests,
    per_segment_hashes: &[(PathBuf, String)],
    method: HashDeterminationMethod,
) -> IoResult<()> {
    let method_str = match method {
        HashDeterminationMethod::Pass1Streaming => "pass1_streaming",
        HashDeterminationMethod::Pass1VerifiedAfterWrite => "pass1_verified_after_write",
        HashDeterminationMethod::FinalVerificationReadPass => "final_verification_read_pass",
    };

    let mut out = String::new();
    out.push_str(&format!("# stream_sha256: {}\n", overall.sha256));
    out.push_str(&format!("# stream_md5: {}\n", overall.md5));
    out.push_str(&format!("# stream_blake3: {}\n", overall.blake3));
    out.push_str(&format!("# hash_method: {method_str}\n"));

    for (path, sha) in per_segment_hashes {
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        out.push_str(&format!("{sha}  {fname}\n"));
    }

    fs::write(sidecar_path, out)?;
    Ok(())
}
