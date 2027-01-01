#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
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
use crate::hashing::{MultiHashDigests, MultiHasher};
use crate::mapfile::{Mapfile, SectorState};
use crate::safety::{is_same_or_child_raw_device, validate_output_isolation};

/// Hardware/logical identity of a Mode B clone target device (`AGENTS.md` Section 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDeviceIdentity {
    pub device_id: String,
    pub model: String,
    pub size_bytes: u64,
    pub serial: Option<String>,
}

/// Computes the deterministic 8-character lowercase hex target confirmation token
/// over `device_id + model + size_bytes + serial_or_none` (`AGENTS.md` Section 3).
pub fn compute_target_fingerprint_token(identity: &TargetDeviceIdentity) -> String {
    let serial_or_none = identity
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let preimage = format!(
        "FORENSIC-TARGET-FINGERPRINT-V1|{}|{}|{}|{}",
        identity.device_id.trim(),
        identity.model.trim(),
        identity.size_bytes,
        serial_or_none
    );

    let mut hasher = Sha256::new();
    hasher.update(preimage.as_bytes());
    let full_hex = hex::encode(hasher.finalize());
    String::from(&full_hex[..8])
}

/// Requested policy for handling extra capacity (`original_size..target_size`) on a larger target disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailHandlingPolicy {
    Untouched,
    ZeroWiped,
}

/// Recorded state of the trailing target disk region (`original_size..target_size`) after cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailStatus {
    Untouched,
    ZeroWiped,
}

/// Abstraction for a Mode B clone destination device (regular file-backed target in tests or locked OS raw target disk).
pub trait CloneTargetDevice: Send {
    fn identity(&self) -> &TargetDeviceIdentity;
    fn sector_size(&self) -> u32;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> IoResult<()>;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> IoResult<usize>;
    fn flush(&mut self) -> IoResult<()>;
}

/// File-backed [`CloneTargetDevice`] allowing safe, deterministic integration tests of Disk-to-Disk cloning
/// without ever writing to a physical host drive (`AGENTS.md` Section 6).
pub struct FileCloneTarget {
    file: File,
    path: PathBuf,
    identity: TargetDeviceIdentity,
    sector_size: u32,
}

impl FileCloneTarget {
    pub fn create(
        path: &Path,
        model: impl Into<String>,
        serial: Option<String>,
        capacity_bytes: u64,
        sector_size: u32,
        initial_fill_byte: u8,
    ) -> IoResult<Self> {
        if sector_size == 0 {
            return Err(IoError::InvalidMapfile {
                reason: String::from("target sector_size must be greater than zero"),
            });
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

        if initial_fill_byte == 0 {
            file.set_len(capacity_bytes)?;
        } else {
            let pattern = vec![initial_fill_byte; 64 * 1024];
            let mut rem = capacity_bytes;
            while rem > 0 {
                let n = (rem as usize).min(pattern.len());
                file.write_all(&pattern[..n])?;
                rem -= n as u64;
            }
        }
        file.flush()?;

        let device_id = std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
            .to_string();

        let identity = TargetDeviceIdentity {
            device_id,
            model: model.into(),
            size_bytes: capacity_bytes,
            serial,
        };

        Ok(Self {
            file,
            path: path.to_path_buf(),
            identity,
            sector_size,
        })
    }

    /// Opens an existing file-backed clone target in-place without truncating or loading it into RAM.
    pub fn open_existing(
        path: &Path,
        model: impl Into<String>,
        serial: Option<String>,
        sector_size: u32,
    ) -> IoResult<Self> {
        if sector_size == 0 {
            return Err(IoError::InvalidMapfile {
                reason: String::from("target sector_size must be greater than zero"),
            });
        }

        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let capacity_bytes = file.metadata()?.len();

        let device_id = std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
            .to_string();

        let identity = TargetDeviceIdentity {
            device_id,
            model: model.into(),
            size_bytes: capacity_bytes,
            serial,
        };

        Ok(Self {
            file,
            path: path.to_path_buf(),
            identity,
            sector_size,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl CloneTargetDevice for FileCloneTarget {
    fn identity(&self) -> &TargetDeviceIdentity {
        &self.identity
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> IoResult<()> {
        let end = offset.saturating_add(data.len() as u64);
        if end > self.identity.size_bytes {
            return Err(IoError::InsufficientTargetCapacity {
                source_bytes: end,
                target_bytes: self.identity.size_bytes,
            });
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> IoResult<usize> {
        if offset >= self.identity.size_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_read = ((self.identity.size_bytes - offset) as usize).min(buf.len());
        self.file.seek(SeekFrom::Start(offset))?;
        let mut total = 0usize;
        while total < max_read {
            let n = self.file.read(&mut buf[total..max_read])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.file.flush()?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// Configuration for Mode B Disk-to-Disk Forensic Cloning (`AGENTS.md` Section 3).
pub struct CloneConfig {
    pub case_id: String,
    pub evidence_id: String,
    pub operator: String,
    /// Mandatory 8-character target device fingerprint confirmation (`--confirm-target-id <TOKEN>`).
    pub confirm_target_id: String,
    /// Directory where sidecar `.mapfile.json`, `.audit.jsonl`, and `.manifest.json` will be stored.
    pub metadata_output_dir: PathBuf,
    pub source_path_hint: Option<PathBuf>,
    pub chunk_size_bytes: usize,
    pub enable_retry_pass: bool,
    pub retry_reverse_direction: bool,
    pub tail_policy: TailHandlingPolicy,
    pub timestamp_utc: String,
    pub cli_args: Vec<String>,
    pub notes: Option<String>,
    pub signing_key: Option<Ed25519KeyPair>,
}

impl CloneConfig {
    pub fn new(
        case_id: impl Into<String>,
        evidence_id: impl Into<String>,
        operator: impl Into<String>,
        confirm_target_id: impl Into<String>,
        metadata_output_dir: PathBuf,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            evidence_id: evidence_id.into(),
            operator: operator.into(),
            confirm_target_id: confirm_target_id.into(),
            metadata_output_dir,
            source_path_hint: None,
            chunk_size_bytes: DEFAULT_STREAM_BUFFER_SIZE,
            enable_retry_pass: true,
            retry_reverse_direction: true,
            tail_policy: TailHandlingPolicy::Untouched,
            timestamp_utc: forensic_audit::current_utc_iso8601(),
            cli_args: vec![String::from("forensic-io"), String::from("clone")],
            notes: None,
            signing_key: None,
        }
    }
}

/// Complete forensic report returned by [`clone_disk_to_disk`].
#[derive(Debug, Clone)]
pub struct CloneReport {
    pub target_identity: TargetDeviceIdentity,
    pub confirmed_fingerprint_token: String,
    pub original_size_bytes: u64,
    pub target_size_bytes: u64,
    pub tail_bytes: u64,
    pub tail_status: TailStatus,
    pub pass1_bad_bytes: u64,
    pub pass2_patched_bytes: u64,
    pub final_bad_bytes: u64,
    pub readback_verified: bool,
    pub readback_digests: MultiHashDigests,
    pub manifest_path: PathBuf,
    pub mapfile_path: PathBuf,
    pub audit_log_path: PathBuf,
    pub mapfile: Mapfile,
    pub manifest: CaseManifest,
}

#[derive(Clone)]
struct PatchedRangeExpectation {
    offset: u64,
    len: usize,
    sha256: [u8; 32],
}

#[derive(Serialize)]
struct CloneCompleteAuditPayload {
    source_device_id: String,
    target_device_id: String,
    target_fingerprint_token: String,
    original_size_bytes: u64,
    target_size_bytes: u64,
    tail_bytes: u64,
    tail_status: TailStatus,
    readback_verified: bool,
    readback_sha256: String,
    readback_md5: String,
    readback_blake3: String,
    final_bad_bytes: u64,
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    arr
}

/// Executes Mode B Disk-to-Disk Forensic Clone with mandatory target fingerprint confirmation,
/// source==target isolation blocking, capacity check, multi-pass bad-sector recovery,
/// mandatory `0..original_size` Read-back cryptographic verification, and tail status recording.
pub fn clone_disk_to_disk(
    source: &dyn BlockDevice,
    target: &mut dyn CloneTargetDevice,
    mut config: CloneConfig,
) -> IoResult<CloneReport> {
    let original_size = source.size_bytes();
    let sector_size = source.sector_size();
    if sector_size == 0 {
        return Err(IoError::InvalidMapfile {
            reason: String::from("source sector_size cannot be zero"),
        });
    }
    if config.chunk_size_bytes == 0 {
        return Err(IoError::InvalidBufferSize {
            requested: 0,
            reason: String::from("chunk_size_bytes must be greater than zero"),
        });
    }

    let target_identity = target.identity().clone();

    // 1. Source == Target isolation check
    if is_same_or_child_raw_device(source.device_id(), &target_identity.device_id)
        || is_same_or_child_raw_device(&target_identity.device_id, source.device_id())
    {
        return Err(IoError::OutputSafetyViolation {
            source_desc: String::from(source.device_id()),
            output_desc: target_identity.device_id,
            reason: String::from("clone target is identical to or overlaps source device"),
        });
    }
    validate_output_isolation(
        source.device_id(),
        config.source_path_hint.as_deref(),
        Path::new(&target_identity.device_id),
    )?;

    // 2. Target fingerprint token confirmation (`--confirm-target-id <TOKEN>`)
    let actual_token = compute_target_fingerprint_token(&target_identity);
    if !actual_token.eq_ignore_ascii_case(config.confirm_target_id.trim()) {
        return Err(IoError::TargetFingerprintMismatch {
            device_id: target_identity.device_id,
            expected_token: config.confirm_target_id,
            actual_token,
        });
    }

    // 3. Target capacity >= Source capacity check
    if target_identity.size_bytes < original_size {
        return Err(IoError::InsufficientTargetCapacity {
            source_bytes: original_size,
            target_bytes: target_identity.size_bytes,
        });
    }

    fs::create_dir_all(&config.metadata_output_dir)?;
    let mapfile_path = config.metadata_output_dir.join("clone.mapfile.json");
    let manifest_path = config.metadata_output_dir.join("clone.manifest.json");
    let audit_log_path = config.metadata_output_dir.join("clone.audit.jsonl");

    for sidecar in [&mapfile_path, &manifest_path, &audit_log_path] {
        validate_output_isolation(
            source.device_id(),
            config.source_path_hint.as_deref(),
            sidecar,
        )?;
    }

    let bin_sha256 = current_binary_sha256()?;
    let mut audit = AuditLogger::start_session(
        &audit_log_path,
        AuditSessionConfig {
            case_id: config.case_id.clone(),
            evidence_id: config.evidence_id.clone(),
            operator: config.operator.clone(),
            tool_name: String::from("forensic-io::clone"),
            binary_sha256: bin_sha256,
            cli_args: config.cli_args.clone(),
            start_timestamp_utc: config.timestamp_utc.clone(),
        },
    )?;

    let mut io_buf = AlignedBuffer::new(config.chunk_size_bytes)?;
    let mut mapfile = Mapfile::new(source.device_id(), original_size, sector_size)?;
    let mut pass1_hasher = MultiHasher::new();
    let mut pass1_had_bad_sectors = false;

    let chunk_count = if original_size == 0 {
        0
    } else {
        original_size.div_ceil(config.chunk_size_bytes as u64) as usize
    };
    let mut pass1_chunk_hashes: Vec<[u8; 32]> = Vec::with_capacity(chunk_count);

    // ========================================================================
    // Pass 1: Sequential Clone Copy (0..original_size)
    // ========================================================================
    let mut offset = 0u64;
    while offset < original_size {
        forensic_core::check_io_interrupted()?;
        let to_read = ((original_size - offset) as usize).min(config.chunk_size_bytes);
        let chunk_buf = io_buf.subslice_mut(to_read)?;
        let status = source.read_at(offset, chunk_buf)?;

        match status {
            ReadStatus::Full => {
                mapfile.record_buffer_observation(offset, chunk_buf, sector_size, &[])?;
            }
            ReadStatus::Partial { bytes_read } => {
                let valid = bytes_read.min(to_read);
                if valid > 0 {
                    mapfile.record_buffer_observation(
                        offset,
                        &chunk_buf[..valid],
                        sector_size,
                        &[],
                    )?;
                }
                if valid < to_read {
                    pass1_had_bad_sectors = true;
                    chunk_buf[valid..to_read].fill(0x00);
                    mapfile.update_range(
                        offset + valid as u64,
                        (to_read - valid) as u64,
                        SectorState::BadSector,
                    )?;
                }
            }
            ReadStatus::BadSector { bad_ranges, .. } => {
                pass1_had_bad_sectors = true;
                let chunk_end = offset + to_read as u64;
                for br in &bad_ranges {
                    let s = br.offset.max(offset);
                    let e = br.end_exclusive().min(chunk_end);
                    if e > s {
                        chunk_buf[(s - offset) as usize..(e - offset) as usize].fill(0x00);
                    }
                }
                mapfile.record_buffer_observation(offset, chunk_buf, sector_size, &bad_ranges)?;
            }
            ReadStatus::Eof => {
                pass1_had_bad_sectors = true;
                chunk_buf.fill(0x00);
                mapfile.update_range(offset, to_read as u64, SectorState::BadSector)?;
            }
        }

        target.write_at(offset, chunk_buf)?;
        pass1_hasher.update(chunk_buf);
        pass1_chunk_hashes.push(sha256_bytes(chunk_buf));
        offset = offset.saturating_add(to_read as u64);
        forensic_core::report_progress_stage(0, 6000, offset, original_size);
    }

    let pass1_digests = pass1_hasher.finalize();
    let pass1_bad_bytes = mapfile.total_bytes_in_state(SectorState::BadSector);

    // ========================================================================
    // Pass 2: Targeted BadSector Retry & Patch onto Target
    // ========================================================================
    let mut pass2_patched_bytes = 0u64;
    let mut patched_expectations: Vec<PatchedRangeExpectation> = Vec::new();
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
                        target.write_at(win_off, coarse_slice)?;
                        mapfile.record_buffer_observation(
                            win_off,
                            coarse_slice,
                            sector_size,
                            &[],
                        )?;
                        patched_expectations.push(PatchedRangeExpectation {
                            offset: win_off,
                            len: win_len,
                            sha256: sha256_bytes(coarse_slice),
                        });
                        pass2_patched_bytes = pass2_patched_bytes.saturating_add(win_len as u64);
                        coarse_recovered = true;
                    }
                }

                if !coarse_recovered {
                    let mut sector_slices = Vec::new();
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
                            target.write_at(sec_off, fine_slice)?;
                            mapfile.record_buffer_observation(
                                sec_off,
                                fine_slice,
                                sector_size,
                                &[],
                            )?;
                            patched_expectations.push(PatchedRangeExpectation {
                                offset: sec_off,
                                len: sec_len,
                                sha256: sha256_bytes(fine_slice),
                            });
                            pass2_patched_bytes =
                                pass2_patched_bytes.saturating_add(sec_len as u64);
                        }
                    }
                }

                win_off = win_off.saturating_add(win_len as u64);
            }
        }
    }

    // ========================================================================
    // Tail Region Handling (`original_size..target_size`)
    // ========================================================================
    let tail_bytes = target_identity.size_bytes.saturating_sub(original_size);
    let tail_status = match config.tail_policy {
        TailHandlingPolicy::ZeroWiped => {
            if tail_bytes > 0 {
                io_buf.fill_zero();
                let mut tail_off = original_size;
                while tail_off < target_identity.size_bytes {
                    forensic_core::check_io_interrupted()?;
                    let n = ((target_identity.size_bytes - tail_off) as usize)
                        .min(config.chunk_size_bytes);
                    target.write_at(tail_off, &io_buf.as_slice()[..n])?;
                    tail_off = tail_off.saturating_add(n as u64);
                }
            }
            TailStatus::ZeroWiped
        }
        TailHandlingPolicy::Untouched => TailStatus::Untouched,
    };

    target.flush()?;

    // ========================================================================
    // Mandatory `0..original_size` Read-Back Hash Verification (`AGENTS.md` Section 3)
    // ========================================================================
    let mut readback_hasher = MultiHasher::new();
    let mut rb_offset = 0u64;
    let mut chunk_idx = 0usize;

    while rb_offset < original_size {
        forensic_core::check_io_interrupted()?;
        let to_verify = ((original_size - rb_offset) as usize).min(config.chunk_size_bytes);
        let rb_slice = io_buf.subslice_mut(to_verify)?;
        let got = target.read_at(rb_offset, rb_slice)?;
        if got != to_verify {
            return Err(IoError::ReadBackVerificationFailed {
                expected_sha256: pass1_digests.sha256,
                actual_sha256: format!(
                    "short read-back at offset {rb_offset}: expected {to_verify} bytes, got {got}"
                ),
            });
        }

        readback_hasher.update(rb_slice);

        // If this chunk had no Pass 2 sector patches overlapping it, its SHA-256 MUST match Pass 1 chunk hash
        let chunk_range = ByteRange::new(rb_offset, to_verify as u64);
        let chunk_was_patched = patched_expectations
            .iter()
            .any(|p| ByteRange::new(p.offset, p.len as u64).overlaps(&chunk_range));

        if !chunk_was_patched {
            if let Some(expected_chunk_sha) = pass1_chunk_hashes.get(chunk_idx) {
                let actual_chunk_sha = sha256_bytes(rb_slice);
                if &actual_chunk_sha != expected_chunk_sha {
                    return Err(IoError::ReadBackVerificationFailed {
                        expected_sha256: hex::encode(expected_chunk_sha),
                        actual_sha256: hex::encode(actual_chunk_sha),
                    });
                }
            }
        }

        rb_offset = rb_offset.saturating_add(to_verify as u64);
        chunk_idx += 1;
        forensic_core::report_progress_stage(6500, 9800, rb_offset, original_size);
    }

    // Also verify every Pass 2 patched range directly against the target read-back
    for patch in &patched_expectations {
        let mut pbuf = vec![0u8; patch.len];
        let got = target.read_at(patch.offset, &mut pbuf)?;
        let actual_sha = sha256_bytes(&pbuf[..got]);
        if got != patch.len || actual_sha != patch.sha256 {
            return Err(IoError::ReadBackVerificationFailed {
                expected_sha256: hex::encode(patch.sha256),
                actual_sha256: hex::encode(actual_sha),
            });
        }
    }

    let readback_digests = readback_hasher.finalize();
    if !pass1_had_bad_sectors && pass2_patched_bytes == 0 && readback_digests != pass1_digests {
        return Err(IoError::ReadBackVerificationFailed {
            expected_sha256: pass1_digests.sha256,
            actual_sha256: readback_digests.sha256,
        });
    }

    let final_bad_bytes = mapfile.total_bytes_in_state(SectorState::BadSector);
    mapfile.save_json(&mapfile_path)?;

    let mut exported_artifact_hashes = BTreeMap::new();
    exported_artifact_hashes.insert(
        String::from("clone.mapfile.json"),
        compute_file_sha256(&mapfile_path)?,
    );
    exported_artifact_hashes.insert(
        format!("target_readback_0..{original_size}"),
        readback_digests.sha256.clone(),
    );

    let end_ts = forensic_audit::current_utc_iso8601();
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

    // Generate & seal A4 printable Court Clone Certificate (`clone_certificate.html`)
    let cert_path = config.metadata_output_dir.join("clone_certificate.html");
    let bin_sha = current_binary_sha256()?;
    let env_info = ToolEnvironment::capture("forensic-io", bin_sha);
    let src_desc = config
        .source_path_hint
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| String::from(source.device_id()));
    let dst_desc = format!(
        "{} (Fingerprint Token: {})",
        target_identity.device_id, actual_token
    );
    let wp_note = config
        .notes
        .as_deref()
        .unwrap_or("readback_verified=true (0..original_size)");
    export_imaging_certificate_html(
        &cert_path,
        &ImagingCertificateMeta {
            mode_title_ko: "디지털 증거 디스크 1:1 복제 및 Read-Back 무결성 확인서",
            mode_title_en: "Digital Forensics Disk-to-Disk Clone & Read-Back Integrity Certificate",
            case_id: &config.case_id,
            evidence_id: &config.evidence_id,
            operator: &config.operator,
            started_at_utc: &config.timestamp_utc,
            finished_at_utc: &end_ts,
            source_description: &src_desc,
            target_description: &dst_desc,
            total_bytes: original_size,
            segment_count: 1,
            hash_method_label: "mandatory_readback_verification_0_to_original_size",
            digests: &readback_digests,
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
    exported_artifact_hashes.insert(
        String::from("clone_certificate.html"),
        compute_file_sha256(&cert_path)?,
    );

    audit.append_event(
        &end_ts,
        ACTION_SESSION_END,
        &CloneCompleteAuditPayload {
            source_device_id: String::from(source.device_id()),
            target_device_id: target_identity.device_id.clone(),
            target_fingerprint_token: actual_token.clone(),
            original_size_bytes: original_size,
            target_size_bytes: target_identity.size_bytes,
            tail_bytes,
            tail_status,
            readback_verified: true,
            readback_sha256: readback_digests.sha256.clone(),
            readback_md5: readback_digests.md5.clone(),
            readback_blake3: readback_digests.blake3.clone(),
            final_bad_bytes,
        },
    )?;

    let merged_notes = match config.notes.take() {
        Some(n) if !n.trim().is_empty() => Some(format!("{n}; {key_mode_tag}")),
        _ => Some(String::from(key_mode_tag)),
    };

    let mut manifest = audit.build_manifest(end_ts, merged_notes, exported_artifact_hashes)?;
    let sig = sign_manifest(&mut manifest, &signing_kp)?;
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    let pubkey_sidecar_path = config
        .metadata_output_dir
        .join("clone.manifest.json.pubkey.hex");
    fs::write(&pubkey_sidecar_path, format!("{}\n", sig.public_key_hex))?;
    forensic_core::report_progress_bps(10_000);

    Ok(CloneReport {
        target_identity,
        confirmed_fingerprint_token: actual_token,
        original_size_bytes: original_size,
        target_size_bytes: target.identity().size_bytes,
        tail_bytes,
        tail_status,
        pass1_bad_bytes,
        pass2_patched_bytes,
        final_bad_bytes,
        readback_verified: true,
        readback_digests,
        manifest_path,
        mapfile_path,
        audit_log_path,
        mapfile,
        manifest,
    })
}
