use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use forensic_core::{
    build_safe_recovery_path, evaluate_recovery_status, ArtifactRecord, ArtifactRecordInit,
    BlockDevice, ByteRange, PhysicalExtent, ReadStatus, RecoveryStatus, StatusEvaluationInput,
    StructuralCheckState,
};
use forensic_io::Mapfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CarverResult;
use crate::stage1::{
    scan_headers_parallel, CarveScope, HeaderCandidate, SignatureFamily, DEFAULT_STAGE1_CHUNK_SIZE,
};
use crate::validators::{validate_candidate_stream, CarvedFileType, ValidationOutcome};

const EXTRACT_IO_CHUNK: usize = 64 * 1024;

/// Per-format `max_carve_size` limits preventing unbounded RAM/disk exhaustion (`AGENTS.md` Section 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxCarveSizes {
    pub jpeg_bytes: u64,
    pub png_bytes: u64,
    pub zip_ooxml_bytes: u64,
    pub pdf_bytes: u64,
    pub mp4_bytes: u64,
    pub hwp_bytes: u64,
    pub seven_zip_bytes: u64,
}

impl Default for MaxCarveSizes {
    fn default() -> Self {
        Self {
            jpeg_bytes: 32 * 1024 * 1024,       // 32 MiB
            png_bytes: 32 * 1024 * 1024,        // 32 MiB
            zip_ooxml_bytes: 128 * 1024 * 1024, // 128 MiB
            pdf_bytes: 64 * 1024 * 1024,        // 64 MiB
            mp4_bytes: 256 * 1024 * 1024,       // 256 MiB
            hwp_bytes: 64 * 1024 * 1024,        // 64 MiB
            seven_zip_bytes: 256 * 1024 * 1024, // 256 MiB
        }
    }
}

impl MaxCarveSizes {
    pub const fn limit_for(&self, family: SignatureFamily) -> u64 {
        match family {
            SignatureFamily::Jpeg => self.jpeg_bytes,
            SignatureFamily::Png => self.png_bytes,
            SignatureFamily::ZipContainer => self.zip_ooxml_bytes,
            SignatureFamily::Pdf => self.pdf_bytes,
            SignatureFamily::Mp4 => self.mp4_bytes,
            SignatureFamily::OleCompound => self.hwp_bytes,
            SignatureFamily::SevenZip => self.seven_zip_bytes,
        }
    }
}

/// Configuration for the 2-Stage Parallel File Carver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarverConfig {
    pub scope: CarveScope,
    pub stage1_chunk_size_bytes: u64,
    pub max_sizes: MaxCarveSizes,
    /// Starting sequential index for `ART-XXXXXX` identifiers (e.g. `1` -> `ART-000001`).
    pub starting_artifact_seq: u64,
    /// Base physical offset of `device` inside a parent disk image (used when `Mapfile` uses global disk offsets).
    pub partition_base_offset: u64,
    /// Skips interior embedded sub-headers (e.g. EXIF JPEG thumbnails inside a verified JPEG or XML entries inside a verified DOCX/ZIP).
    pub suppress_embedded_subheaders: bool,
}

impl Default for CarverConfig {
    fn default() -> Self {
        Self {
            scope: CarveScope::Full,
            stage1_chunk_size_bytes: DEFAULT_STAGE1_CHUNK_SIZE,
            max_sizes: MaxCarveSizes::default(),
            starting_artifact_seq: 1,
            partition_base_offset: 0,
            suppress_embedded_subheaders: true,
        }
    }
}

/// Summary report returned after Stage 1 + Stage 2 carving completes.
#[derive(Debug, Clone)]
pub struct CarveSessionReport {
    pub stage1_candidates: Vec<HeaderCandidate>,
    pub skipped_embedded_candidates: u64,
    pub rejected_false_positives: u64,
    pub artifacts: Vec<ArtifactRecord>,
}

fn merge_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.retain(|r| r.len > 0);
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_by_key(|r| (r.offset, r.len));
    let mut out: Vec<ByteRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = out.last_mut() {
            if r.offset <= last.end_exclusive() {
                let end = last.end_exclusive().max(r.end_exclusive());
                last.len = end.saturating_sub(last.offset);
                continue;
            }
        }
        out.push(r);
    }
    out
}

struct StreamedCarveMetrics {
    recovered_bytes: u64,
    readable_bytes: u64,
    bad_sector_count: u64,
    bad_substituted_bytes: u64,
    bad_ranges: Vec<ByteRange>,
    all_bytes_zero: bool,
    sha256_hex: String,
}

fn stream_carved_range_to_file(
    device: &dyn BlockDevice,
    start_offset: u64,
    carved_len: u64,
    mapfile_ctx: Option<(&Mapfile, u64)>,
    dest_path: &Path,
) -> CarverResult<StreamedCarveMetrics> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let part_base = mapfile_ctx.map_or(0u64, |(_, b)| b);
    let global_start = part_base.saturating_add(start_offset);
    let sector_bytes = u64::from(
        mapfile_ctx
            .map(|(mf, _)| mf.sector_size)
            .unwrap_or_else(|| device.sector_size())
            .max(1),
    );

    // Consult Mapfile::query_bad_ranges FIRST!
    let mapfile_bad = match mapfile_ctx {
        Some((mf, _)) => mf.query_bad_ranges(global_start, carved_len),
        None => Vec::new(),
    };

    let file = File::create(dest_path)?;
    let mut writer = BufWriter::with_capacity(EXTRACT_IO_CHUNK, file);
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; EXTRACT_IO_CHUNK];

    let mut pos = 0u64;
    let mut recovered_bytes = 0u64;
    let mut readable_bytes = 0u64;
    let mut bad_substituted_bytes = 0u64;
    let mut all_bad_ranges = Vec::new();
    let mut all_bytes_zero = true;

    while pos < carved_len {
        forensic_core::check_io_interrupted()?;
        let req = ((carved_len - pos) as usize).min(EXTRACT_IO_CHUNK);
        let dev_off = start_offset.saturating_add(pos);
        let global_off = part_base.saturating_add(dev_off);

        let status = device.read_at(dev_off, &mut buf[..req])?;
        let (actual, live_bad) = match status {
            ReadStatus::Eof => break,
            ReadStatus::Full => (req, Vec::new()),
            ReadStatus::Partial { bytes_read } => (bytes_read.min(req), Vec::new()),
            ReadStatus::BadSector {
                readable_bytes: rb,
                bad_ranges,
            } => {
                let bsum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                let got = rb.saturating_add(bsum).min(req);
                let shifted: Vec<ByteRange> = bad_ranges
                    .into_iter()
                    .map(|r| ByteRange::new(part_base.saturating_add(r.offset), r.len))
                    .collect();
                (got, shifted)
            }
        };
        if actual == 0 {
            break;
        }

        let chunk_range = ByteRange::new(global_off, actual as u64);
        let mut chunk_bad = Vec::new();
        for mb in &mapfile_bad {
            if mb.overlaps(&chunk_range) {
                let s = mb.offset.max(chunk_range.offset);
                let e = mb.end_exclusive().min(chunk_range.end_exclusive());
                if e > s {
                    chunk_bad.push(ByteRange::new(s, e - s));
                }
            }
        }
        for lb in live_bad {
            if lb.overlaps(&chunk_range) {
                let s = lb.offset.max(chunk_range.offset);
                let e = lb.end_exclusive().min(chunk_range.end_exclusive());
                if e > s {
                    chunk_bad.push(ByteRange::new(s, e - s));
                }
            }
        }

        let merged_chunk_bad = merge_ranges(chunk_bad);
        let mut chunk_bad_bytes = 0u64;
        for br in &merged_chunk_bad {
            let ls = (br.offset - global_off) as usize;
            let le = ls + (br.len as usize);
            buf[ls..le].fill(0x00);
            chunk_bad_bytes = chunk_bad_bytes.saturating_add(br.len);
            all_bad_ranges.push(*br);
        }

        let slice = &buf[..actual];
        if all_bytes_zero && !slice.iter().all(|&b| b == 0) {
            all_bytes_zero = false;
        }

        writer.write_all(slice)?;
        sha.update(slice);

        let act_u64 = actual as u64;
        recovered_bytes = recovered_bytes.saturating_add(act_u64);
        bad_substituted_bytes = bad_substituted_bytes.saturating_add(chunk_bad_bytes);
        readable_bytes = readable_bytes.saturating_add(act_u64.saturating_sub(chunk_bad_bytes));
        pos = pos.saturating_add(act_u64);

        if actual < req {
            break;
        }
    }

    writer.flush()?;
    let bad_ranges = merge_ranges(all_bad_ranges);
    let bad_sector_count = bad_ranges.iter().fold(0u64, |acc, r| {
        acc.saturating_add(r.len.div_ceil(sector_bytes))
    });

    Ok(StreamedCarveMetrics {
        recovered_bytes,
        readable_bytes,
        bad_sector_count,
        bad_substituted_bytes,
        bad_ranges,
        all_bytes_zero: recovered_bytes > 0 && all_bytes_zero,
        sha256_hex: hex::encode(sha.finalize()),
    })
}

/// Runs the full Two-Stage Parallel & Streaming Carver (`Stage 1: rayon + aho-corasick/memchr` ->
/// `Stage 2: bounded forward streaming + structural/CRC validators + Mapfile bad-sector status ranking`),
/// saving recovered artifacts safely under `<output_dir>/files/<artifact_id>__<sanitized_name>`.
pub fn carve_device_to_dir(
    device: &dyn BlockDevice,
    mapfile: Option<&Mapfile>,
    output_dir: &Path,
    config: &CarverConfig,
) -> CarverResult<CarveSessionReport> {
    let stage1_candidates =
        scan_headers_parallel(device, &config.scope, config.stage1_chunk_size_bytes)?;

    let mut artifacts = Vec::new();
    let mut seq = config.starting_artifact_seq;
    let mut verified_container_end: u64 = 0;
    let mut skipped_embedded_candidates = 0u64;
    let mut rejected_false_positives = 0u64;

    let mf_ctx = mapfile.map(|mf| (mf, config.partition_base_offset));

    let total_candidates = stage1_candidates.len() as u64;
    for (cand_idx, cand) in stage1_candidates.iter().enumerate() {
        forensic_core::check_io_interrupted()?;
        forensic_core::report_progress_stage(7000, 9200, (cand_idx as u64) + 1, total_candidates);
        if config.suppress_embedded_subheaders && cand.offset < verified_container_end {
            skipped_embedded_candidates = skipped_embedded_candidates.saturating_add(1);
            continue;
        }

        let max_size = config.max_sizes.limit_for(cand.family);
        let outcome = validate_candidate_stream(device, cand.offset, cand.family, max_size)?;

        let (
            file_type,
            carved_len,
            expected_len,
            structural_check,
            conflict_reason,
            trunc_note,
            suppress_interior,
        ): (
            CarvedFileType,
            u64,
            u64,
            StructuralCheckState,
            Option<String>,
            Option<String>,
            bool,
        ) = match outcome {
            ValidationOutcome::RejectFalsePositive => {
                rejected_false_positives = rejected_false_positives.saturating_add(1);
                continue;
            }
            ValidationOutcome::VerifiedFull {
                file_type,
                carved_len,
            } => (
                file_type,
                carved_len,
                carved_len,
                StructuralCheckState::Passed,
                None,
                None,
                true,
            ),
            ValidationOutcome::PartialTruncated {
                file_type,
                carved_len,
                expected_len,
                reason,
            } => (
                file_type,
                carved_len,
                expected_len.max(carved_len.saturating_add(1)),
                StructuralCheckState::Unverified,
                None,
                Some(reason),
                false,
            ),
            ValidationOutcome::CarvedConflict {
                file_type,
                carved_len,
                reason,
            } => (
                file_type,
                carved_len,
                carved_len,
                StructuralCheckState::Failed {
                    reason: reason.clone(),
                },
                Some(reason),
                None,
                false,
            ),
        };

        if carved_len == 0 {
            rejected_false_positives = rejected_false_positives.saturating_add(1);
            continue;
        }

        if suppress_interior {
            verified_container_end =
                verified_container_end.max(cand.offset.saturating_add(carved_len));
        }

        let artifact_id = format!("ART-{seq:06}");
        seq = seq.saturating_add(1);

        let global_offset = config.partition_base_offset.saturating_add(cand.offset);
        let generated_name = format!("carved_0x{global_offset:010x}.{}", file_type.extension());
        let safe_dest = build_safe_recovery_path(output_dir, &artifact_id, &generated_name);

        let metrics =
            stream_carved_range_to_file(device, cand.offset, carved_len, mf_ctx, &safe_dest)?;

        let fatal_error = if metrics.readable_bytes == 0 && !metrics.bad_ranges.is_empty() {
            Some(String::from(
                "entire carved extent consists of unreadable bad sectors (0 readable bytes)",
            ))
        } else {
            None
        };

        let status = evaluate_recovery_status(&StatusEvaluationInput {
            fatal_error,
            expected_bytes: expected_len,
            recovered_bytes: metrics.recovered_bytes,
            readable_bytes: metrics.readable_bytes,
            bad_ranges: metrics.bad_ranges,
            all_bytes_zero: metrics.all_bytes_zero,
            carve_conflict_reason: conflict_reason.clone(),
            structural_check: structural_check.clone(),
        });

        let notes = trunc_note.or(conflict_reason);
        let error_code = match &status {
            RecoveryStatus::Failed { .. } => Some(String::from("E_CARVE_FAILED")),
            RecoveryStatus::PartialBadSector { .. } => {
                Some(String::from("E_CARVE_BAD_SECTOR_OVERLAP"))
            }
            RecoveryStatus::PartialTruncated { .. } => Some(String::from("E_CARVE_TRUNCATED")),
            RecoveryStatus::RecoveredCarvedConflict { .. } => {
                Some(String::from("E_CARVE_STRUCTURAL_CONFLICT"))
            }
            _ => None,
        };

        let mut extra_metadata = BTreeMap::new();
        extra_metadata.insert(
            String::from("carved_format"),
            String::from(file_type.extension()),
        );
        extra_metadata.insert(
            String::from("carve_offset_bytes"),
            global_offset.to_string(),
        );

        let record = ArtifactRecord::new(ArtifactRecordInit {
            artifact_id,
            status,
            readable_bytes: metrics.readable_bytes,
            discovery_method: String::from(file_type.discovery_method()),
            original_path: String::from("[Unallocated]"),
            recovered_local_path: Some(safe_dest.display().to_string()),
            file_name: generated_name,
            size_bytes: expected_len,
            recovered_bytes: metrics.recovered_bytes,
            physical_extents: vec![PhysicalExtent::new(global_offset, metrics.recovered_bytes)],
            timestamps_utc: BTreeMap::new(),
            bad_sector_count: metrics.bad_sector_count,
            bad_substituted_bytes: metrics.bad_substituted_bytes,
            sha256_recovered: Some(metrics.sha256_hex),
            structural_check,
            notes,
            error_code,
            extra_metadata,
        });

        artifacts.push(record);
    }

    Ok(CarveSessionReport {
        stage1_candidates,
        skipped_embedded_candidates,
        rejected_false_positives,
        artifacts,
    })
}
