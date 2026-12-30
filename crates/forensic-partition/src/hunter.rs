use std::collections::BTreeSet;

use forensic_core::{BlockDevice, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::error::PartitionResult;
use crate::sanity::{
    evaluate_exfat_vbr, evaluate_ext4_superblock, evaluate_fat32_vbr, evaluate_ntfs_vbr,
    DetectedFsFormat, HuntedPartitionCandidate,
};
use crate::types::DiscoveredPartition;

/// Modern partition alignment boundary: `1 MiB` (`1_048_576` bytes = `2048` 512-byte sectors).
pub const MODERN_ALIGNMENT_1MIB: u64 = 1024 * 1024;

/// Fine scan step size for deep sector hunting (`512` bytes).
pub const DEEP_SCAN_STEP_512B: u64 = 512;

/// Default minimum confidence score (`0..=100`) required for a candidate to be accepted as a valid partition.
pub const DEFAULT_MIN_CONFIDENCE: u8 = 60;

/// Streaming read window (`1 MiB`) used by `Deep512B` mode to avoid millions of 512B syscalls.
const DEEP_SCAN_WINDOW_BYTES: usize = 1024 * 1024;

/// Scan granularity for the VBR / Superblock Hunter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HuntMode {
    /// Fast scan checking modern `1 MiB` (`2048` sectors) boundaries first.
    FastAligned1MiB,
    /// Full 512-byte sector-by-sector deep scan across the entire device.
    Deep512B,
}

/// Configuration for [`hunt_partitions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntConfig {
    pub mode: HuntMode,
    pub min_confidence: u8,
}

impl Default for HuntConfig {
    fn default() -> Self {
        Self {
            mode: HuntMode::FastAligned1MiB,
            min_confidence: DEFAULT_MIN_CONFIDENCE,
        }
    }
}

impl HuntConfig {
    pub const fn fast_1mib() -> Self {
        Self {
            mode: HuntMode::FastAligned1MiB,
            min_confidence: DEFAULT_MIN_CONFIDENCE,
        }
    }

    pub const fn deep_512b() -> Self {
        Self {
            mode: HuntMode::Deep512B,
            min_confidence: DEFAULT_MIN_CONFIDENCE,
        }
    }
}

/// Output of a VBR / Superblock hunting pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntReport {
    pub mode: HuntMode,
    pub offsets_probed: u64,
    /// High-confidence partitions passing format sanity checks (`passed_sanity && confidence_score >= min_confidence`),
    /// deduplicated against backup boot sectors of primary volumes.
    pub candidates: Vec<HuntedPartitionCandidate>,
    /// Signature hits (e.g. accidental `"NTFS    "` strings in data sectors) filtered out due to low confidence / failed BPB sanity.
    pub rejected_candidates: Vec<HuntedPartitionCandidate>,
}

impl HuntReport {
    pub fn to_discovered_partitions(&self) -> Vec<DiscoveredPartition> {
        self.candidates
            .iter()
            .enumerate()
            .map(|(i, c)| c.to_discovered_partition(i))
            .collect()
    }
}

/// Evaluates all four filesystem signatures (FAT32, exFAT, NTFS, ext4) at `partition_offset`
/// given the already-read 512 bytes at `partition_offset` and optional `ext4_magic_at_plus_1080`.
fn evaluate_offset_with_prefilter(
    device: &dyn BlockDevice,
    partition_offset: u64,
    sector0: &[u8; 512],
    check_ext4: bool,
    out_raw_hits: &mut Vec<HuntedPartitionCandidate>,
) -> PartitionResult<()> {
    if &sector0[82..90] == b"FAT32   " {
        if let Some(cand) = evaluate_fat32_vbr(device, partition_offset, sector0)? {
            out_raw_hits.push(cand);
        }
    }
    if &sector0[3..11] == b"EXFAT   " {
        if let Some(cand) = evaluate_exfat_vbr(device, partition_offset, sector0)? {
            out_raw_hits.push(cand);
        }
    }
    if &sector0[3..11] == b"NTFS    " {
        if let Some(cand) = evaluate_ntfs_vbr(device, partition_offset, sector0)? {
            out_raw_hits.push(cand);
        }
    }
    if check_ext4 {
        if let Some(cand) = evaluate_ext4_superblock(device, partition_offset)? {
            out_raw_hits.push(cand);
        }
    }
    Ok(())
}

/// Hunts for lost or deleted FAT32, exFAT, NTFS, and ext4 partitions on raw/unpartitioned media.
pub fn hunt_partitions(
    device: &dyn BlockDevice,
    config: HuntConfig,
) -> PartitionResult<HuntReport> {
    let total_bytes = device.size_bytes();
    let mut raw_hits: Vec<HuntedPartitionCandidate> = Vec::new();
    let mut offsets_probed = 0u64;

    match config.mode {
        HuntMode::FastAligned1MiB => {
            let mut offset = 0u64;
            let mut sector0 = [0u8; 512];
            while offset.saturating_add(512) <= total_bytes {
                offsets_probed = offsets_probed.saturating_add(1);
                if matches!(device.read_at(offset, &mut sector0)?, ReadStatus::Full) {
                    let can_have_ext4 = offset.saturating_add(2048) <= total_bytes;
                    evaluate_offset_with_prefilter(
                        device,
                        offset,
                        &sector0,
                        can_have_ext4,
                        &mut raw_hits,
                    )?;
                }
                offset = offset.saturating_add(MODERN_ALIGNMENT_1MIB);
            }
        }
        HuntMode::Deep512B => {
            // Stream in 1 MiB windows with a 2048-byte lookahead overlap so both `sector0` (+0..+512)
            // and ext4 superblock magic (+1024 + 56 = +1080..+1082) are checked in RAM before issuing
            // any secondary backup-sector verification reads!
            let overlap = 2048usize;
            let buf_cap = DEEP_SCAN_WINDOW_BYTES + overlap;
            let mut window = vec![0u8; buf_cap];
            let mut base_offset = 0u64;

            while base_offset.saturating_add(512) <= total_bytes {
                let remaining = (total_bytes - base_offset) as usize;
                let to_read = remaining.min(buf_cap);
                window[..to_read].fill(0);

                let valid_bytes = match device.read_at(base_offset, &mut window[..to_read])? {
                    ReadStatus::Full => to_read,
                    ReadStatus::Partial { bytes_read } => bytes_read,
                    ReadStatus::BadSector {
                        readable_bytes,
                        bad_ranges,
                    } => {
                        let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                        readable_bytes.saturating_add(bad_sum).min(to_read)
                    }
                    ReadStatus::Eof => break,
                };

                if valid_bytes < 512 {
                    break;
                }

                // Advance up to `DEEP_SCAN_WINDOW_BYTES` (or through EOF if this is the final window)
                let step_limit = if base_offset + (valid_bytes as u64) >= total_bytes {
                    valid_bytes.saturating_sub(512)
                } else {
                    DEEP_SCAN_WINDOW_BYTES
                        .saturating_sub(512)
                        .min(valid_bytes.saturating_sub(512))
                };

                let mut local_off = 0usize;
                while local_off <= step_limit {
                    offsets_probed = offsets_probed.saturating_add(1);
                    let abs_offset = base_offset + (local_off as u64);

                    let mut sector0 = [0u8; 512];
                    sector0.copy_from_slice(&window[local_off..local_off + 512]);

                    let ext4_magic_hit = if local_off + 1082 <= valid_bytes {
                        u16::from_le_bytes([window[local_off + 1080], window[local_off + 1081]])
                            == 0xEF53
                    } else if abs_offset.saturating_add(2048) <= total_bytes {
                        let mut magic_bytes = [0u8; 2];
                        matches!(
                            device.read_at(abs_offset + 1080, &mut magic_bytes)?,
                            ReadStatus::Full
                        ) && u16::from_le_bytes(magic_bytes) == 0xEF53
                    } else {
                        false
                    };

                    evaluate_offset_with_prefilter(
                        device,
                        abs_offset,
                        &sector0,
                        ext4_magic_hit,
                        &mut raw_hits,
                    )?;

                    local_off += DEEP_SCAN_STEP_512B as usize;
                }

                base_offset = base_offset.saturating_add(DEEP_SCAN_WINDOW_BYTES as u64);
            }
        }
    }

    // Separate valid high-confidence candidates from low-confidence false positives,
    // and suppress duplicate hits on backup boot sectors belonging to an already-found primary VBR.
    let mut backup_offsets_of_valid_primaries: BTreeSet<(DetectedFsFormat, u64)> = BTreeSet::new();
    for cand in &raw_hits {
        if cand.passed_sanity && cand.confidence_score >= config.min_confidence {
            if let Some(bkup_off) = cand.backup_structure_offset {
                backup_offsets_of_valid_primaries.insert((cand.format, bkup_off));
            }
        }
    }

    let mut candidates = Vec::new();
    let mut rejected_candidates = Vec::new();

    for cand in raw_hits {
        // Skip if this sector is the verified backup boot sector of an already-confirmed primary VBR
        if backup_offsets_of_valid_primaries.contains(&(cand.format, cand.start_offset_bytes)) {
            continue;
        }
        if cand.passed_sanity && cand.confidence_score >= config.min_confidence {
            candidates.push(cand);
        } else {
            rejected_candidates.push(cand);
        }
    }

    Ok(HuntReport {
        mode: config.mode,
        offsets_probed,
        candidates,
        rejected_candidates,
    })
}
