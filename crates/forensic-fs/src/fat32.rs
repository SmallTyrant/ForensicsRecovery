use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;

use forensic_core::{
    BlockDevice, CoreResult, FileReadOutcome, FileSystemAdapter, ForensicError, PhysicalExtent,
    ReadStatus, ScannedEntry,
};
use forensic_io::Mapfile;

use crate::common::{
    decode_fat_local_date_only, decode_fat_local_timestamp, push_coalesced_extent,
    stream_entry_with_mapfile, ATTR_ERROR_CODE, ATTR_FORENSIC_NOTES, ATTR_UNRECOVERABLE_RUN,
};

const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
const FAT32_MASK: u32 = 0x0FFF_FFFF;
const MAX_DIR_ENTRIES_PER_DIR: usize = 65_536;

#[derive(Debug, Clone)]
struct Fat32Bpb {
    cluster_size_bytes: u64,
    fat_start_byte: u64,
    data_start_byte: u64,
    root_cluster: u32,
    total_clusters: u64,
}

impl Fat32Bpb {
    fn parse(sector0: &[u8; 512], device_size: u64) -> Option<Self> {
        if sector0[510..512] != [0x55, 0xAA] {
            return None;
        }
        let jump_ok = (sector0[0] == 0xEB && sector0[2] == 0x90) || sector0[0] == 0xE9;
        if !jump_ok {
            return None;
        }

        let bps = u16::from_le_bytes([sector0[11], sector0[12]]);
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        let spc = sector0[13];
        if spc == 0 || !spc.is_power_of_two() || (u32::from(bps) * u32::from(spc) > 65_536) {
            return None;
        }

        let reserved_sectors = u16::from_le_bytes([sector0[14], sector0[15]]);
        let num_fats = sector0[16];
        let root_entries = u16::from_le_bytes([sector0[17], sector0[18]]);
        let total16 = u16::from_le_bytes([sector0[19], sector0[20]]);
        let fat16 = u16::from_le_bytes([sector0[22], sector0[23]]);

        if reserved_sectors == 0
            || !(1..=4).contains(&num_fats)
            || root_entries != 0
            || total16 != 0
            || fat16 != 0
        {
            return None;
        }

        let total32 = u32::from_le_bytes([sector0[32], sector0[33], sector0[34], sector0[35]]);
        let fat32 = u32::from_le_bytes([sector0[36], sector0[37], sector0[38], sector0[39]]);
        let root_cluster =
            u32::from_le_bytes([sector0[44], sector0[45], sector0[46], sector0[47]]) & FAT32_MASK;

        if total32 == 0 || fat32 == 0 || root_cluster < 2 {
            return None;
        }
        if &sector0[82..90] != b"FAT32   " {
            return None;
        }

        let data_start_sector =
            u64::from(reserved_sectors) + u64::from(num_fats) * u64::from(fat32);
        if u64::from(total32) <= data_start_sector {
            return None;
        }

        let vol_bytes = u64::from(total32).checked_mul(u64::from(bps))?;
        if vol_bytes > device_size {
            return None;
        }

        let total_clusters = (u64::from(total32) - data_start_sector) / u64::from(spc);
        if total_clusters < 2 || u64::from(root_cluster) >= total_clusters + 2 {
            return None;
        }

        Some(Self {
            cluster_size_bytes: u64::from(bps) * u64::from(spc),
            fat_start_byte: u64::from(reserved_sectors) * u64::from(bps),
            data_start_byte: data_start_sector * u64::from(bps),
            root_cluster,
            total_clusters,
        })
    }

    const fn max_valid_cluster(&self) -> u64 {
        self.total_clusters + 1
    }

    const fn is_valid_cluster(&self, cluster: u32) -> bool {
        let c = cluster as u64;
        c >= 2 && c <= self.max_valid_cluster()
    }

    const fn cluster_to_offset(&self, cluster: u32) -> u64 {
        self.data_start_byte
            .saturating_add((cluster as u64 - 2).saturating_mul(self.cluster_size_bytes))
    }
}

/// Computes the official FAT 8-bit LFN checksum over an 11-byte 8.3 short directory name.
pub fn fat_lfn_short_checksum(short_11: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_11 {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

/// Verifies whether `expected_checksum` can match a deleted 8.3 short name (`short_11[0] == 0xE5`)
/// for at least one valid original leading byte `c0` (`0x20..=0xFF`, `c0 != 0xE5`).
fn verify_deleted_lfn_checksum(short_11_deleted: &[u8; 11], expected_checksum: u8) -> bool {
    let mut probe = *short_11_deleted;
    for c0 in 0x20u8..=0xFFu8 {
        if c0 == 0xE5 {
            continue;
        }
        probe[0] = c0;
        if fat_lfn_short_checksum(&probe) == expected_checksum {
            return true;
        }
    }
    false
}

fn extract_lfn_slot_utf16(slot_32: &[u8]) -> Vec<u16> {
    let mut units = Vec::with_capacity(13);
    let ranges = [(1usize, 11usize), (14, 26), (28, 32)];
    for (start, end) in ranges {
        for pair in slot_32[start..end].as_chunks::<2>().0 {
            let ch = u16::from_le_bytes(*pair);
            if ch == 0x0000 || ch == 0xFFFF {
                return units;
            }
            units.push(ch);
        }
    }
    units
}

fn format_short_83_name(short_11: &[u8; 11], nt_case_flags: u8, is_deleted: bool) -> String {
    let mut raw_stem = [0u8; 8];
    raw_stem.copy_from_slice(&short_11[0..8]);
    if is_deleted && raw_stem[0] == 0xE5 {
        raw_stem[0] = b'_';
    } else if !is_deleted && raw_stem[0] == 0x05 {
        raw_stem[0] = 0xE5;
    }

    let stem_trimmed = String::from_utf8_lossy(&raw_stem)
        .trim_end_matches(' ')
        .to_string();
    let ext_trimmed = String::from_utf8_lossy(&short_11[8..11])
        .trim_end_matches(' ')
        .to_string();

    let stem = if (nt_case_flags & 0x08) != 0 {
        stem_trimmed.to_ascii_lowercase()
    } else {
        stem_trimmed
    };
    let ext = if (nt_case_flags & 0x10) != 0 {
        ext_trimmed.to_ascii_lowercase()
    } else {
        ext_trimmed
    };

    if ext.is_empty() {
        stem
    } else {
        format!("{stem}.{ext}")
    }
}

#[derive(Debug, Clone)]
struct PendingLfnSlot {
    is_deleted: bool,
    ord: u8,
    checksum: u8,
    utf16_part: Vec<u16>,
}

/// Pure-Rust read-only FAT32 [`FileSystemAdapter`].
#[derive(Default)]
pub struct Fat32Adapter {
    mapfile: Option<(Arc<Mapfile>, u64)>,
}

impl Fat32Adapter {
    pub const fn new() -> Self {
        Self { mapfile: None }
    }

    /// Creates a [`Fat32Adapter`] bound to a [`Mapfile`] (and partition physical `base_offset`)
    /// so `FileSystemAdapter::read_file` automatically queries `Mapfile::query_bad_ranges()` first.
    pub fn with_mapfile(mapfile: Arc<Mapfile>, partition_base_offset: u64) -> Self {
        Self {
            mapfile: Some((mapfile, partition_base_offset)),
        }
    }

    fn read_bpb(device: &dyn BlockDevice) -> CoreResult<Option<Fat32Bpb>> {
        let mut s0 = [0u8; 512];
        match device.read_at(0, &mut s0)? {
            ReadStatus::Full => Ok(Fat32Bpb::parse(&s0, device.size_bytes())),
            ReadStatus::Partial { .. } | ReadStatus::BadSector { .. } | ReadStatus::Eof => Ok(None),
        }
    }

    fn read_fat_entry(device: &dyn BlockDevice, bpb: &Fat32Bpb, cluster: u32) -> CoreResult<u32> {
        let entry_offset = bpb.fat_start_byte.saturating_add(u64::from(cluster) * 4);
        let mut raw = [0u8; 4];
        match device.read_at(entry_offset, &mut raw)? {
            ReadStatus::Full => Ok(u32::from_le_bytes(raw) & FAT32_MASK),
            _ => Ok(FAT32_BAD_CLUSTER),
        }
    }

    /// Traces an active FAT32 cluster chain with strict `BTreeSet<u32>` cycle detection.
    fn trace_active_chain(
        device: &dyn BlockDevice,
        bpb: &Fat32Bpb,
        start_cluster: u32,
        max_clusters: usize,
    ) -> CoreResult<(Vec<u32>, Vec<String>)> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut notes = Vec::new();

        if !bpb.is_valid_cluster(start_cluster) {
            notes.push(format!(
                "FAT32_INVALID_START_CLUSTER: start_cluster={start_cluster} out of valid range"
            ));
            return Ok((chain, notes));
        }

        let mut curr = start_cluster;
        while chain.len() < max_clusters {
            if !visited.insert(curr) {
                notes.push(format!(
                    "FAT32_CLUSTER_CHAIN_LOOP_DETECTED: cycle at cluster {curr}"
                ));
                break;
            }
            chain.push(curr);
            if chain.len() == max_clusters {
                break;
            }

            let next = Self::read_fat_entry(device, bpb, curr)?;
            if next >= FAT32_EOC_MIN {
                break;
            }
            if next == 0 {
                notes.push(format!(
                    "FAT32_CHAIN_BROKEN_FREE: unexpected free FAT entry (0) after cluster {curr}"
                ));
                break;
            }
            if next == FAT32_BAD_CLUSTER {
                notes.push(format!(
                    "FAT32_BAD_CLUSTER_MARKER: FAT marked cluster after {curr} as bad (0x0FFFFFF7)"
                ));
                break;
            }
            if !bpb.is_valid_cluster(next) {
                notes.push(format!(
                    "FAT32_CHAIN_OUT_OF_RANGE: next cluster {next} exceeds volume max {}",
                    bpb.max_valid_cluster()
                ));
                break;
            }
            curr = next;
        }

        Ok((chain, notes))
    }

    fn clusters_to_extents(bpb: &Fat32Bpb, clusters: &[u32]) -> Vec<PhysicalExtent> {
        let mut extents = Vec::new();
        for &c in clusters {
            push_coalesced_extent(
                &mut extents,
                bpb.cluster_to_offset(c),
                bpb.cluster_size_bytes,
            );
        }
        extents
    }

    fn assemble_pending_lfn(
        pending: &[PendingLfnSlot],
        short_11: &[u8; 11],
        is_deleted_entry: bool,
        notes: &mut Vec<String>,
    ) -> Option<String> {
        if pending.is_empty() {
            return None;
        }

        if !is_deleted_entry {
            let expected_chk = fat_lfn_short_checksum(short_11);
            // Active LFN entries must all be active, share `expected_chk`, start with `0x40` last-entry flag,
            // and count down `N, N-1, ..., 1` to the final slot immediately preceding the 8.3 entry.
            let first = &pending[0];
            let count = pending.len();
            if first.is_deleted || (first.ord & 0x40) == 0 || (first.ord & 0x1F) as usize != count {
                notes.push(String::from(
                    "FAT32_LFN_SEQUENCE_INVALID: orphaned or broken active LFN sequence ignored",
                ));
                return None;
            }

            for (i, slot) in pending.iter().enumerate() {
                let expected_seq = (count - i) as u8;
                if slot.is_deleted
                    || (slot.ord & 0x1F) != expected_seq
                    || slot.checksum != expected_chk
                {
                    notes.push(format!(
                        "FAT32_LFN_CHECKSUM_MISMATCH: expected 0x{expected_chk:02X}, got 0x{:02X}",
                        slot.checksum
                    ));
                    return None;
                }
            }

            let mut all_units = Vec::with_capacity(count * 13);
            for slot in pending.iter().rev() {
                all_units.extend_from_slice(&slot.utf16_part);
            }
            let decoded = String::from_utf16_lossy(&all_units);
            if decoded.is_empty() {
                None
            } else {
                Some(decoded)
            }
        } else {
            // Deleted LFN entries have `slot[0] == 0xE5`, so sequence numbers in `ord` were overwritten,
            // while `slot.checksum` (`entry[13]`) remains intact. Take contiguous trailing deleted LFN slots
            // sharing the checksum right before the deleted 8.3 entry and verify checksum feasibility!
            let target_chk = pending.last().map_or(0, |s| s.checksum);
            let mut matching_tail: Vec<&PendingLfnSlot> = Vec::new();
            for slot in pending.iter().rev() {
                if slot.is_deleted && slot.checksum == target_chk && matching_tail.len() < 20 {
                    matching_tail.push(slot);
                } else {
                    break;
                }
            }

            if matching_tail.is_empty() {
                return None;
            }
            if !verify_deleted_lfn_checksum(short_11, target_chk) {
                notes.push(format!(
                    "FAT32_DELETED_LFN_CHECKSUM_MISMATCH: LFN checksum 0x{target_chk:02X} incompatible with deleted 8.3 entry"
                ));
                return None;
            }

            // `matching_tail` was collected `.rev()`, which already puts disk slots (`N..=1`) into `1..=N` order!
            let mut all_units = Vec::with_capacity(matching_tail.len() * 13);
            for slot in matching_tail {
                all_units.extend_from_slice(&slot.utf16_part);
            }
            let decoded = String::from_utf16_lossy(&all_units);
            if decoded.is_empty() {
                None
            } else {
                Some(decoded)
            }
        }
    }

    fn scan_directory_recursive(
        device: &dyn BlockDevice,
        bpb: &Fat32Bpb,
        dir_cluster: u32,
        dir_path: &str,
        visited_dirs: &mut BTreeSet<u32>,
        next_id: &mut u64,
        out_entries: &mut Vec<ScannedEntry>,
    ) -> CoreResult<()> {
        if !visited_dirs.insert(dir_cluster) {
            return Ok(());
        }

        let max_dir_clusters =
            ((MAX_DIR_ENTRIES_PER_DIR * 32) as u64).div_ceil(bpb.cluster_size_bytes) as usize;
        let (dir_chain, _) =
            Self::trace_active_chain(device, bpb, dir_cluster, max_dir_clusters.max(1))?;

        let mut dir_buf = vec![0u8; bpb.cluster_size_bytes as usize];
        let mut pending_lfn: Vec<PendingLfnSlot> = Vec::new();
        let mut entries_seen = 0usize;

        'dir_loop: for cluster in dir_chain {
            let off = bpb.cluster_to_offset(cluster);
            let valid_len = match device.read_at(off, &mut dir_buf)? {
                ReadStatus::Full => dir_buf.len(),
                ReadStatus::Partial { bytes_read } => bytes_read,
                ReadStatus::BadSector {
                    readable_bytes,
                    bad_ranges,
                } => {
                    let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                    readable_bytes.saturating_add(bad_sum).min(dir_buf.len())
                }
                ReadStatus::Eof => break,
            };

            for raw_slot in dir_buf[..valid_len].as_chunks::<32>().0 {
                if entries_seen >= MAX_DIR_ENTRIES_PER_DIR {
                    break 'dir_loop;
                }
                entries_seen += 1;

                let first_byte = raw_slot[0];
                if first_byte == 0x00 {
                    break 'dir_loop;
                }

                let attr = raw_slot[11];
                let is_deleted = first_byte == 0xE5;

                // LFN entry (`ATTR_LONG_NAME == 0x0F`)
                if attr == 0x0F {
                    if !is_deleted && (first_byte & 0x40) != 0 {
                        pending_lfn.clear();
                    }
                    pending_lfn.push(PendingLfnSlot {
                        is_deleted,
                        ord: first_byte,
                        checksum: raw_slot[13],
                        utf16_part: extract_lfn_slot_utf16(raw_slot),
                    });
                    continue;
                }

                // Volume label entry (`ATTR_VOLUME_ID == 0x08`) -> skip and reset pending LFN
                if (attr & 0x08) != 0 {
                    pending_lfn.clear();
                    continue;
                }

                let mut short_11 = [0u8; 11];
                short_11.copy_from_slice(&raw_slot[0..11]);
                let mut entry_notes: Vec<String> = Vec::new();

                let lfn_name = Self::assemble_pending_lfn(
                    &pending_lfn,
                    &short_11,
                    is_deleted,
                    &mut entry_notes,
                );
                pending_lfn.clear();

                let short_name = format_short_83_name(&short_11, raw_slot[12], is_deleted);
                if short_name == "." || short_name == ".." || short_name.is_empty() {
                    continue;
                }

                let file_name = lfn_name.unwrap_or(short_name);
                let full_path = if dir_path == "/" {
                    format!("/{file_name}")
                } else {
                    format!("{dir_path}/{file_name}")
                };

                let fst_clus_hi = u16::from_le_bytes([raw_slot[20], raw_slot[21]]);
                let fst_clus_lo = u16::from_le_bytes([raw_slot[26], raw_slot[27]]);
                let first_cluster =
                    ((u32::from(fst_clus_hi) << 16) | u32::from(fst_clus_lo)) & FAT32_MASK;
                let is_directory = (attr & 0x10) != 0;

                if is_directory {
                    if !is_deleted && bpb.is_valid_cluster(first_cluster) {
                        Self::scan_directory_recursive(
                            device,
                            bpb,
                            first_cluster,
                            &full_path,
                            visited_dirs,
                            next_id,
                            out_entries,
                        )?;
                    }
                    continue;
                }

                let size_bytes = u64::from(u32::from_le_bytes([
                    raw_slot[28],
                    raw_slot[29],
                    raw_slot[30],
                    raw_slot[31],
                ]));

                let mut timestamps_utc = BTreeMap::new();
                let crt_tenth = raw_slot[13];
                let crt_time = u16::from_le_bytes([raw_slot[14], raw_slot[15]]);
                let crt_date = u16::from_le_bytes([raw_slot[16], raw_slot[17]]);
                let acc_date = u16::from_le_bytes([raw_slot[18], raw_slot[19]]);
                let wrt_time = u16::from_le_bytes([raw_slot[22], raw_slot[23]]);
                let wrt_date = u16::from_le_bytes([raw_slot[24], raw_slot[25]]);

                if let Some(ts) = decode_fat_local_timestamp(crt_date, crt_time, crt_tenth) {
                    timestamps_utc.insert(String::from("created"), ts);
                }
                if let Some(ts) = decode_fat_local_timestamp(wrt_date, wrt_time, 0) {
                    timestamps_utc.insert(String::from("modified"), ts);
                }
                if let Some(ts) = decode_fat_local_date_only(acc_date) {
                    timestamps_utc.insert(String::from("accessed"), ts);
                }

                let mut extra_attributes = BTreeMap::new();
                extra_attributes.insert(
                    String::from("timestamp_timezone_note"),
                    String::from("local_unqualified"),
                );

                let mut physical_extents = Vec::new();
                let needed_clusters = if size_bytes == 0 {
                    0usize
                } else {
                    size_bytes.div_ceil(bpb.cluster_size_bytes) as usize
                };

                if size_bytes > 0 {
                    // Critical Forensic Rule: On FAT32 volumes with > 65,535 clusters, Windows clears
                    // `FstClusHI` to 0 on deletion. Never silently extract wrong low-bank clusters!
                    if is_deleted && bpb.total_clusters > 65_535 && fst_clus_hi == 0 {
                        let fat_state = if bpb.is_valid_cluster(first_cluster) {
                            Self::read_fat_entry(device, bpb, first_cluster).unwrap_or(0)
                        } else {
                            0
                        };
                        let fat_desc = if fat_state == 0 {
                            "low-cluster FAT entry is free; contiguous_allocation_estimated=false (blocked due to high-word loss; marked as carving supplement target)"
                        } else {
                            "low-cluster candidate is actively allocated; contiguous_allocation_estimated=false (marked as carving supplement target)"
                        };
                        entry_notes.push(format!(
                            "FAT32_HI_CLUSTER_ZEROED: volume has {} clusters (>65535) and deleted entry FstClusHI==0; {fat_desc}",
                            bpb.total_clusters
                        ));
                        extra_attributes.insert(
                            String::from(ATTR_ERROR_CODE),
                            String::from("FAT32_HI_CLUSTER_ZEROED"),
                        );
                        extra_attributes
                            .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                        extra_attributes.insert(
                            String::from("contiguous_allocation_estimated"),
                            String::from("false"),
                        );
                        extra_attributes.insert(
                            String::from("carving_supplement_target"),
                            String::from("true"),
                        );
                    } else if !bpb.is_valid_cluster(first_cluster) {
                        entry_notes.push(format!(
                            "FAT32_INVALID_START_CLUSTER: cluster {first_cluster} invalid for non-empty file"
                        ));
                        extra_attributes
                            .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                    } else if !is_deleted {
                        let (clusters, chain_notes) =
                            Self::trace_active_chain(device, bpb, first_cluster, needed_clusters)?;
                        entry_notes.extend(chain_notes);
                        physical_extents = Self::clusters_to_extents(bpb, &clusters);
                    } else {
                        // Deleted file on `<= 65535`-cluster volume (or preserved `FstClusHI != 0`):
                        // Check FAT entry: if cleared to 0 on delete, estimate contiguous run and document explicitly!
                        let first_fat = Self::read_fat_entry(device, bpb, first_cluster)?;
                        if first_fat == 0 {
                            let mut est_clusters = Vec::with_capacity(needed_clusters);
                            let mut reallocated_count = 0usize;
                            for step in 0..needed_clusters {
                                let cand_c = first_cluster.saturating_add(step as u32);
                                if !bpb.is_valid_cluster(cand_c) {
                                    break;
                                }
                                if step > 0 && Self::read_fat_entry(device, bpb, cand_c)? != 0 {
                                    reallocated_count += 1;
                                }
                                est_clusters.push(cand_c);
                            }
                            extra_attributes.insert(
                                String::from("contiguous_allocation_estimated"),
                                String::from("true"),
                            );
                            entry_notes.push(format!(
                                "FAT32_FAT_ENTRY_ZEROED: contiguous_allocation_estimated=true ({} clusters from start_cluster={first_cluster})",
                                est_clusters.len()
                            ));
                            if reallocated_count > 0 {
                                entry_notes.push(format!(
                                    "FAT32_DELETED_CLUSTER_REALLOCATED_CONFLICT: {reallocated_count} trailing cluster(s) have non-zero FAT entries"
                                ));
                            }
                            physical_extents = Self::clusters_to_extents(bpb, &est_clusters);
                        } else {
                            // Start cluster FAT entry is non-zero on a deleted entry -> already reallocated!
                            let mut est_clusters = Vec::with_capacity(needed_clusters);
                            for step in 0..needed_clusters {
                                let cand_c = first_cluster.saturating_add(step as u32);
                                if !bpb.is_valid_cluster(cand_c) {
                                    break;
                                }
                                est_clusters.push(cand_c);
                            }
                            extra_attributes.insert(
                                String::from("contiguous_allocation_estimated"),
                                String::from("true"),
                            );
                            entry_notes.push(format!(
                                "FAT32_DELETED_START_CLUSTER_REALLOCATED: start_cluster={first_cluster} has non-zero FAT entry 0x{first_fat:08X}; contiguous_allocation_estimated=true"
                            ));
                            physical_extents = Self::clusters_to_extents(bpb, &est_clusters);
                        }
                    }
                }

                if !entry_notes.is_empty() {
                    extra_attributes
                        .insert(String::from(ATTR_FORENSIC_NOTES), entry_notes.join("; "));
                }

                *next_id = next_id.saturating_add(1);
                out_entries.push(ScannedEntry {
                    entry_id: format!("FAT32-{next_id:06}"),
                    discovery_method: String::from(if is_deleted {
                        "FAT32_Deleted"
                    } else {
                        "FAT32_Active"
                    }),
                    original_path: full_path,
                    file_name,
                    size_bytes,
                    is_deleted,
                    physical_extents,
                    timestamps_utc,
                    extra_attributes,
                });
            }
        }

        Ok(())
    }
}

impl FileSystemAdapter for Fat32Adapter {
    fn name(&self) -> &'static str {
        "FAT32"
    }

    fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool> {
        Ok(Self::read_bpb(device)?.is_some())
    }

    fn scan_entries(&self, device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>> {
        let bpb = Self::read_bpb(device)?.ok_or_else(|| ForensicError::UnsupportedFileSystem {
            reason: String::from("device does not contain a valid FAT32 BPB"),
        })?;

        let mut visited_dirs = BTreeSet::new();
        let mut next_id = 0u64;
        let mut entries = Vec::new();

        Self::scan_directory_recursive(
            device,
            &bpb,
            bpb.root_cluster,
            "/",
            &mut visited_dirs,
            &mut next_id,
            &mut entries,
        )?;

        Ok(entries)
    }

    fn read_file(
        &self,
        device: &dyn BlockDevice,
        entry: &ScannedEntry,
        writer: &mut dyn Write,
    ) -> CoreResult<FileReadOutcome> {
        let mf_ctx = self.mapfile.as_ref().map(|(mf, base)| (mf.as_ref(), *base));
        stream_entry_with_mapfile(device, entry, mf_ctx, writer)
    }
}
