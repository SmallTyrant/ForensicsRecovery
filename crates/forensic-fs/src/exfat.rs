use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;

use forensic_core::{
    BlockDevice, CoreResult, FileReadOutcome, FileSystemAdapter, ForensicError, PhysicalExtent,
    ReadStatus, ScannedEntry,
};
use forensic_io::Mapfile;

use crate::common::{
    decode_exfat_timestamp, push_coalesced_extent, stream_entry_with_mapfile, ATTR_FORENSIC_NOTES,
    ATTR_UNRECOVERABLE_RUN,
};

const EXFAT_EOC_MIN: u32 = 0xFFFF_FFF8;
const EXFAT_BAD_CLUSTER: u32 = 0xFFFF_FFF7;
const MAX_EXFAT_DIR_ENTRIES: usize = 65_536;
const MAX_EXFAT_DIR_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
struct ExFatBootInfo {
    cluster_size_bytes: u64,
    fat_offset_bytes: u64,
    cluster_heap_offset_bytes: u64,
    cluster_count: u32,
    root_dir_cluster: u32,
}

impl ExFatBootInfo {
    fn parse_and_verify(device: &dyn BlockDevice) -> CoreResult<Option<Self>> {
        let mut s0 = [0u8; 512];
        if !matches!(device.read_at(0, &mut s0)?, ReadStatus::Full) {
            return Ok(None);
        }
        if s0[0..3] != [0xEB, 0x76, 0x90]
            || &s0[3..11] != b"EXFAT   "
            || s0[510..512] != [0x55, 0xAA]
            || !s0[11..64].iter().all(|&b| b == 0)
        {
            return Ok(None);
        }

        let bps_shift = s0[108];
        let spc_shift = s0[109];
        let num_fats = s0[110];
        if !(9..=12).contains(&bps_shift)
            || bps_shift.saturating_add(spc_shift) > 25
            || !(1..=2).contains(&num_fats)
        {
            return Ok(None);
        }

        let bps = 1usize << bps_shift;
        let vol_sectors = u64::from_le_bytes([
            s0[72], s0[73], s0[74], s0[75], s0[76], s0[77], s0[78], s0[79],
        ]);
        let fat_offset = u32::from_le_bytes([s0[80], s0[81], s0[82], s0[83]]);
        let fat_length = u32::from_le_bytes([s0[84], s0[85], s0[86], s0[87]]);
        let heap_offset = u32::from_le_bytes([s0[88], s0[89], s0[90], s0[91]]);
        let cluster_count = u32::from_le_bytes([s0[92], s0[93], s0[94], s0[95]]);
        let root_cluster = u32::from_le_bytes([s0[96], s0[97], s0[98], s0[99]]);

        if vol_sectors < 24 || fat_offset < 24 || fat_length == 0 || cluster_count == 0 {
            return Ok(None);
        }
        if root_cluster < 2 || root_cluster >= cluster_count.saturating_add(2) {
            return Ok(None);
        }
        let vol_bytes = vol_sectors.saturating_mul(bps as u64);
        if vol_bytes > device.size_bytes() {
            return Ok(None);
        }

        // Verify official 12-sector boot checksum (skipping offsets 106, 107, and 112 in Sector 0)
        let mut boot_0_10 = vec![0u8; bps * 11];
        let mut sec_11 = vec![0u8; bps];
        if !matches!(device.read_at(0, &mut boot_0_10)?, ReadStatus::Full)
            || !matches!(
                device.read_at((bps * 11) as u64, &mut sec_11)?,
                ReadStatus::Full
            )
        {
            return Ok(None);
        }

        let mut checksum: u32 = 0;
        for (idx, &b) in boot_0_10.iter().enumerate() {
            if idx == 106 || idx == 107 || idx == 112 {
                continue;
            }
            checksum = checksum.rotate_right(1).wrapping_add(u32::from(b));
        }
        let checksum_matches = sec_11
            .as_chunks::<4>()
            .0
            .iter()
            .all(|w| u32::from_le_bytes(*w) == checksum);
        if !checksum_matches {
            return Ok(None);
        }

        let bytes_per_sector = bps as u64;
        let cluster_size_bytes = bytes_per_sector << spc_shift;

        Ok(Some(Self {
            cluster_size_bytes,
            fat_offset_bytes: u64::from(fat_offset) * bytes_per_sector,
            cluster_heap_offset_bytes: u64::from(heap_offset) * bytes_per_sector,
            cluster_count,
            root_dir_cluster: root_cluster,
        }))
    }

    const fn max_valid_cluster(&self) -> u32 {
        self.cluster_count.saturating_add(1)
    }

    const fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster <= self.max_valid_cluster()
    }

    const fn cluster_to_offset(&self, cluster: u32) -> u64 {
        self.cluster_heap_offset_bytes
            .saturating_add(((cluster - 2) as u64).saturating_mul(self.cluster_size_bytes))
    }
}

/// In-memory view of the exFAT Allocation Bitmap (`0x81` entry) used to detect whether
/// a deleted file's data clusters have already been reallocated to another active file.
struct ExFatAllocationBitmap {
    bytes: Vec<u8>,
    cluster_count: u32,
}

impl ExFatAllocationBitmap {
    fn is_allocated(&self, cluster: u32) -> bool {
        if cluster < 2 || cluster >= self.cluster_count.saturating_add(2) {
            return false;
        }
        let bit_idx = (cluster - 2) as usize;
        let byte_idx = bit_idx / 8;
        let mask = 1u8 << (bit_idx % 8);
        self.bytes.get(byte_idx).is_some_and(|&b| (b & mask) != 0)
    }
}

/// Pure-Rust read-only exFAT [`FileSystemAdapter`].
#[derive(Default)]
pub struct ExFatAdapter {
    mapfile: Option<(Arc<Mapfile>, u64)>,
}

impl ExFatAdapter {
    pub const fn new() -> Self {
        Self { mapfile: None }
    }

    /// Creates an [`ExFatAdapter`] bound to a [`Mapfile`] (and partition physical `base_offset`)
    /// so `FileSystemAdapter::read_file` automatically queries `Mapfile::query_bad_ranges()` first.
    pub fn with_mapfile(mapfile: Arc<Mapfile>, partition_base_offset: u64) -> Self {
        Self {
            mapfile: Some((mapfile, partition_base_offset)),
        }
    }

    fn read_fat_entry(
        device: &dyn BlockDevice,
        boot: &ExFatBootInfo,
        cluster: u32,
    ) -> CoreResult<u32> {
        let off = boot.fat_offset_bytes.saturating_add(u64::from(cluster) * 4);
        let mut raw = [0u8; 4];
        match device.read_at(off, &mut raw)? {
            ReadStatus::Full => Ok(u32::from_le_bytes(raw)),
            _ => Ok(EXFAT_BAD_CLUSTER),
        }
    }

    fn resolve_cluster_sequence(
        device: &dyn BlockDevice,
        boot: &ExFatBootInfo,
        first_cluster: u32,
        needed_clusters: usize,
        no_fat_chain: bool,
        is_deleted: bool,
    ) -> CoreResult<(Vec<u32>, Vec<String>)> {
        let mut clusters = Vec::with_capacity(needed_clusters);
        let mut notes = Vec::new();

        if needed_clusters == 0 {
            return Ok((clusters, notes));
        }
        if !boot.is_valid_cluster(first_cluster) {
            notes.push(format!(
                "EXFAT_INVALID_START_CLUSTER: cluster {first_cluster} out of valid range"
            ));
            return Ok((clusters, notes));
        }

        if no_fat_chain {
            for step in 0..needed_clusters {
                let c = first_cluster.saturating_add(step as u32);
                if !boot.is_valid_cluster(c) {
                    notes.push(String::from(
                        "EXFAT_CONTIGUOUS_RUN_OUT_OF_BOUNDS: NoFatChain run exceeded cluster heap",
                    ));
                    break;
                }
                clusters.push(c);
            }
            return Ok((clusters, notes));
        }

        // FAT-chained mode (`NoFatChain == false`)
        let first_fat = Self::read_fat_entry(device, boot, first_cluster)?;
        if is_deleted && first_fat == 0 {
            // Deleted FAT-chained file whose FAT entries were zeroed: estimate contiguous clusters
            notes.push(format!(
                "EXFAT_FAT_ZEROED_CONTIGUOUS_ESTIMATE: FAT entry cleared on delete; estimated {needed_clusters} contiguous cluster(s) from {first_cluster}"
            ));
            for step in 0..needed_clusters {
                let c = first_cluster.saturating_add(step as u32);
                if !boot.is_valid_cluster(c) {
                    break;
                }
                clusters.push(c);
            }
            return Ok((clusters, notes));
        }

        let mut visited = BTreeSet::new();
        let mut curr = first_cluster;
        while clusters.len() < needed_clusters {
            if !visited.insert(curr) {
                notes.push(format!(
                    "EXFAT_CLUSTER_CHAIN_LOOP_DETECTED: cycle at cluster {curr}"
                ));
                break;
            }
            clusters.push(curr);
            if clusters.len() == needed_clusters {
                break;
            }

            let next = Self::read_fat_entry(device, boot, curr)?;
            if next >= EXFAT_EOC_MIN {
                break;
            }
            if next == 0 {
                notes.push(format!(
                    "EXFAT_CHAIN_BROKEN_FREE: unexpected 0 FAT entry after cluster {curr}"
                ));
                break;
            }
            if next == EXFAT_BAD_CLUSTER || !boot.is_valid_cluster(next) {
                notes.push(format!(
                    "EXFAT_CHAIN_INVALID_NEXT: invalid FAT entry 0x{next:08X} after cluster {curr}"
                ));
                break;
            }
            curr = next;
        }

        Ok((clusters, notes))
    }

    fn clusters_to_extents(boot: &ExFatBootInfo, clusters: &[u32]) -> Vec<PhysicalExtent> {
        let mut extents = Vec::new();
        for &c in clusters {
            push_coalesced_extent(
                &mut extents,
                boot.cluster_to_offset(c),
                boot.cluster_size_bytes,
            );
        }
        extents
    }

    fn read_directory_bytes(
        device: &dyn BlockDevice,
        boot: &ExFatBootInfo,
        dir_cluster: u32,
        no_fat_chain: bool,
    ) -> CoreResult<Vec<u8>> {
        let target_dir_bytes = (MAX_EXFAT_DIR_ENTRIES * 32).min(MAX_EXFAT_DIR_BYTES) as u64;
        let max_clusters = target_dir_bytes.div_ceil(boot.cluster_size_bytes).max(1) as usize;

        let clusters = if no_fat_chain {
            vec![dir_cluster]
        } else {
            let (chain, _) = Self::resolve_cluster_sequence(
                device,
                boot,
                dir_cluster,
                max_clusters,
                false,
                false,
            )?;
            chain
        };

        let per_cluster_cap = (boot.cluster_size_bytes as usize).min(MAX_EXFAT_DIR_BYTES);
        let total_cap = clusters
            .len()
            .saturating_mul(per_cluster_cap)
            .min(MAX_EXFAT_DIR_BYTES);
        let mut raw_dir = Vec::with_capacity(total_cap);
        let mut cbuf = vec![0u8; per_cluster_cap];

        for c in clusters {
            if raw_dir.len() >= MAX_EXFAT_DIR_BYTES {
                break;
            }
            let off = boot.cluster_to_offset(c);
            let want = (MAX_EXFAT_DIR_BYTES - raw_dir.len()).min(cbuf.len());
            let got = match device.read_at(off, &mut cbuf[..want])? {
                ReadStatus::Full => want,
                ReadStatus::Partial { bytes_read } => bytes_read.min(want),
                ReadStatus::BadSector {
                    readable_bytes,
                    bad_ranges,
                } => {
                    let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                    readable_bytes.saturating_add(bad_sum).min(want)
                }
                ReadStatus::Eof => break,
            };
            raw_dir.extend_from_slice(&cbuf[..got]);
        }

        Ok(raw_dir)
    }

    /// Locates and loads the first Allocation Bitmap (`EntryType == 0x81`, `BitmapFlags bit 0 == 0`) from Root Directory.
    fn load_allocation_bitmap(
        device: &dyn BlockDevice,
        boot: &ExFatBootInfo,
    ) -> CoreResult<Option<ExFatAllocationBitmap>> {
        let root_bytes = Self::read_directory_bytes(device, boot, boot.root_dir_cluster, false)?;
        for slot in root_bytes.as_chunks::<32>().0 {
            if slot[0] == 0x00 {
                break;
            }
            if slot[0] == 0x81 && (slot[1] & 0x01) == 0 {
                let first_cluster = u32::from_le_bytes([slot[20], slot[21], slot[22], slot[23]]);
                let data_len = u64::from_le_bytes([
                    slot[24], slot[25], slot[26], slot[27], slot[28], slot[29], slot[30], slot[31],
                ]);
                if !boot.is_valid_cluster(first_cluster)
                    || data_len == 0
                    || data_len > 16 * 1024 * 1024
                {
                    return Ok(None);
                }
                let needed = data_len.div_ceil(boot.cluster_size_bytes) as usize;
                // Allocation bitmap is typically contiguous (`NoFatChain` or FAT-chained; try FAT chain if valid, else contiguous)
                let first_fat = Self::read_fat_entry(device, boot, first_cluster)?;
                let use_contiguous = first_fat == 0;
                let (clusters, _) = Self::resolve_cluster_sequence(
                    device,
                    boot,
                    first_cluster,
                    needed,
                    use_contiguous,
                    false,
                )?;
                let mut bitmap_bytes = Vec::with_capacity(data_len as usize);
                let mut cbuf = vec![0u8; boot.cluster_size_bytes as usize];
                let mut rem = data_len as usize;
                for c in clusters {
                    if rem == 0 {
                        break;
                    }
                    let take = rem.min(cbuf.len());
                    if matches!(
                        device.read_at(boot.cluster_to_offset(c), &mut cbuf[..take])?,
                        ReadStatus::Full
                    ) {
                        bitmap_bytes.extend_from_slice(&cbuf[..take]);
                        rem -= take;
                    } else {
                        break;
                    }
                }
                return Ok(Some(ExFatAllocationBitmap {
                    bytes: bitmap_bytes,
                    cluster_count: boot.cluster_count,
                }));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_directory_recursive(
        device: &dyn BlockDevice,
        boot: &ExFatBootInfo,
        bitmap: Option<&ExFatAllocationBitmap>,
        dir_cluster: u32,
        dir_no_fat_chain: bool,
        dir_path: &str,
        visited_dirs: &mut BTreeSet<u32>,
        next_id: &mut u64,
        out_entries: &mut Vec<ScannedEntry>,
    ) -> CoreResult<()> {
        if !visited_dirs.insert(dir_cluster) {
            return Ok(());
        }

        let dir_bytes = Self::read_directory_bytes(device, boot, dir_cluster, dir_no_fat_chain)?;
        let slots: Vec<&[u8; 32]> = dir_bytes.as_chunks::<32>().0.iter().collect();

        let mut idx = 0usize;
        while idx < slots.len() && idx < MAX_EXFAT_DIR_ENTRIES {
            let primary = slots[idx];
            let entry_type = primary[0];
            if entry_type == 0x00 {
                break;
            }

            // File Directory Entry: `0x85` (Active, InUse=1) or `0x05` (Deleted, InUse=0)
            if entry_type != 0x85 && entry_type != 0x05 {
                idx += 1;
                continue;
            }

            let is_deleted = (entry_type & 0x80) == 0;
            let secondary_count = primary[1] as usize;
            if !(2..=18).contains(&secondary_count) || idx + secondary_count >= slots.len() {
                idx += 1;
                continue;
            }

            let stream = slots[idx + 1];
            let expected_stream_type = if is_deleted { 0x40 } else { 0xC0 };
            let expected_name_type = if is_deleted { 0x41 } else { 0xC1 };

            // For deleted entries, verify secondary entries still carry `0x40` / `0x41` (not overwritten)
            if stream[0] != expected_stream_type {
                idx += 1;
                continue;
            }

            let stream_flags = stream[1];
            let no_fat_chain = (stream_flags & 0x02) != 0;
            let expected_name_chars = stream[3] as usize;
            let valid_data_len = u64::from_le_bytes([
                stream[8], stream[9], stream[10], stream[11], stream[12], stream[13], stream[14],
                stream[15],
            ]);
            let first_cluster =
                u32::from_le_bytes([stream[20], stream[21], stream[22], stream[23]]);
            let data_len = u64::from_le_bytes([
                stream[24], stream[25], stream[26], stream[27], stream[28], stream[29], stream[30],
                stream[31],
            ]);
            let size_bytes = valid_data_len.min(data_len);

            let mut utf16_name = Vec::with_capacity(expected_name_chars);
            let mut valid_name_entries = true;
            for name_slot_offset in 2..=secondary_count {
                let nslot = slots[idx + name_slot_offset];
                if nslot[0] != expected_name_type {
                    valid_name_entries = false;
                    break;
                }
                for pair in nslot[2..32].as_chunks::<2>().0 {
                    if utf16_name.len() >= expected_name_chars {
                        break;
                    }
                    let ch = u16::from_le_bytes(*pair);
                    if ch == 0 {
                        break;
                    }
                    utf16_name.push(ch);
                }
            }

            if !valid_name_entries || utf16_name.is_empty() {
                idx += 1;
                continue;
            }

            let file_name = String::from_utf16_lossy(&utf16_name);
            let full_path = if dir_path == "/" {
                format!("/{file_name}")
            } else {
                format!("{dir_path}/{file_name}")
            };

            let file_attributes = u16::from_le_bytes([primary[4], primary[5]]);
            let is_directory = (file_attributes & 0x0010) != 0;

            if is_directory {
                if !is_deleted && boot.is_valid_cluster(first_cluster) {
                    Self::scan_directory_recursive(
                        device,
                        boot,
                        bitmap,
                        first_cluster,
                        no_fat_chain,
                        &full_path,
                        visited_dirs,
                        next_id,
                        out_entries,
                    )?;
                }
                idx += 1 + secondary_count;
                continue;
            }

            // Decode timestamps with exFAT UtcOffset fields (`primary[22..=24]`)
            let mut timestamps_utc = BTreeMap::new();
            let create_raw = u32::from_le_bytes([primary[8], primary[9], primary[10], primary[11]]);
            let mod_raw = u32::from_le_bytes([primary[12], primary[13], primary[14], primary[15]]);
            let acc_raw = u32::from_le_bytes([primary[16], primary[17], primary[18], primary[19]]);

            if let Some(ts) = decode_exfat_timestamp(create_raw, primary[20], primary[22]) {
                timestamps_utc.insert(String::from("created"), ts);
            }
            if let Some(ts) = decode_exfat_timestamp(mod_raw, primary[21], primary[23]) {
                timestamps_utc.insert(String::from("modified"), ts);
            }
            if let Some(ts) = decode_exfat_timestamp(acc_raw, 0, primary[24]) {
                timestamps_utc.insert(String::from("accessed"), ts);
            }

            let mut extra_attributes = BTreeMap::new();
            extra_attributes.insert(
                String::from("no_fat_chain"),
                String::from(if no_fat_chain { "true" } else { "false" }),
            );

            let mut notes = Vec::new();
            let mut physical_extents = Vec::new();

            if size_bytes > 0 {
                let needed_clusters = size_bytes.div_ceil(boot.cluster_size_bytes) as usize;
                if !boot.is_valid_cluster(first_cluster) {
                    notes.push(format!(
                        "EXFAT_INVALID_START_CLUSTER: start_cluster={first_cluster} invalid for non-empty file"
                    ));
                    extra_attributes
                        .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                } else {
                    let (clusters, chain_notes) = Self::resolve_cluster_sequence(
                        device,
                        boot,
                        first_cluster,
                        needed_clusters,
                        no_fat_chain,
                        is_deleted,
                    )?;
                    notes.extend(chain_notes);

                    // Check Allocation Bitmap for cluster reallocation conflicts on deleted files!
                    if is_deleted {
                        if let Some(bm) = bitmap {
                            let reallocated_clusters: Vec<u32> = clusters
                                .iter()
                                .copied()
                                .filter(|&c| bm.is_allocated(c))
                                .collect();
                            if !reallocated_clusters.is_empty() {
                                extra_attributes.insert(
                                    String::from("allocation_bitmap_conflict"),
                                    String::from("true"),
                                );
                                notes.push(format!(
                                    "EXFAT_CLUSTER_REALLOCATED_CONFLICT: {}/{} cluster(s) of deleted file are already marked allocated in Allocation Bitmap (potential overwrite)",
                                    reallocated_clusters.len(),
                                    clusters.len()
                                ));
                            }
                        }
                    }

                    physical_extents = Self::clusters_to_extents(boot, &clusters);
                }
            }

            if !notes.is_empty() {
                extra_attributes.insert(String::from(ATTR_FORENSIC_NOTES), notes.join("; "));
            }

            *next_id = next_id.saturating_add(1);
            out_entries.push(ScannedEntry {
                entry_id: format!("EXFAT-{next_id:06}"),
                discovery_method: String::from(if is_deleted {
                    "exFAT_Deleted"
                } else {
                    "exFAT_Active"
                }),
                original_path: full_path,
                file_name,
                size_bytes,
                is_deleted,
                physical_extents,
                timestamps_utc,
                extra_attributes,
            });

            idx += 1 + secondary_count;
        }

        Ok(())
    }
}

impl FileSystemAdapter for ExFatAdapter {
    fn name(&self) -> &'static str {
        "exFAT"
    }

    fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool> {
        Ok(ExFatBootInfo::parse_and_verify(device)?.is_some())
    }

    fn scan_entries(&self, device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>> {
        let boot = ExFatBootInfo::parse_and_verify(device)?.ok_or_else(|| {
            ForensicError::UnsupportedFileSystem {
                reason: String::from(
                    "device does not contain a valid checksum-verified exFAT volume",
                ),
            }
        })?;

        let bitmap = Self::load_allocation_bitmap(device, &boot)?;
        let mut visited_dirs = BTreeSet::new();
        let mut next_id = 0u64;
        let mut entries = Vec::new();

        Self::scan_directory_recursive(
            device,
            &boot,
            bitmap.as_ref(),
            boot.root_dir_cluster,
            false,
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
