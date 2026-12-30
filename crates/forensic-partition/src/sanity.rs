use forensic_core::{BlockDevice, CoreResult, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::types::{DiscoveredPartition, PartitionSourceScheme};

/// File system format identified by VBR / Superblock sanity analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DetectedFsFormat {
    Fat32,
    ExFat,
    Ntfs,
    Ext4,
}

impl DetectedFsFormat {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fat32 => "FAT32",
            Self::ExFat => "exFAT",
            Self::Ntfs => "NTFS",
            Self::Ext4 => "ext4",
        }
    }
}

/// Scored partition candidate produced by VBR / Superblock sanity evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntedPartitionCandidate {
    pub format: DetectedFsFormat,
    pub start_offset_bytes: u64,
    pub estimated_size_bytes: u64,
    /// Confidence score in `0..=100`.
    pub confidence_score: u8,
    /// Whether all mandatory structural/BPB/checksum sanity invariants passed.
    pub passed_sanity: bool,
    /// Byte offset of this candidate's associated backup boot sector (if applicable),
    /// used to cross-verify integrity and suppress duplicate hits during 512B deep scans.
    pub backup_structure_offset: Option<u64>,
    /// Human-readable audit trail of every positive signal and failed sanity check.
    pub reasons: Vec<String>,
}

impl HuntedPartitionCandidate {
    pub fn to_discovered_partition(&self, index: usize) -> DiscoveredPartition {
        DiscoveredPartition {
            index,
            source_scheme: PartitionSourceScheme::VbrSuperblockHunter,
            start_offset_bytes: self.start_offset_bytes,
            size_bytes: self.estimated_size_bytes,
            type_label: format!("Hunted:{}", self.format.as_str()),
            name: None,
            confidence_score: self.confidence_score,
            notes: self.reasons.clone(),
        }
    }
}

fn read_clean_bytes(device: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> CoreResult<bool> {
    if offset.saturating_add(buf.len() as u64) > device.size_bytes() {
        return Ok(false);
    }
    match device.read_at(offset, buf)? {
        ReadStatus::Full => Ok(true),
        ReadStatus::Partial { .. } | ReadStatus::BadSector { .. } | ReadStatus::Eof => Ok(false),
    }
}

const fn is_valid_sector_bytes(bps: u16) -> bool {
    matches!(bps, 512 | 1024 | 2048 | 4096)
}

// ============================================================================
// 1. FAT32 VBR Sanity Checker
// ============================================================================

/// Evaluates whether a 512-byte sector at `partition_offset` is a valid FAT32 VBR.
pub fn evaluate_fat32_vbr(
    device: &dyn BlockDevice,
    partition_offset: u64,
    sector0: &[u8; 512],
) -> CoreResult<Option<HuntedPartitionCandidate>> {
    let has_fat32_label = &sector0[82..90] == b"FAT32   ";
    if !has_fat32_label {
        return Ok(None);
    }

    let mut score: u8 = 15;
    let mut reasons = vec![String::from(
        "found 'FAT32   ' signature at VBR offset 82..90",
    )];

    let jump_ok = (sector0[0] == 0xEB && sector0[2] == 0x90) || sector0[0] == 0xE9;
    let boot_sig = u16::from_le_bytes([sector0[510], sector0[511]]);
    let sig_ok = boot_sig == 0xAA55;

    if jump_ok && sig_ok {
        score = score.saturating_add(15);
        reasons.push(String::from(
            "valid x86 jump opcode and 0x55AA boot signature",
        ));
    } else {
        if !jump_ok {
            reasons.push(format!(
                "invalid jump instruction bytes [{:02X}, {:02X}, {:02X}]",
                sector0[0], sector0[1], sector0[2]
            ));
        }
        if !sig_ok {
            reasons.push(format!(
                "missing 0x55AA boot signature (found 0x{boot_sig:04X})"
            ));
        }
    }

    let bps = u16::from_le_bytes([sector0[11], sector0[12]]);
    let spc = sector0[13];
    let reserved_sectors = u16::from_le_bytes([sector0[14], sector0[15]]);
    let num_fats = sector0[16];
    let root_entries = u16::from_le_bytes([sector0[17], sector0[18]]);
    let total_sec_16 = u16::from_le_bytes([sector0[19], sector0[20]]);
    let media_desc = sector0[21];
    let fat_sz_16 = u16::from_le_bytes([sector0[22], sector0[23]]);

    let bps_ok = is_valid_sector_bytes(bps);
    let spc_ok = spc != 0 && spc.is_power_of_two() && (u32::from(bps) * u32::from(spc) <= 65_536);
    let media_ok = media_desc == 0xF0 || media_desc >= 0xF8;
    let fat32_zero_fields_ok = root_entries == 0 && total_sec_16 == 0 && fat_sz_16 == 0;
    let bpb_geometry_ok = bps_ok
        && spc_ok
        && reserved_sectors > 0
        && (1..=4).contains(&num_fats)
        && media_ok
        && fat32_zero_fields_ok;

    if bpb_geometry_ok {
        score = score.saturating_add(25);
        reasons.push(format!(
            "BPB geometry valid (bps={bps}, spc={spc}, reserved={reserved_sectors}, fats={num_fats})"
        ));
    } else {
        if !bps_ok {
            reasons.push(format!(
                "invalid bytes_per_sector={bps} (must be 512..4096 pow2)"
            ));
        }
        if !spc_ok {
            reasons.push(format!("invalid sectors_per_cluster={spc}"));
        }
        if !fat32_zero_fields_ok {
            reasons.push(String::from(
                "FAT32 mandatory zero fields (root_entries/total16/fat16) are non-zero",
            ));
        }
        if reserved_sectors == 0 || !(1..=4).contains(&num_fats) || !media_ok {
            reasons.push(String::from(
                "invalid reserved_sectors, num_fats, or media_descriptor",
            ));
        }
    }

    let total_sec_32 = u32::from_le_bytes([sector0[32], sector0[33], sector0[34], sector0[35]]);
    let fat_sz_32 = u32::from_le_bytes([sector0[36], sector0[37], sector0[38], sector0[39]]);
    let root_cluster = u32::from_le_bytes([sector0[44], sector0[45], sector0[46], sector0[47]]);
    let backup_boot_sec = u16::from_le_bytes([sector0[50], sector0[51]]);

    let mut range_ok = false;
    let mut estimated_size_bytes = 0u64;
    if bpb_geometry_ok && total_sec_32 > 0 && fat_sz_32 > 0 {
        let meta_sectors = u64::from(reserved_sectors) + u64::from(num_fats) * u64::from(fat_sz_32);
        if u64::from(total_sec_32) > meta_sectors {
            let data_sectors = u64::from(total_sec_32) - meta_sectors;
            let total_clusters = data_sectors / u64::from(spc);
            let vol_bytes = u64::from(total_sec_32).saturating_mul(u64::from(bps));
            let in_device = partition_offset.saturating_add(vol_bytes) <= device.size_bytes()
                && total_clusters >= 2;
            let root_ok =
                u64::from(root_cluster) >= 2 && u64::from(root_cluster) < total_clusters + 2;

            if in_device && root_ok {
                range_ok = true;
                estimated_size_bytes = vol_bytes;
                score = score.saturating_add(25);
                reasons.push(format!(
                    "volume size ({vol_bytes} bytes, {total_sec_32} sectors) and root_cluster ({root_cluster}) within bounds"
                ));
            } else {
                reasons.push(format!(
                    "volume bounds or root_cluster invalid (vol_bytes={vol_bytes}, root_cluster={root_cluster})"
                ));
            }
        } else {
            reasons.push(String::from("FAT tables exceed declared total_sectors_32"));
        }
    } else {
        reasons.push(format!(
            "invalid total_sectors_32 ({total_sec_32}) or fat_size_32 ({fat_sz_32})"
        ));
    }

    let mut backup_structure_offset = None;
    if bpb_geometry_ok && range_ok {
        let probe_sec = if backup_boot_sec > 0 && backup_boot_sec < reserved_sectors {
            backup_boot_sec
        } else {
            6
        };
        if probe_sec < reserved_sectors {
            let bkup_off = partition_offset.saturating_add(u64::from(probe_sec) * u64::from(bps));
            let mut bkup = [0u8; 512];
            if read_clean_bytes(device, bkup_off, &mut bkup)?
                && bkup[11..52] == sector0[11..52]
                && bkup[82..90] == sector0[82..90]
                && bkup[510..512] == [0x55, 0xAA]
            {
                score = score.saturating_add(20);
                backup_structure_offset = Some(bkup_off);
                reasons.push(format!(
                    "backup boot sector at relative sector {probe_sec} verified identical"
                ));
            } else {
                reasons.push(format!(
                    "backup boot sector at relative sector {probe_sec} missing or differs"
                ));
            }
        }
    }

    let passed_sanity = sig_ok && jump_ok && bpb_geometry_ok && range_ok;
    if !passed_sanity {
        score = score.min(25);
    }

    Ok(Some(HuntedPartitionCandidate {
        format: DetectedFsFormat::Fat32,
        start_offset_bytes: partition_offset,
        estimated_size_bytes,
        confidence_score: score,
        passed_sanity,
        backup_structure_offset,
        reasons,
    }))
}

// ============================================================================
// 2. exFAT VBR & Official 12-Sector Boot Checksum Sanity Checker
// ============================================================================

/// Computes the official Microsoft exFAT 32-bit rolling boot checksum over Sectors `0..=10`
/// (`11 * bytes_per_sector` bytes), strictly skipping `VolumeFlags` (offsets `106`, `107`)
/// and `PercentInUse` (offset `112`) in Sector 0.
pub fn compute_exfat_boot_checksum(sectors_0_to_10: &[u8], bytes_per_sector: usize) -> Option<u32> {
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return None;
    }
    let expected_len = bytes_per_sector.checked_mul(11)?;
    if sectors_0_to_10.len() != expected_len {
        return None;
    }

    let mut checksum: u32 = 0;
    for (index, &byte) in sectors_0_to_10.iter().enumerate() {
        if index == 106 || index == 107 || index == 112 {
            continue;
        }
        checksum = checksum.rotate_right(1).wrapping_add(u32::from(byte));
    }
    Some(checksum)
}

/// Verifies that every 32-bit little-endian word in `sector_11` equals `expected_checksum`.
pub fn verify_exfat_checksum_sector(sector_11: &[u8], expected_checksum: u32) -> bool {
    if sector_11.is_empty() || !sector_11.len().is_multiple_of(4) {
        return false;
    }
    sector_11
        .as_chunks::<4>()
        .0
        .iter()
        .all(|word| u32::from_le_bytes(*word) == expected_checksum)
}

/// Evaluates whether a 512-byte sector at `partition_offset` starts a valid exFAT Boot Region (`Sectors 0..=11`).
pub fn evaluate_exfat_vbr(
    device: &dyn BlockDevice,
    partition_offset: u64,
    sector0: &[u8; 512],
) -> CoreResult<Option<HuntedPartitionCandidate>> {
    if &sector0[3..11] != b"EXFAT   " {
        return Ok(None);
    }

    let mut score: u8 = 10;
    let mut reasons = vec![String::from(
        "found 'EXFAT   ' OEM signature at offset 3..11",
    )];

    let jump_ok = sector0[0..3] == [0xEB, 0x76, 0x90];
    let must_be_zero_ok = sector0[11..64].iter().all(|&b| b == 0);
    let sig_ok = sector0[510..512] == [0x55, 0xAA];

    if jump_ok && must_be_zero_ok && sig_ok {
        score = score.saturating_add(15);
        reasons.push(String::from(
            "JumpBoot [EB 76 90], 53-byte MustBeZero region, and 0x55AA signature valid",
        ));
    } else {
        if !jump_ok {
            reasons.push(String::from("invalid exFAT JumpBoot (expected EB 76 90)"));
        }
        if !must_be_zero_ok {
            reasons.push(String::from(
                "exFAT MustBeZero region (11..64) contains non-zero bytes",
            ));
        }
        if !sig_ok {
            reasons.push(String::from("missing 0x55AA boot signature"));
        }
    }

    let vol_len_sectors = u64::from_le_bytes([
        sector0[72],
        sector0[73],
        sector0[74],
        sector0[75],
        sector0[76],
        sector0[77],
        sector0[78],
        sector0[79],
    ]);
    let fat_offset = u32::from_le_bytes([sector0[80], sector0[81], sector0[82], sector0[83]]);
    let fat_length = u32::from_le_bytes([sector0[84], sector0[85], sector0[86], sector0[87]]);
    let cluster_heap_offset =
        u32::from_le_bytes([sector0[88], sector0[89], sector0[90], sector0[91]]);
    let cluster_count = u32::from_le_bytes([sector0[92], sector0[93], sector0[94], sector0[95]]);
    let root_cluster = u32::from_le_bytes([sector0[96], sector0[97], sector0[98], sector0[99]]);
    let bps_shift = sector0[108];
    let spc_shift = sector0[109];
    let num_fats = sector0[110];
    let percent_in_use = sector0[112];

    let shifts_ok = (9..=12).contains(&bps_shift) && (bps_shift.saturating_add(spc_shift) <= 25);
    let bps = if shifts_ok {
        1usize << bps_shift
    } else {
        0usize
    };

    let mut layout_ok = false;
    let mut estimated_size_bytes = 0u64;

    if shifts_ok
        && (1..=2).contains(&num_fats)
        && (percent_in_use <= 100 || percent_in_use == 0xFF)
        && vol_len_sectors >= 24
        && fat_offset >= 24
        && fat_length > 0
        && cluster_count > 0
    {
        let fat_end = u64::from(fat_offset) + u64::from(fat_length) * u64::from(num_fats);
        let heap_ok = u64::from(cluster_heap_offset) >= fat_end
            && u64::from(cluster_heap_offset) < vol_len_sectors;
        let root_ok = root_cluster >= 2 && root_cluster < cluster_count.saturating_add(2);
        let vol_bytes = vol_len_sectors.saturating_mul(bps as u64);
        let in_bounds = partition_offset.saturating_add(vol_bytes) <= device.size_bytes();

        if heap_ok && root_ok && in_bounds {
            layout_ok = true;
            estimated_size_bytes = vol_bytes;
            score = score.saturating_add(25);
            reasons.push(format!(
                "exFAT layout valid (bps={bps}, sectors={vol_len_sectors}, clusters={cluster_count})"
            ));
        } else {
            reasons.push(String::from(
                "exFAT cluster heap, root_cluster, or volume_length out of bounds",
            ));
        }
    } else {
        reasons.push(String::from(
            "exFAT sector/cluster shifts or FAT descriptors invalid",
        ));
    }

    let mut checksum_ok = false;
    let mut backup_structure_offset = None;

    if shifts_ok {
        let region_0_10_len = bps * 11;
        let mut region_0_10 = vec![0u8; region_0_10_len];
        let mut sector_11 = vec![0u8; bps];

        let got_main = read_clean_bytes(device, partition_offset, &mut region_0_10)?
            && read_clean_bytes(
                device,
                partition_offset.saturating_add(region_0_10_len as u64),
                &mut sector_11,
            )?;

        if got_main {
            if let Some(computed) = compute_exfat_boot_checksum(&region_0_10, bps) {
                if verify_exfat_checksum_sector(&sector_11, computed) {
                    checksum_ok = true;
                    score = score.saturating_add(50);
                    reasons.push(format!(
                        "exFAT 12-sector boot checksum verified (0x{computed:08X}, skipped offsets 106,107,112)"
                    ));

                    // Check if Backup Boot Region at sector 12 also exists so Deep512B can deduplicate it
                    let bkup_off = partition_offset.saturating_add((bps * 12) as u64);
                    let mut bkup_s0 = [0u8; 512];
                    if read_clean_bytes(device, bkup_off, &mut bkup_s0)?
                        && &bkup_s0[3..11] == b"EXFAT   "
                    {
                        backup_structure_offset = Some(bkup_off);
                    }
                } else {
                    let observed = u32::from_le_bytes([
                        sector_11[0],
                        sector_11[1],
                        sector_11[2],
                        sector_11[3],
                    ]);
                    reasons.push(format!(
                        "exFAT sector 11 checksum mismatch: computed 0x{computed:08X}, sector11 has 0x{observed:08X}"
                    ));
                }
            }
        } else {
            reasons.push(String::from(
                "unable to read full 12-sector exFAT boot region",
            ));
        }
    }

    let passed_sanity = jump_ok && must_be_zero_ok && sig_ok && layout_ok && checksum_ok;
    if !passed_sanity {
        score = score.min(25);
    }

    Ok(Some(HuntedPartitionCandidate {
        format: DetectedFsFormat::ExFat,
        start_offset_bytes: partition_offset,
        estimated_size_bytes,
        confidence_score: score,
        passed_sanity,
        backup_structure_offset,
        reasons,
    }))
}

// ============================================================================
// 3. NTFS VBR Sanity Checker (with Strict False-Positive Filtering)
// ============================================================================

fn decode_ntfs_cluster_bytes(bps: u16, raw_spc: u8) -> Option<u64> {
    if !is_valid_sector_bytes(bps) {
        return None;
    }
    if raw_spc != 0 && raw_spc <= 128 && raw_spc.is_power_of_two() {
        let cb = u64::from(bps) * u64::from(raw_spc);
        return Some(cb);
    }
    // Windows 10+ large NTFS cluster shift encoding: signed negative power-of-two (`244..=253` -> `2^3..2^12` sectors)
    let signed = raw_spc as i8;
    if (-21..=-1).contains(&signed) {
        let shift = (-signed) as u32;
        let cb = 1u64.checked_shl(shift)?;
        if cb >= u64::from(bps) && cb <= 2 * 1024 * 1024 {
            return Some(cb);
        }
    }
    None
}

const fn is_valid_ntfs_record_spec(val: i8) -> bool {
    if val > 0 {
        (val as u8).is_power_of_two() && val <= 64
    } else {
        val >= -15 && val <= -9
    }
}

/// Evaluates whether a 512-byte sector at `partition_offset` is a genuine NTFS VBR or an accidental `"NTFS    "` false positive.
pub fn evaluate_ntfs_vbr(
    device: &dyn BlockDevice,
    partition_offset: u64,
    sector0: &[u8; 512],
) -> CoreResult<Option<HuntedPartitionCandidate>> {
    if &sector0[3..11] != b"NTFS    " {
        return Ok(None);
    }

    let mut score: u8 = 10;
    let mut reasons = vec![String::from(
        "found 'NTFS    ' OEM signature at offset 3..11",
    )];

    let jump_ok = sector0[0] == 0xEB || sector0[0] == 0xE9;
    let boot_sig = u16::from_le_bytes([sector0[510], sector0[511]]);
    let sig_ok = boot_sig == 0xAA55;

    if jump_ok && sig_ok {
        score = score.saturating_add(15);
        reasons.push(String::from(
            "valid jump instruction and 0x55AA boot signature",
        ));
    } else {
        if !jump_ok {
            reasons.push(format!("invalid jump opcode 0x{:02X}", sector0[0]));
        }
        if !sig_ok {
            reasons.push(format!(
                "missing 0x55AA boot signature (found 0x{boot_sig:04X})"
            ));
        }
    }

    let bps = u16::from_le_bytes([sector0[11], sector0[12]]);
    let raw_spc = sector0[13];
    let cluster_bytes_opt = decode_ntfs_cluster_bytes(bps, raw_spc);
    let media_desc = sector0[21];
    let mandatory_zeros_ok = sector0[14..21].iter().all(|&b| b == 0)
        && sector0[22..24].iter().all(|&b| b == 0)
        && sector0[32..36].iter().all(|&b| b == 0);
    let media_ok = media_desc == 0xF0 || media_desc >= 0xF8;
    let geometry_ok = cluster_bytes_opt.is_some() && mandatory_zeros_ok && media_ok;

    if let Some(cb) = cluster_bytes_opt {
        if mandatory_zeros_ok && media_ok {
            score = score.saturating_add(25);
            reasons.push(format!(
                "NTFS BPB geometry valid (bps={bps}, cluster_bytes={cb}, mandatory zero fields intact)"
            ));
        }
    }
    if !geometry_ok {
        if cluster_bytes_opt.is_none() {
            reasons.push(format!(
                "invalid NTFS bytes_per_sector ({bps}) or sectors_per_cluster ({raw_spc})"
            ));
        }
        if !mandatory_zeros_ok {
            reasons.push(String::from(
                "NTFS mandatory zero BPB fields contain garbage",
            ));
        }
        if !media_ok {
            reasons.push(format!("invalid NTFS media_descriptor 0x{media_desc:02X}"));
        }
    }

    let total_sectors = u64::from_le_bytes([
        sector0[40],
        sector0[41],
        sector0[42],
        sector0[43],
        sector0[44],
        sector0[45],
        sector0[46],
        sector0[47],
    ]);
    let mft_lcn = u64::from_le_bytes([
        sector0[48],
        sector0[49],
        sector0[50],
        sector0[51],
        sector0[52],
        sector0[53],
        sector0[54],
        sector0[55],
    ]);
    let mftmirr_lcn = u64::from_le_bytes([
        sector0[56],
        sector0[57],
        sector0[58],
        sector0[59],
        sector0[60],
        sector0[61],
        sector0[62],
        sector0[63],
    ]);
    let clusters_per_mft_rec = sector0[64] as i8;
    let clusters_per_idx_buf = sector0[68] as i8;

    let mut bounds_ok = false;
    let mut estimated_size_bytes = 0u64;
    let mut backup_structure_offset = None;

    if let Some(cluster_bytes) = cluster_bytes_opt {
        if geometry_ok && total_sectors >= 16 {
            let fs_bytes = total_sectors.saturating_mul(u64::from(bps));
            let in_device = partition_offset.saturating_add(fs_bytes) <= device.size_bytes();
            let mft_ok = mft_lcn > 0 && mft_lcn.saturating_mul(cluster_bytes) < fs_bytes;
            let mirr_ok = mftmirr_lcn > 0 && mftmirr_lcn.saturating_mul(cluster_bytes) < fs_bytes;
            let rec_spec_ok = is_valid_ntfs_record_spec(clusters_per_mft_rec)
                && is_valid_ntfs_record_spec(clusters_per_idx_buf);

            if in_device && mft_ok && mirr_ok && rec_spec_ok {
                bounds_ok = true;
                estimated_size_bytes = fs_bytes;
                score = score.saturating_add(25);
                reasons.push(format!(
                    "NTFS total_sectors ({total_sectors}), $MFT LCN ({mft_lcn}), and $MFTMirr LCN ({mftmirr_lcn}) valid"
                ));

                // Check end-of-volume NTFS Backup Boot Sector:
                // Standard Windows places backup VBR at relative sector `total_sectors` (partition has `total_sectors + 1` sectors),
                // while some formatters place it at `total_sectors - 1`.
                let std_bkup_off = partition_offset.saturating_add(fs_bytes);
                let alt_bkup_off =
                    partition_offset.saturating_add(fs_bytes.saturating_sub(u64::from(bps)));

                let mut bkup_buf = [0u8; 512];
                if read_clean_bytes(device, std_bkup_off, &mut bkup_buf)?
                    && bkup_buf[3..65] == sector0[3..65]
                    && bkup_buf[510..512] == [0x55, 0xAA]
                {
                    score = score.saturating_add(25);
                    estimated_size_bytes = fs_bytes.saturating_add(u64::from(bps));
                    backup_structure_offset = Some(std_bkup_off);
                    reasons.push(String::from(
                        "NTFS end-of-volume backup boot sector (at sector total_sectors) verified",
                    ));
                } else if read_clean_bytes(device, alt_bkup_off, &mut bkup_buf)?
                    && bkup_buf[3..65] == sector0[3..65]
                    && bkup_buf[510..512] == [0x55, 0xAA]
                {
                    score = score.saturating_add(25);
                    backup_structure_offset = Some(alt_bkup_off);
                    reasons.push(String::from(
                        "NTFS end-of-volume backup boot sector (at sector total_sectors - 1) verified",
                    ));
                } else {
                    reasons.push(String::from(
                        "NTFS end-of-volume backup boot sector not found or differs",
                    ));
                }
            } else {
                reasons.push(String::from(
                    "NTFS total_sectors, $MFT/$MFTMirr LCN, or MFT record descriptor out of range",
                ));
            }
        } else {
            reasons.push(format!("invalid NTFS total_sectors ({total_sectors})"));
        }
    }

    let passed_sanity = jump_ok && sig_ok && geometry_ok && bounds_ok;
    if !passed_sanity {
        // Strict false-positive suppression: accidental 'NTFS    ' strings in data sectors score <= 20
        score = score.min(20);
    }

    Ok(Some(HuntedPartitionCandidate {
        format: DetectedFsFormat::Ntfs,
        start_offset_bytes: partition_offset,
        estimated_size_bytes,
        confidence_score: score,
        passed_sanity,
        backup_structure_offset,
        reasons,
    }))
}

// ============================================================================
// 4. ext4 Superblock Sanity Checker (+1024 Offset, Magic 0xEF53)
// ============================================================================

/// Evaluates whether `partition_offset` starts an ext4 partition (whose 1024-byte Superblock resides at `partition_offset + 1024`).
pub fn evaluate_ext4_superblock(
    device: &dyn BlockDevice,
    partition_offset: u64,
) -> CoreResult<Option<HuntedPartitionCandidate>> {
    let sb_offset = partition_offset.saturating_add(1024);
    let mut sb = [0u8; 1024];
    if !read_clean_bytes(device, sb_offset, &mut sb)? {
        return Ok(None);
    }

    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    if magic != 0xEF53 {
        return Ok(None);
    }

    let mut score: u8 = 15;
    let mut reasons = vec![String::from(
        "found ext4 superblock magic 0xEF53 at partition_offset + 1024 (+0x38)",
    )];

    let inodes_count = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
    let blocks_lo = u32::from_le_bytes([sb[4], sb[5], sb[6], sb[7]]);
    let free_blocks_lo = u32::from_le_bytes([sb[12], sb[13], sb[14], sb[15]]);
    let free_inodes = u32::from_le_bytes([sb[16], sb[17], sb[18], sb[19]]);
    let first_data_block = u32::from_le_bytes([sb[20], sb[21], sb[22], sb[23]]);
    let log_block_size = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
    let blocks_per_group = u32::from_le_bytes([sb[32], sb[33], sb[34], sb[35]]);
    let inodes_per_group = u32::from_le_bytes([sb[40], sb[41], sb[42], sb[43]]);
    let rev_level = u32::from_le_bytes([sb[76], sb[77], sb[78], sb[79]]);
    let inode_size = u16::from_le_bytes([sb[88], sb[89]]);
    let feature_incompat = u32::from_le_bytes([sb[96], sb[97], sb[98], sb[99]]);
    let blocks_hi = u32::from_le_bytes([sb[336], sb[337], sb[338], sb[339]]);

    // 1K (log=0), 2K (log=1), or 4K (log=2) block size check
    let block_size_opt: Option<u64> = match log_block_size {
        0 => Some(1024),
        1 => Some(2048),
        2 => Some(4096),
        _ => None,
    };

    let expected_first_data = if log_block_size == 0 { 1 } else { 0 };
    let block_geom_ok = block_size_opt.is_some() && first_data_block == expected_first_data;

    if let Some(bs) = block_size_opt {
        if block_geom_ok {
            score = score.saturating_add(25);
            reasons.push(format!(
                "valid ext4 block_size ({bs} bytes) and s_first_data_block ({first_data_block})"
            ));
        } else {
            reasons.push(format!(
                "inconsistent s_first_data_block ({first_data_block}) for block_size {bs}"
            ));
        }
    } else {
        reasons.push(format!(
            "unsupported s_log_block_size={log_block_size} (expected 0..=2 for 1K/2K/4K)"
        ));
    }

    let is_64bit = (feature_incompat & 0x0080) != 0;
    let total_blocks = u64::from(blocks_lo)
        | if is_64bit {
            u64::from(blocks_hi) << 32
        } else {
            0
        };

    let mut range_ok = false;
    let mut estimated_size_bytes = 0u64;
    if let Some(bs) = block_size_opt {
        if inodes_count > 0 && total_blocks >= 8 {
            if let Some(vol_bytes) = total_blocks.checked_mul(bs) {
                let in_device = vol_bytes >= 2048
                    && partition_offset.saturating_add(vol_bytes) <= device.size_bytes();
                let free_ok =
                    u64::from(free_blocks_lo) <= total_blocks && free_inodes <= inodes_count;
                if in_device && free_ok {
                    range_ok = true;
                    estimated_size_bytes = vol_bytes;
                    score = score.saturating_add(30);
                    reasons.push(format!(
                        "ext4 total_blocks ({total_blocks}) and inodes_count ({inodes_count}) within device bounds"
                    ));
                } else {
                    reasons.push(String::from(
                        "ext4 volume size or free block/inode counters exceed bounds",
                    ));
                }
            }
        } else {
            reasons.push(format!(
                "invalid ext4 total_blocks ({total_blocks}) or inodes_count ({inodes_count})"
            ));
        }
    }

    let mut group_meta_ok = false;
    if let Some(bs) = block_size_opt {
        if range_ok
            && blocks_per_group > 0
            && inodes_per_group > 0
            && inodes_per_group <= inodes_count
        {
            let group_count = total_blocks
                .saturating_sub(u64::from(first_data_block))
                .div_ceil(u64::from(blocks_per_group));
            let inodes_match =
                group_count.saturating_mul(u64::from(inodes_per_group)) == u64::from(inodes_count);
            let rev_ok = rev_level <= 1;
            let inode_sz_ok = if rev_level == 0 {
                true
            } else {
                inode_size >= 128 && inode_size.is_power_of_two() && u64::from(inode_size) <= bs
            };

            if inodes_match && rev_ok && inode_sz_ok {
                group_meta_ok = true;
                score = score.saturating_add(30);
                reasons.push(format!(
                    "ext4 block groups ({group_count}), inodes_per_group ({inodes_per_group}), and inode_size ({inode_size}) consistent"
                ));
            } else {
                reasons.push(String::from(
                    "ext4 block-group geometry or s_inode_size failed consistency check",
                ));
            }
        } else {
            reasons.push(String::from(
                "ext4 blocks_per_group or inodes_per_group invalid",
            ));
        }
    }

    let passed_sanity = block_geom_ok && range_ok && group_meta_ok;
    if !passed_sanity {
        score = score.min(25);
    }

    Ok(Some(HuntedPartitionCandidate {
        format: DetectedFsFormat::Ext4,
        start_offset_bytes: partition_offset,
        estimated_size_bytes,
        confidence_score: score,
        passed_sanity,
        backup_structure_offset: None,
        reasons,
    }))
}
