#![forbid(unsafe_code)]

//! Phase 3A: Read-only MBR/EBR parser (with loop detection), UEFI GPT + Backup GPT CRC32 validator
//! and auto-recovery proposer, 1 MiB / 512B VBR & Superblock Hunter, and precision FAT32 / exFAT / NTFS / ext4
//! sanity checkers with false-positive rejection.

pub mod crc32;
pub mod error;
pub mod gpt;
pub mod hunter;
pub mod mbr;
pub mod sanity;
pub mod types;

pub use crc32::crc32_ieee;
pub use error::{PartitionError, PartitionResult};
pub use gpt::{
    gpt_type_guid_name, parse_gpt, GptHeader, GptHealthStatus, GptParseReport, GptPartitionEntry,
    GptRecoveryProposal, GPT_SIGNATURE, MIN_GPT_HEADER_SIZE,
};
pub use hunter::{
    hunt_partitions, HuntConfig, HuntMode, HuntReport, DEEP_SCAN_STEP_512B, DEFAULT_MIN_CONFIDENCE,
    MODERN_ALIGNMENT_1MIB,
};
pub use mbr::{
    is_extended_mbr_type, mbr_type_description, parse_mbr, MbrParseReport, MbrPartitionEntry,
    MAX_EBR_CHAIN_HOPS,
};
pub use sanity::{
    compute_exfat_boot_checksum, evaluate_exfat_vbr, evaluate_ext4_superblock, evaluate_fat32_vbr,
    evaluate_ntfs_vbr, verify_exfat_checksum_sector, DetectedFsFormat, HuntedPartitionCandidate,
};
pub use types::{
    format_uefi_guid, DiscoveredPartition, PartitionSliceDevice, PartitionSourceScheme,
};

use forensic_core::BlockDevice;
use serde::{Deserialize, Serialize};

/// Recognized full-disk / volume encryption schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptedVolumeScheme {
    BitLocker,
    Luks1,
    Luks2,
    AppleApfsOrFileVault,
}

impl EncryptedVolumeScheme {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::BitLocker => "Windows BitLocker (-FVE-FS-)",
            Self::Luks1 => "Linux LUKS1 Encrypted Volume",
            Self::Luks2 => "Linux LUKS2 Encrypted Volume",
            Self::AppleApfsOrFileVault => "Apple APFS / FileVault Container",
        }
    }
}

/// Diagnostic notice emitted when a partition or raw volume contains full-volume encryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVolumeNotice {
    pub offset_bytes: u64,
    pub partition_index: Option<usize>,
    pub scheme: EncryptedVolumeScheme,
    pub guidance: String,
}

/// Probes whole-disk offset `0` and each discovered partition start offset for known
/// volume encryption headers (`BitLocker`, `LUKS1/2`, `Apple APFS / FileVault`).
pub fn detect_encrypted_volumes(
    device: &dyn BlockDevice,
    partitions: &[DiscoveredPartition],
) -> Vec<EncryptedVolumeNotice> {
    use forensic_core::ReadStatus;

    let mut targets: Vec<(u64, Option<usize>)> = vec![(0, None)];
    for p in partitions {
        if !targets.iter().any(|&(off, _)| off == p.start_offset_bytes) {
            targets.push((p.start_offset_bytes, Some(p.index)));
        }
    }

    let mut notices = Vec::new();
    let mut hdr = [0u8; 512];

    for (off, p_idx) in targets {
        if off.saturating_add(512) > device.size_bytes() {
            continue;
        }
        let ok = matches!(
            device.read_at(off, &mut hdr),
            Ok(ReadStatus::Full) | Ok(ReadStatus::Partial { bytes_read: 512 })
        );
        if !ok {
            continue;
        }

        let detected = if &hdr[3..11] == b"-FVE-FS-" || &hdr[0..8] == b"-FVE-FS-" {
            Some((
                EncryptedVolumeScheme::BitLocker,
                "BitLocker encrypted volume detected; unlock or decrypt with BitLocker Recovery Key before file-system parsing.",
            ))
        } else if hdr[0..6] == [b'L', b'U', b'K', b'S', 0xBA, 0xBE] {
            let ver = u16::from_be_bytes([hdr[6], hdr[7]]);
            let scheme = if ver == 2 {
                EncryptedVolumeScheme::Luks2
            } else {
                EncryptedVolumeScheme::Luks1
            };
            Some((
                scheme,
                "Linux LUKS encrypted volume detected; unlock via cryptsetup/passphrase before file-system parsing.",
            ))
        } else if &hdr[32..36] == b"NXSB" {
            Some((
                EncryptedVolumeScheme::AppleApfsOrFileVault,
                "Apple APFS / FileVault container detected; APFS decryption/mounting required.",
            ))
        } else {
            None
        };

        if let Some((scheme, msg)) = detected {
            notices.push(EncryptedVolumeNotice {
                offset_bytes: off,
                partition_index: p_idx,
                scheme,
                guidance: String::from(msg),
            });
        }
    }

    notices
}

/// Unified disk partition discovery report combining GPT, MBR/EBR, fallback VBR/Superblock hunting,
/// and encrypted volume detection (`BitLocker`, `LUKS`, `APFS/FileVault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPartitionAnalysis {
    pub gpt: Option<GptParseReport>,
    pub mbr: Option<MbrParseReport>,
    pub hunt: Option<HuntReport>,
    pub partitions: Vec<DiscoveredPartition>,
    pub encrypted_volumes: Vec<EncryptedVolumeNotice>,
}

/// Inspects `device` for GPT (including Backup GPT recovery when Primary GPT is destroyed),
/// MBR + EBR chains, and automatically runs the VBR/Superblock Hunter if no valid partition table
/// yields partitions (or when `always_run_hunter` is requested).
pub fn analyze_disk_partitions(
    device: &dyn BlockDevice,
    fallback_hunt_mode: HuntMode,
    always_run_hunter: bool,
) -> PartitionResult<DiskPartitionAnalysis> {
    let gpt = parse_gpt(device).ok();
    let mbr = parse_mbr(device).ok();

    let mut partitions = if let Some(ref gpt_rep) = gpt {
        gpt_rep.to_discovered_partitions()
    } else if let Some(ref mbr_rep) = mbr {
        mbr_rep.to_discovered_partitions()
    } else {
        Vec::new()
    };

    let hunt = if partitions.is_empty() || always_run_hunter {
        let rep = hunt_partitions(
            device,
            HuntConfig {
                mode: fallback_hunt_mode,
                min_confidence: DEFAULT_MIN_CONFIDENCE,
            },
        )?;
        if partitions.is_empty() {
            partitions = rep.to_discovered_partitions();
        }
        Some(rep)
    } else {
        None
    };

    let encrypted_volumes = detect_encrypted_volumes(device, &partitions);

    Ok(DiskPartitionAnalysis {
        gpt,
        mbr,
        hunt,
        partitions,
        encrypted_volumes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_core::ReadStatus;
    use forensic_io::MemoryBlockDevice;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    // ========================================================================
    // Synthetic Disk / VBR / Superblock Builders for Deterministic Unit Tests
    // ========================================================================

    fn write_mbr_slot(
        sector: &mut [u8],
        slot_index: usize,
        bootable: bool,
        part_type: u8,
        rel_start_lba: u32,
        sector_count: u32,
    ) {
        let base = 446 + slot_index * 16;
        sector[base] = if bootable { 0x80 } else { 0x00 };
        sector[base + 4] = part_type;
        sector[base + 8..base + 12].copy_from_slice(&rel_start_lba.to_le_bytes());
        sector[base + 12..base + 16].copy_from_slice(&sector_count.to_le_bytes());
        sector[510] = 0x55;
        sector[511] = 0xAA;
    }

    fn encode_utf16le_name(name: &str) -> [u8; 72] {
        let mut out = [0u8; 72];
        for (i, code) in name.encode_utf16().take(35).enumerate() {
            out[i * 2..i * 2 + 2].copy_from_slice(&code.to_le_bytes());
        }
        out
    }

    fn build_valid_gpt_disk(total_lbas: usize) -> Vec<u8> {
        let lb = 512usize;
        let mut disk = vec![0u8; total_lbas * lb];

        // LBA 0: Protective MBR (0xEE)
        write_mbr_slot(
            &mut disk[0..512],
            0,
            false,
            0xEE,
            1,
            (total_lbas - 1) as u32,
        );

        // Build 128 GPT entries (128 bytes each = 16,384 bytes = 32 LBAs)
        let num_entries = 128u32;
        let entry_size = 128u32;
        let array_lbas = 32usize;
        let mut entries_bytes = vec![0u8; (num_entries * entry_size) as usize];

        // Entry 0: EFI System Partition (LBA 2048..=4095)
        let esp_guid: [u8; 16] = [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B,
        ];
        entries_bytes[0..16].copy_from_slice(&esp_guid);
        entries_bytes[16..32].copy_from_slice(&[0x11u8; 16]);
        entries_bytes[32..40].copy_from_slice(&2048u64.to_le_bytes());
        entries_bytes[40..48].copy_from_slice(&4095u64.to_le_bytes());
        entries_bytes[56..128].copy_from_slice(&encode_utf16le_name("EFI System"));

        // Entry 1: Basic Data Partition (LBA 4096..=8191)
        let data_guid: [u8; 16] = [
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26,
            0x99, 0xC7,
        ];
        let e1 = &mut entries_bytes[128..256];
        e1[0..16].copy_from_slice(&data_guid);
        e1[16..32].copy_from_slice(&[0x22u8; 16]);
        e1[32..40].copy_from_slice(&4096u64.to_le_bytes());
        e1[40..48].copy_from_slice(&8191u64.to_le_bytes());
        e1[56..128].copy_from_slice(&encode_utf16le_name("ForensicData"));

        let array_crc = crc32_ieee(&entries_bytes);

        // Write Primary array at LBA 2..34 and Backup array at (total_lbas - 1 - 32)..(total_lbas - 1)
        let prim_array_lba = 2usize;
        let back_hdr_lba = total_lbas - 1;
        let back_array_lba = back_hdr_lba - array_lbas;

        disk[prim_array_lba * lb..(prim_array_lba + array_lbas) * lb]
            .copy_from_slice(&entries_bytes);
        disk[back_array_lba * lb..(back_array_lba + array_lbas) * lb]
            .copy_from_slice(&entries_bytes);

        let disk_guid = [
            0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
            0xBB, 0xCC,
        ];
        let first_usable = 34u64;
        let last_usable = (back_array_lba - 1) as u64;

        // Helper to write a valid 92-byte GPT header at `my_lba`
        let write_gpt_hdr =
            |disk_buf: &mut [u8], my_lba: u64, alt_lba: u64, part_entry_lba: u64| {
                let mut hdr = [0u8; 92];
                hdr[0..8].copy_from_slice(GPT_SIGNATURE);
                hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
                hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
                hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
                hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
                hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
                hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
                hdr[56..72].copy_from_slice(&disk_guid);
                hdr[72..80].copy_from_slice(&part_entry_lba.to_le_bytes());
                hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
                hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
                hdr[88..92].copy_from_slice(&array_crc.to_le_bytes());
                let hdr_crc = crc32_ieee(&hdr);
                hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

                let off = (my_lba as usize) * lb;
                disk_buf[off..off + 92].copy_from_slice(&hdr);
            };

        write_gpt_hdr(&mut disk, 1, back_hdr_lba as u64, prim_array_lba as u64);
        write_gpt_hdr(&mut disk, back_hdr_lba as u64, 1, back_array_lba as u64);

        disk
    }

    /// Writes a realistic FAT32 VBR + Backup Boot Sector (sector 6) at `offset` covering `total_sectors` (512B/sec).
    fn stamp_fat32_volume(disk: &mut [u8], offset: usize, total_sectors: u32) {
        let mut vbr = [0u8; 512];
        vbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        vbr[3..11].copy_from_slice(b"MSDOS5.0");
        vbr[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
        vbr[13] = 8; // sectors_per_cluster (4 KiB)
        vbr[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved_sectors
        vbr[16] = 2; // num_fats
        vbr[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_entries = 0
        vbr[19..21].copy_from_slice(&0u16.to_le_bytes()); // total16 = 0
        vbr[21] = 0xF8; // media
        vbr[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat16 = 0
        vbr[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        vbr[36..40].copy_from_slice(&32u32.to_le_bytes()); // fat_size_32
        vbr[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        vbr[48..50].copy_from_slice(&1u16.to_le_bytes()); // fsinfo = 1
        vbr[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup_boot_sector = 6
        vbr[82..90].copy_from_slice(b"FAT32   ");
        vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

        disk[offset..offset + 512].copy_from_slice(&vbr);
        // Copy VBR to backup boot sector 6
        disk[offset + 6 * 512..offset + 7 * 512].copy_from_slice(&vbr);
    }

    /// Writes a realistic 12-sector exFAT Boot Region at `offset` with configurable `volume_flags` (106..108)
    /// and `percent_in_use` (112).
    fn stamp_exfat_volume(
        disk: &mut [u8],
        offset: usize,
        volume_sectors: u64,
        volume_flags: u16,
        percent_in_use: u8,
    ) {
        let bps = 512usize;
        let region_0_10_len = 11 * bps;
        let s0 = &mut disk[offset..offset + bps];
        s0.fill(0);
        s0[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        s0[3..11].copy_from_slice(b"EXFAT   ");
        // 11..64 MustBeZero
        s0[64..72].copy_from_slice(&((offset / bps) as u64).to_le_bytes());
        s0[72..80].copy_from_slice(&volume_sectors.to_le_bytes());
        s0[80..84].copy_from_slice(&24u32.to_le_bytes()); // fat_offset
        s0[84..88].copy_from_slice(&32u32.to_le_bytes()); // fat_length
        s0[88..92].copy_from_slice(&64u32.to_le_bytes()); // cluster_heap_offset
        let clusters = ((volume_sectors - 64) / 8) as u32;
        s0[92..96].copy_from_slice(&clusters.to_le_bytes()); // cluster_count
        s0[96..100].copy_from_slice(&4u32.to_le_bytes()); // root_cluster
        s0[100..104].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        s0[104..106].copy_from_slice(&0x0100u16.to_le_bytes());
        // Offsets 106..108 (VolumeFlags) and 112 (PercentInUse)
        s0[106..108].copy_from_slice(&volume_flags.to_le_bytes());
        s0[108] = 9; // 2^9 = 512B/sector
        s0[109] = 3; // 2^3 = 8 sectors/cluster
        s0[110] = 1; // 1 FAT
        s0[111] = 0x80;
        s0[112] = percent_in_use;
        s0[510..512].copy_from_slice(&[0x55, 0xAA]);

        // Extended boot sectors 1..=8 end with 0x000055AA per exFAT spec
        for sec in 1..=8 {
            let base = offset + sec * bps;
            disk[base..base + bps].fill(0);
            disk[base + 508..base + 512].copy_from_slice(&[0x00, 0x00, 0x55, 0xAA]);
        }
        // Sectors 9..=10 OEM / Reserved
        disk[offset + 9 * bps..offset + 11 * bps].fill(0);

        let checksum =
            compute_exfat_boot_checksum(&disk[offset..offset + region_0_10_len], bps).unwrap_or(0);
        let sec11 = &mut disk[offset + 11 * bps..offset + 12 * bps];
        for chunk in sec11.as_chunks_mut::<4>().0 {
            *chunk = checksum.to_le_bytes();
        }
    }

    /// Writes a realistic NTFS VBR + End-of-Volume Backup Boot Sector covering `partition_sectors` (512B/sec).
    fn stamp_ntfs_volume(disk: &mut [u8], offset: usize, partition_sectors: u64) {
        let bps = 512usize;
        // Standard NTFS stores `total_sectors = partition_sectors - 1` and puts backup VBR at `partition_sectors - 1`
        let ntfs_total_sectors = partition_sectors - 1;
        let mut vbr = [0u8; 512];
        vbr[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        vbr[13] = 8; // 8 sectors/cluster (4 KiB)
                     // 14..21 zeroed, 22..24 zeroed, 32..36 zeroed
        vbr[21] = 0xF8;
        vbr[40..48].copy_from_slice(&ntfs_total_sectors.to_le_bytes());
        vbr[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT LCN
        vbr[56..64].copy_from_slice(&2u64.to_le_bytes()); // $MFTMirr LCN
        vbr[64] = (-10i8) as u8; // 2^10 = 1024B MFT record
        vbr[68] = 1u8; // 1 cluster per index buffer
        vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

        disk[offset..offset + bps].copy_from_slice(&vbr);
        let backup_off = offset + (ntfs_total_sectors as usize) * bps;
        disk[backup_off..backup_off + bps].copy_from_slice(&vbr);
    }

    /// Writes a realistic ext4 Superblock at `offset + 1024` for a `total_blocks_4k` (4 KiB block) partition.
    fn stamp_ext4_volume(disk: &mut [u8], offset: usize, total_blocks_4k: u32) {
        let sb = &mut disk[offset + 1024..offset + 2048];
        sb.fill(0);
        let blocks_per_group = 32_768u32;
        let groups = total_blocks_4k.div_ceil(blocks_per_group);
        let inodes_per_group = 512u32;
        let total_inodes = groups * inodes_per_group;

        sb[0..4].copy_from_slice(&total_inodes.to_le_bytes()); // s_inodes_count
        sb[4..8].copy_from_slice(&total_blocks_4k.to_le_bytes()); // s_blocks_count_lo
        sb[12..16].copy_from_slice(&(total_blocks_4k / 2).to_le_bytes()); // s_free_blocks_lo
        sb[16..20].copy_from_slice(&(total_inodes - 11).to_le_bytes()); // s_free_inodes
        sb[20..24].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block = 0 for 4K blocks
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 (4096B)
        sb[32..36].copy_from_slice(&blocks_per_group.to_le_bytes());
        sb[40..44].copy_from_slice(&inodes_per_group.to_le_bytes());
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes()); // EXT4_SUPER_MAGIC
        sb[58..60].copy_from_slice(&1u16.to_le_bytes()); // clean state
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // DYNAMIC_REV
        sb[88..90].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size = 256
        sb[96..100].copy_from_slice(&0x0040u32.to_le_bytes()); // INCOMPAT_EXTENTS
    }

    // ========================================================================
    // Required Unit Tests
    // ========================================================================

    #[test]
    fn crc32_ieee_matches_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn mbr_parses_primary_and_ebr_chain_and_prevents_infinite_ebr_loops() -> TestResult {
        let mut disk = vec![0u8; 16_384 * 512]; // 8 MiB
        disk[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        // Primary 0: FAT32 at LBA 2048, len 2048
        write_mbr_slot(&mut disk[0..512], 0, true, 0x0C, 2048, 2048);
        // Primary 1: Extended container (0x0F) at LBA 4096, len 8192
        write_mbr_slot(&mut disk[0..512], 1, false, 0x0F, 4096, 8192);

        // EBR 1 at LBA 4096: Logical NTFS (+64 -> LBA 4160, len 2000), links to EBR 2 at ext_base + 2048 = LBA 6144
        let ebr1_off = 4096 * 512;
        write_mbr_slot(
            &mut disk[ebr1_off..ebr1_off + 512],
            0,
            false,
            0x07,
            64,
            2000,
        );
        write_mbr_slot(
            &mut disk[ebr1_off..ebr1_off + 512],
            1,
            false,
            0x05,
            2048,
            2048,
        );

        // EBR 2 at LBA 6144: Logical Linux (+64 -> LBA 6208, len 1984), maliciously links BACK to EBR 1 (rel 0 -> LBA 4096)!
        let ebr2_off = 6144 * 512;
        write_mbr_slot(
            &mut disk[ebr2_off..ebr2_off + 512],
            0,
            false,
            0x83,
            64,
            1984,
        );
        write_mbr_slot(&mut disk[ebr2_off..ebr2_off + 512], 1, false, 0x05, 0, 2048);

        let dev = MemoryBlockDevice::new("mbr-ebr-loop-test", 512, disk)?;
        let report = parse_mbr(&dev)?;

        assert_eq!(report.disk_signature, 0x1234_5678);
        assert!(report.ebr_loop_detected);
        assert_eq!(report.visited_ebr_offsets.len(), 2);

        let discovered = report.to_discovered_partitions();
        assert_eq!(discovered.len(), 3);
        assert_eq!(discovered[0].start_offset_bytes, 2048 * 512);
        assert_eq!(discovered[1].start_offset_bytes, 4160 * 512);
        assert_eq!(discovered[2].start_offset_bytes, 6208 * 512);
        Ok(())
    }

    #[test]
    fn gpt_parses_healthy_table_and_auto_recovers_from_backup_when_primary_corrupted() -> TestResult
    {
        let mut disk = build_valid_gpt_disk(10_240); // 5 MiB (10,240 LBAs)
        let clean_dev = MemoryBlockDevice::new("gpt-clean", 512, disk.clone())?;

        // 1. Healthy Primary + Backup GPT cross-validation
        let clean_rep = parse_gpt(&clean_dev)?;
        assert_eq!(clean_rep.health, GptHealthStatus::HealthyBothMatched);
        assert_eq!(clean_rep.partitions.len(), 2);
        assert_eq!(clean_rep.partitions[0].name, "EFI System");
        assert_eq!(clean_rep.partitions[0].starting_lba, 2048);
        assert_eq!(clean_rep.partitions[1].name, "ForensicData");
        assert_eq!(clean_rep.partitions[1].starting_lba, 4096);
        assert!(clean_rep.recovery_proposal.is_none());

        // 2. Destroy Primary GPT Header (LBA 1) AND Primary Entry Array (LBA 2..34) completely!
        disk[512..34 * 512].fill(0xFF);
        let damaged_dev = MemoryBlockDevice::new("gpt-damaged-primary", 512, disk)?;

        let recovered_rep = parse_gpt(&damaged_dev)?;
        assert_eq!(recovered_rep.health, GptHealthStatus::RecoveredFromBackup);
        assert!(recovered_rep.primary_header.is_none());
        assert!(recovered_rep.backup_header.is_some());
        assert_eq!(recovered_rep.partitions.len(), 2);
        assert_eq!(recovered_rep.partitions[0].name, "EFI System");
        assert_eq!(recovered_rep.partitions[1].name, "ForensicData");

        // Verify the synthesized Primary LBA 1 restoration candidate carries a valid header CRC32
        let proposal = recovered_rep
            .recovery_proposal
            .as_ref()
            .ok_or("expected GptRecoveryProposal")?;
        assert_eq!(proposal.proposed_primary_lba, 1);
        assert_eq!(proposal.proposed_primary_entry_array_lba, 2);
        assert_eq!(proposal.recovered_partition_count, 2);
        assert_eq!(
            &proposal.reconstructed_lba1_header_bytes[0..8],
            GPT_SIGNATURE
        );
        let stored_crc = u32::from_le_bytes([
            proposal.reconstructed_lba1_header_bytes[16],
            proposal.reconstructed_lba1_header_bytes[17],
            proposal.reconstructed_lba1_header_bytes[18],
            proposal.reconstructed_lba1_header_bytes[19],
        ]);
        let mut verify_hdr = proposal.reconstructed_lba1_header_bytes.clone();
        verify_hdr[16..20].fill(0);
        assert_eq!(crc32_ieee(&verify_hdr), stored_crc);

        // Unified `analyze_disk_partitions` also transparently surfaces the Backup-GPT-recovered partitions
        let analysis = analyze_disk_partitions(&damaged_dev, HuntMode::FastAligned1MiB, false)?;
        assert_eq!(analysis.partitions.len(), 2);
        assert_eq!(
            analysis.partitions[0].source_scheme,
            PartitionSourceScheme::GptBackupRecovered
        );
        Ok(())
    }

    #[test]
    fn wiped_lba_0_to_33_synthetic_image_recovers_fat32_exfat_ntfs_and_ext4() -> TestResult {
        // 10 MiB synthetic disk containing all 4 file systems at 1 MiB boundaries + wiped GPT/MBR
        let mib = 1024 * 1024usize;
        let mut disk = build_valid_gpt_disk((10 * mib) / 512);

        // Partition 1 at 1 MiB (size 2 MiB = 4096 sectors): FAT32
        stamp_fat32_volume(&mut disk, mib, 4096);
        // Partition 2 at 3 MiB (size 2 MiB = 4096 sectors): exFAT
        stamp_exfat_volume(&mut disk, 3 * mib, 4096, 0x0002, 42);
        // Partition 3 at 5 MiB (size 2 MiB = 4096 sectors): NTFS
        stamp_ntfs_volume(&mut disk, 5 * mib, 4096);
        // Partition 4 at 7 MiB (size 2 MiB = 512 x 4KiB blocks): ext4
        stamp_ext4_volume(&mut disk, 7 * mib, 512);

        // Completely zero out LBA 0..=33 (MBR + Primary GPT) AND tail Backup GPT so no partition table remains!
        disk[0..34 * 512].fill(0x00);
        let tail_start = disk.len() - 33 * 512;
        disk[tail_start..].fill(0x00);

        let dev = MemoryBlockDevice::new("wiped-partition-table-usb", 512, disk)?;
        assert!(parse_mbr(&dev).is_err());
        assert!(parse_gpt(&dev).is_err());

        // 1. Fast 1 MiB aligned scan finds all 4 partitions accurately
        let fast_rep = hunt_partitions(&dev, HuntConfig::fast_1mib())?;
        assert_eq!(fast_rep.candidates.len(), 4);
        assert_eq!(fast_rep.candidates[0].format, DetectedFsFormat::Fat32);
        assert_eq!(fast_rep.candidates[0].start_offset_bytes, mib as u64);
        assert_eq!(fast_rep.candidates[0].confidence_score, 100);

        assert_eq!(fast_rep.candidates[1].format, DetectedFsFormat::ExFat);
        assert_eq!(fast_rep.candidates[1].start_offset_bytes, (3 * mib) as u64);
        assert_eq!(fast_rep.candidates[1].confidence_score, 100);

        assert_eq!(fast_rep.candidates[2].format, DetectedFsFormat::Ntfs);
        assert_eq!(fast_rep.candidates[2].start_offset_bytes, (5 * mib) as u64);
        assert_eq!(fast_rep.candidates[2].confidence_score, 100);

        assert_eq!(fast_rep.candidates[3].format, DetectedFsFormat::Ext4);
        assert_eq!(fast_rep.candidates[3].start_offset_bytes, (7 * mib) as u64);
        assert_eq!(fast_rep.candidates[3].confidence_score, 100);

        // 2. Deep 512B sector-by-sector scan ALSO finds the exact 4 partitions (and deduplicates backup boot sectors!)
        let deep_rep = hunt_partitions(&dev, HuntConfig::deep_512b())?;
        assert_eq!(deep_rep.candidates.len(), 4);
        for (fast_c, deep_c) in fast_rep.candidates.iter().zip(deep_rep.candidates.iter()) {
            assert_eq!(fast_c.format, deep_c.format);
            assert_eq!(fast_c.start_offset_bytes, deep_c.start_offset_bytes);
            assert_eq!(fast_c.estimated_size_bytes, deep_c.estimated_size_bytes);
            assert!(!deep_c.reasons.is_empty());
        }

        // Verify PartitionSliceDevice reads relative offset +1024 of the hunted ext4 partition cleanly
        let ext4_cand = &deep_rep.candidates[3];
        let slice = PartitionSliceDevice::new(
            &dev,
            ext4_cand.start_offset_bytes,
            ext4_cand.estimated_size_bytes,
            "ext4-slice",
        )?;
        let mut magic_buf = [0u8; 2];
        assert_eq!(slice.read_at(1024 + 56, &mut magic_buf)?, ReadStatus::Full);
        assert_eq!(u16::from_le_bytes(magic_buf), 0xEF53);
        Ok(())
    }

    #[test]
    fn exfat_checksum_skips_volume_flags_106_107_and_percent_in_use_112_and_fails_on_1_byte_tamper(
    ) -> TestResult {
        let mib = 1024 * 1024usize;
        let mut disk = vec![0u8; 2 * mib];

        // Stamp exFAT with VolumeFlags = 0 and PercentInUse = 0 initially
        stamp_exfat_volume(&mut disk, 0, 2048, 0x0000, 0x00);

        // Mutate VolumeFlags (offsets 106 and 107) and PercentInUse (offset 112) to realistic non-zero live values
        // WITHOUT updating Sector 11 checksum — just like a live OS driver mounting/writing an exFAT volume!
        disk[106] = 0x03; // ActiveFat | VolumeDirty
        disk[107] = 0x00;
        disk[112] = 87; // 87% in use

        let dev_live = MemoryBlockDevice::new("exfat-live-flags", 512, disk.clone())?;
        let mut s0 = [0u8; 512];
        s0.copy_from_slice(&disk[0..512]);
        let cand_valid =
            evaluate_exfat_vbr(&dev_live, 0, &s0)?.ok_or("expected exFAT candidate")?;
        assert!(cand_valid.passed_sanity);
        assert_eq!(cand_valid.confidence_score, 100);

        // Now flip just 1 byte outside {106, 107, 112} (e.g. offset 105 in Sector 0, or a byte in Sector 4)
        let mut tampered_s0 = disk.clone();
        tampered_s0[105] ^= 0x01;
        let dev_tampered_105 =
            MemoryBlockDevice::new("exfat-tampered-105", 512, tampered_s0.clone())?;
        let mut s0_bad = [0u8; 512];
        s0_bad.copy_from_slice(&tampered_s0[0..512]);
        let cand_bad_105 =
            evaluate_exfat_vbr(&dev_tampered_105, 0, &s0_bad)?.ok_or("expected candidate")?;
        assert!(!cand_bad_105.passed_sanity);
        assert!(cand_bad_105.confidence_score <= 25);

        // Also flip 1 byte in Sector 3 (offset 3 * 512 + 20) -> MUST fail checksum verification!
        let mut tampered_s3 = disk;
        tampered_s3[3 * 512 + 20] ^= 0x80;
        let dev_tampered_s3 = MemoryBlockDevice::new("exfat-tampered-s3", 512, tampered_s3)?;
        let cand_bad_s3 =
            evaluate_exfat_vbr(&dev_tampered_s3, 0, &s0)?.ok_or("expected candidate")?;
        assert!(!cand_bad_s3.passed_sanity);
        assert!(cand_bad_s3.confidence_score <= 25);
        Ok(())
    }

    #[test]
    fn fake_data_sector_containing_ntfs_magic_string_is_rejected_with_low_score() -> TestResult {
        let mib = 1024 * 1024usize;
        let mut disk = vec![0u8; 4 * mib];

        // Genuine NTFS volume at 1 MiB (size 2 MiB = 4096 sectors)
        stamp_ntfs_volume(&mut disk, mib, 4096);

        // Plant a fake sector inside the data region (e.g. offset 2 MiB + 7 * 512) that accidentally
        // has "NTFS    " at bytes 3..11 (and even a fake 0xEB byte at 0), surrounded by arbitrary document/binary payload!
        let fake_off = 2 * mib + 7 * 512;
        for (i, b) in disk[fake_off..fake_off + 512].iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xFF) as u8;
        }
        disk[fake_off] = 0xEB;
        disk[fake_off + 3..fake_off + 11].copy_from_slice(b"NTFS    ");

        // Plant a second decoy sector that even happens to end with 0x55AA AND has "NTFS    ",
        // but has bogus BPB/MFT values!
        let fake_off_2 = 2 * mib + 99 * 512;
        disk[fake_off_2..fake_off_2 + 512].fill(0x41);
        disk[fake_off_2..fake_off_2 + 3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        disk[fake_off_2 + 3..fake_off_2 + 11].copy_from_slice(b"NTFS    ");
        disk[fake_off_2 + 510..fake_off_2 + 512].copy_from_slice(&[0x55, 0xAA]);

        let dev = MemoryBlockDevice::new("ntfs-false-positive-test", 512, disk)?;
        let deep_rep = hunt_partitions(&dev, HuntConfig::deep_512b())?;

        // Only the 1 genuine NTFS volume at 1 MiB is accepted!
        assert_eq!(deep_rep.candidates.len(), 1);
        assert_eq!(deep_rep.candidates[0].format, DetectedFsFormat::Ntfs);
        assert_eq!(deep_rep.candidates[0].start_offset_bytes, mib as u64);
        assert_eq!(deep_rep.candidates[0].confidence_score, 100);

        // Both decoy sectors were evaluated, assigned low confidence scores (<= 25), and placed in `rejected_candidates`
        assert_eq!(deep_rep.rejected_candidates.len(), 2);
        for rej in &deep_rep.rejected_candidates {
            assert!(!rej.passed_sanity);
            assert!(
                rej.confidence_score <= 25,
                "expected low score for false-positive NTFS sector, got {}",
                rej.confidence_score
            );
            assert!(!rej.reasons.is_empty());
        }
        Ok(())
    }

    #[test]
    fn detects_bitlocker_luks2_and_apfs_encrypted_volumes() -> TestResult {
        let mut disk = vec![0u8; 4 * 1024 * 1024];
        // MBR with 3 partitions at 1 MiB, 2 MiB, 3 MiB
        write_mbr_slot(&mut disk[0..512], 0, false, 0x07, 2048, 2048);
        write_mbr_slot(&mut disk[0..512], 1, false, 0x83, 4096, 2048);
        write_mbr_slot(&mut disk[0..512], 2, false, 0xAF, 6144, 2048);

        // Partition 1 (1 MiB): BitLocker `-FVE-FS-` at +3..11
        let p1 = 1024 * 1024usize;
        disk[p1..p1 + 3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        disk[p1 + 3..p1 + 11].copy_from_slice(b"-FVE-FS-");

        // Partition 2 (2 MiB): LUKS2 (`LUKS\xBA\xBE` + big-endian version `2`)
        let p2 = 2 * 1024 * 1024usize;
        disk[p2..p2 + 8].copy_from_slice(&[b'L', b'U', b'K', b'S', 0xBA, 0xBE, 0x00, 0x02]);

        // Partition 3 (3 MiB): Apple APFS container superblock (`NXSB` at +32..36)
        let p3 = 3 * 1024 * 1024usize;
        disk[p3 + 32..p3 + 36].copy_from_slice(b"NXSB");

        let dev = MemoryBlockDevice::new("encrypted-multi-disk", 512, disk)?;
        let analysis = analyze_disk_partitions(&dev, HuntMode::FastAligned1MiB, false)?;

        assert_eq!(analysis.encrypted_volumes.len(), 3);
        assert_eq!(
            analysis.encrypted_volumes[0].scheme,
            EncryptedVolumeScheme::BitLocker
        );
        assert_eq!(analysis.encrypted_volumes[0].offset_bytes, p1 as u64);
        assert_eq!(
            analysis.encrypted_volumes[1].scheme,
            EncryptedVolumeScheme::Luks2
        );
        assert_eq!(analysis.encrypted_volumes[1].offset_bytes, p2 as u64);
        assert_eq!(
            analysis.encrypted_volumes[2].scheme,
            EncryptedVolumeScheme::AppleApfsOrFileVault
        );
        assert_eq!(analysis.encrypted_volumes[2].offset_bytes, p3 as u64);
        Ok(())
    }
}
