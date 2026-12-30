#![forbid(unsafe_code)]

use std::fs;
use std::sync::Arc;

use forensic_core::{
    BlockDevice, CoreResult, FileSystemAdapter, ReadStatus, RecoveryStatus, StructuralCheckState,
    TimestampQualification,
};
use forensic_fs::{
    detect_adapter, fat_lfn_short_checksum, ExFatAdapter, Fat32Adapter, MapfileRecoveryReader,
};
use forensic_io::{Mapfile, MemoryBlockDevice, SectorState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn deterministic_payload(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (((i * 29 + seed * 53 + 11) % 254) + 1) as u8)
        .collect()
}

// ============================================================================
// Minimal Synthetic FAT32 Volume Builder (in pure Rust)
// ============================================================================

struct SyntheticFat32Builder {
    bps: usize,
    spc: usize,
    reserved_sectors: usize,
    fat_sectors: usize,
    data: Vec<u8>,
}

impl SyntheticFat32Builder {
    fn new(total_sectors: u32, spc: u8, fat_sectors: u32) -> Self {
        let bps = 512usize;
        let reserved_sectors = 32usize;
        let mut data = vec![0u8; (total_sectors as usize) * bps];

        // Stamp BPB at Sector 0 and Backup Boot Sector 6
        let mut vbr = [0u8; 512];
        vbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        vbr[3..11].copy_from_slice(b"MSDOS5.0");
        vbr[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        vbr[13] = spc;
        vbr[14..16].copy_from_slice(&(reserved_sectors as u16).to_le_bytes());
        vbr[16] = 2; // 2 FATs
        vbr[21] = 0xF8;
        vbr[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        vbr[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
        vbr[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        vbr[48..50].copy_from_slice(&1u16.to_le_bytes());
        vbr[50..52].copy_from_slice(&6u16.to_le_bytes());
        vbr[82..90].copy_from_slice(b"FAT32   ");
        vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

        data[0..512].copy_from_slice(&vbr);
        data[6 * 512..7 * 512].copy_from_slice(&vbr);

        let mut builder = Self {
            bps,
            spc: spc as usize,
            reserved_sectors,
            fat_sectors: fat_sectors as usize,
            data,
        };
        // Reserve FAT[0], FAT[1], and Root Dir FAT[2] = EOC
        builder.set_fat(0, 0x0FFF_FFF8);
        builder.set_fat(1, 0x0FFF_FFFF);
        builder.set_fat(2, 0x0FFF_FFFF);
        builder
    }

    fn cluster_size(&self) -> usize {
        self.bps * self.spc
    }

    fn data_start_offset(&self) -> usize {
        (self.reserved_sectors + 2 * self.fat_sectors) * self.bps
    }

    fn cluster_offset(&self, cluster: u32) -> usize {
        self.data_start_offset() + ((cluster as usize) - 2) * self.cluster_size()
    }

    fn set_fat(&mut self, cluster: u32, val: u32) {
        let fat1_off = self.reserved_sectors * self.bps + (cluster as usize) * 4;
        let fat2_off =
            (self.reserved_sectors + self.fat_sectors) * self.bps + (cluster as usize) * 4;
        let bytes = val.to_le_bytes();
        self.data[fat1_off..fat1_off + 4].copy_from_slice(&bytes);
        self.data[fat2_off..fat2_off + 4].copy_from_slice(&bytes);
    }

    fn write_clusters(&mut self, clusters: &[u32], payload: &[u8], mark_fat_chain: bool) {
        let csize = self.cluster_size();
        for (idx, &c) in clusters.iter().enumerate() {
            let off = self.cluster_offset(c);
            let p_start = idx * csize;
            if p_start < payload.len() {
                let take = csize.min(payload.len() - p_start);
                self.data[off..off + take].copy_from_slice(&payload[p_start..p_start + take]);
            }
            if mark_fat_chain {
                let next_val = clusters.get(idx + 1).copied().unwrap_or(0x0FFF_FFFF);
                self.set_fat(c, next_val);
            } else {
                self.set_fat(c, 0x0000_0000);
            }
        }
    }

    fn append_root_file_entry(
        &mut self,
        dir_slot_cursor: &mut usize,
        short_11: &[u8; 11],
        lfn: Option<&str>,
        first_cluster: u32,
        size_bytes: u32,
        deleted: bool,
    ) {
        let root_base = self.cluster_offset(2);
        let chk = fat_lfn_short_checksum(short_11);

        if let Some(long_name) = lfn {
            let mut utf16: Vec<u16> = long_name.encode_utf16().collect();
            let num_slots = utf16.len().div_ceil(13);
            if utf16.len() < num_slots * 13 {
                utf16.push(0x0000);
                while utf16.len() < num_slots * 13 {
                    utf16.push(0xFFFF);
                }
            }

            // Write LFN slots in reverse order (N..=1)
            for seq_rev in (1..=num_slots).rev() {
                let chunk = &utf16[(seq_rev - 1) * 13..seq_rev * 13];
                let mut slot = [0u8; 32];
                slot[0] = if deleted {
                    0xE5
                } else if seq_rev == num_slots {
                    (seq_rev as u8) | 0x40
                } else {
                    seq_rev as u8
                };
                slot[11] = 0x0F; // ATTR_LONG_NAME
                slot[13] = chk;

                for i in 0..5 {
                    slot[1 + i * 2..3 + i * 2].copy_from_slice(&chunk[i].to_le_bytes());
                }
                for i in 0..6 {
                    slot[14 + i * 2..16 + i * 2].copy_from_slice(&chunk[5 + i].to_le_bytes());
                }
                for i in 0..2 {
                    slot[28 + i * 2..30 + i * 2].copy_from_slice(&chunk[11 + i].to_le_bytes());
                }

                let dst = root_base + (*dir_slot_cursor) * 32;
                self.data[dst..dst + 32].copy_from_slice(&slot);
                *dir_slot_cursor += 1;
            }
        }

        let mut short_slot = [0u8; 32];
        short_slot[0..11].copy_from_slice(short_11);
        if deleted {
            short_slot[0] = 0xE5;
        }
        short_slot[11] = 0x20; // ATTR_ARCHIVE
                               // Date: 2026-12-30 -> year_1980=46 (46<<9 = 23552), month=12 (12<<5 = 384), day=30 -> 23966 (0x5D9E)
                               // Time: 14:30:10 -> (14<<11)|(30<<5)|5 = 29637 (0x73C5)
        let fat_date: u16 = (46 << 9) | (12 << 5) | 30;
        let fat_time: u16 = (14 << 11) | (30 << 5) | 5;
        short_slot[14..16].copy_from_slice(&fat_time.to_le_bytes());
        short_slot[16..18].copy_from_slice(&fat_date.to_le_bytes());
        short_slot[18..20].copy_from_slice(&fat_date.to_le_bytes());
        short_slot[22..24].copy_from_slice(&fat_time.to_le_bytes());
        short_slot[24..26].copy_from_slice(&fat_date.to_le_bytes());

        let hi = ((first_cluster >> 16) & 0xFFFF) as u16;
        let lo = (first_cluster & 0xFFFF) as u16;
        short_slot[20..22].copy_from_slice(&hi.to_le_bytes());
        short_slot[26..28].copy_from_slice(&lo.to_le_bytes());
        short_slot[28..32].copy_from_slice(&size_bytes.to_le_bytes());

        let dst = root_base + (*dir_slot_cursor) * 32;
        self.data[dst..dst + 32].copy_from_slice(&short_slot);
        *dir_slot_cursor += 1;
    }
}

// ============================================================================
// Minimal Synthetic exFAT Volume Builder (in pure Rust)
// ============================================================================

struct SyntheticExFatBuilder {
    bps: usize,
    spc: usize,
    fat_offset_sectors: usize,
    fat_length_sectors: usize,
    heap_offset_sectors: usize,
    data: Vec<u8>,
}

impl SyntheticExFatBuilder {
    fn new(volume_sectors: usize) -> Self {
        let bps = 512usize;
        let spc = 2usize; // 1024B per cluster
        let fat_offset_sectors = 24usize;
        let fat_length_sectors = 16usize;
        let heap_offset_sectors = 48usize;
        let cluster_count = ((volume_sectors - heap_offset_sectors) / spc) as u32;
        let mut data = vec![0u8; volume_sectors * bps];

        // Cluster 2 = Allocation Bitmap, Cluster 3 = Root Directory
        let s0 = &mut data[0..bps];
        s0[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        s0[3..11].copy_from_slice(b"EXFAT   ");
        s0[72..80].copy_from_slice(&(volume_sectors as u64).to_le_bytes());
        s0[80..84].copy_from_slice(&(fat_offset_sectors as u32).to_le_bytes());
        s0[84..88].copy_from_slice(&(fat_length_sectors as u32).to_le_bytes());
        s0[88..92].copy_from_slice(&(heap_offset_sectors as u32).to_le_bytes());
        s0[92..96].copy_from_slice(&cluster_count.to_le_bytes());
        s0[96..100].copy_from_slice(&3u32.to_le_bytes()); // root_cluster = 3
        s0[100..104].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        s0[104..106].copy_from_slice(&0x0100u16.to_le_bytes());
        s0[106..108].copy_from_slice(&0x0002u16.to_le_bytes()); // VolumeDirty non-zero flag!
        s0[108] = 9; // 512B sector
        s0[109] = 1; // 2 sectors/cluster = 1024B
        s0[110] = 1; // 1 FAT
        s0[111] = 0x80;
        s0[112] = 35; // PercentInUse = 35%
        s0[510..512].copy_from_slice(&[0x55, 0xAA]);

        for sec in 1..=8 {
            let b = sec * bps;
            data[b + 508..b + 512].copy_from_slice(&[0x00, 0x00, 0x55, 0xAA]);
        }

        // Compute official 12-sector checksum skipping 106, 107, 112
        let mut chk: u32 = 0;
        for (idx, &byte) in data[0..11 * bps].iter().enumerate() {
            if idx == 106 || idx == 107 || idx == 112 {
                continue;
            }
            chk = chk.rotate_right(1).wrapping_add(u32::from(byte));
        }
        for w in data[11 * bps..12 * bps].as_chunks_mut::<4>().0 {
            *w = chk.to_le_bytes();
        }

        let mut builder = Self {
            bps,
            spc,
            fat_offset_sectors,
            fat_length_sectors,
            heap_offset_sectors,
            data,
        };

        // Mark FAT[0], FAT[1], Cluster 2 (Bitmap), Cluster 3 (Root Dir)
        builder.set_fat(0, 0xFFFF_FFF8);
        builder.set_fat(1, 0xFFFF_FFFF);
        builder.set_fat(2, 0xFFFF_FFFF);
        builder.set_fat(3, 0xFFFF_FFFF);
        builder.set_bitmap_allocated(2, true);
        builder.set_bitmap_allocated(3, true);

        // Write Allocation Bitmap entry (0x81) as slot 0 of Root Directory (Cluster 3)
        let root_off = builder.cluster_offset(3);
        let bitmap_byte_len = (cluster_count as u64).div_ceil(8);
        let mut bm_entry = [0u8; 32];
        bm_entry[0] = 0x81; // Allocation Bitmap entry
        bm_entry[1] = 0x00; // 1st bitmap
        bm_entry[20..24].copy_from_slice(&2u32.to_le_bytes()); // cluster 2
        bm_entry[24..32].copy_from_slice(&bitmap_byte_len.to_le_bytes());
        builder.data[root_off..root_off + 32].copy_from_slice(&bm_entry);

        builder
    }

    fn cluster_size(&self) -> usize {
        self.bps * self.spc
    }

    fn cluster_offset(&self, cluster: u32) -> usize {
        self.heap_offset_sectors * self.bps + ((cluster as usize) - 2) * self.cluster_size()
    }

    fn set_fat(&mut self, cluster: u32, val: u32) {
        let _ = self.fat_length_sectors;
        let off = self.fat_offset_sectors * self.bps + (cluster as usize) * 4;
        self.data[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn set_bitmap_allocated(&mut self, cluster: u32, allocated: bool) {
        let bm_off = self.cluster_offset(2);
        let bit_idx = (cluster - 2) as usize;
        let byte_idx = bm_off + bit_idx / 8;
        let mask = 1u8 << (bit_idx % 8);
        if allocated {
            self.data[byte_idx] |= mask;
        } else {
            self.data[byte_idx] &= !mask;
        }
    }

    fn write_clusters(
        &mut self,
        clusters: &[u32],
        payload: &[u8],
        no_fat_chain: bool,
        allocated_in_bitmap: bool,
    ) {
        let csize = self.cluster_size();
        for (idx, &c) in clusters.iter().enumerate() {
            let off = self.cluster_offset(c);
            let p_start = idx * csize;
            if p_start < payload.len() {
                let take = csize.min(payload.len() - p_start);
                self.data[off..off + take].copy_from_slice(&payload[p_start..p_start + take]);
            }
            self.set_bitmap_allocated(c, allocated_in_bitmap);
            if !no_fat_chain && allocated_in_bitmap {
                let next_val = clusters.get(idx + 1).copied().unwrap_or(0xFFFF_FFFF);
                self.set_fat(c, next_val);
            } else {
                self.set_fat(c, 0);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_root_file_set(
        &mut self,
        slot_cursor: &mut usize,
        name: &str,
        first_cluster: u32,
        size_bytes: u64,
        no_fat_chain: bool,
        deleted: bool,
        utc_offset_byte: u8,
    ) {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_entries = utf16.len().div_ceil(15).max(1);
        let secondary_count = (1 + name_entries) as u8;
        let root_off = self.cluster_offset(3);

        let mut file_entry = [0u8; 32];
        file_entry[0] = if deleted { 0x05 } else { 0x85 };
        file_entry[1] = secondary_count;
        file_entry[4..6].copy_from_slice(&0x0020u16.to_le_bytes()); // Archive
                                                                    // Local timestamp: 2026-12-30 09:00:00 -> year_1980=46, month=12, day=30, hour=9, min=0, sec=0
        let raw_ts: u32 = (46 << 25) | (12 << 21) | (30 << 16) | (9 << 11);
        file_entry[8..12].copy_from_slice(&raw_ts.to_le_bytes());
        file_entry[12..16].copy_from_slice(&raw_ts.to_le_bytes());
        file_entry[16..20].copy_from_slice(&raw_ts.to_le_bytes());
        file_entry[22] = utc_offset_byte;
        file_entry[23] = utc_offset_byte;
        file_entry[24] = utc_offset_byte;

        let dst0 = root_off + (*slot_cursor) * 32;
        self.data[dst0..dst0 + 32].copy_from_slice(&file_entry);
        *slot_cursor += 1;

        let mut stream_entry = [0u8; 32];
        stream_entry[0] = if deleted { 0x40 } else { 0xC0 };
        stream_entry[1] = 0x01 | if no_fat_chain { 0x02 } else { 0x00 };
        stream_entry[3] = utf16.len() as u8;
        stream_entry[8..16].copy_from_slice(&size_bytes.to_le_bytes()); // ValidDataLength
        stream_entry[20..24].copy_from_slice(&first_cluster.to_le_bytes());
        stream_entry[24..32].copy_from_slice(&size_bytes.to_le_bytes()); // DataLength

        let dst1 = root_off + (*slot_cursor) * 32;
        self.data[dst1..dst1 + 32].copy_from_slice(&stream_entry);
        *slot_cursor += 1;

        for chunk in utf16.chunks(15) {
            let mut nentry = [0u8; 32];
            nentry[0] = if deleted { 0x41 } else { 0xC1 };
            for (i, &ch) in chunk.iter().enumerate() {
                nentry[2 + i * 2..4 + i * 2].copy_from_slice(&ch.to_le_bytes());
            }
            let dstn = root_off + (*slot_cursor) * 32;
            self.data[dstn..dstn + 32].copy_from_slice(&nentry);
            *slot_cursor += 1;
        }
    }
}

// ============================================================================
// Required Integration Tests: FAT32 & exFAT Full Matrix + SHA-256 Verification
// ============================================================================

#[test]
fn fat32_recovers_active_deleted_lfn_trimmed_partial_bad_and_full_bad_with_exact_sha256(
) -> TestResult {
    let tmp = TempDir::new()?;
    // 512 sectors (256 KiB), spc = 2 (1024B cluster), fat_sectors = 4 -> data starts at sector 40
    let mut fat = SyntheticFat32Builder::new(512, 2, 4);
    let mut cursor = 0usize;

    // 1. Active normal file (fragmented across clusters 3 -> 5, size 1800 bytes)
    let active_bytes = deterministic_payload(1, 1800);
    fat.write_clusters(&[3, 5], &active_bytes, true);
    fat.append_root_file_entry(
        &mut cursor,
        b"ACTIVE~1BIN",
        Some("Active_Report_2026.bin"),
        3,
        active_bytes.len() as u32,
        false,
    );

    // 2. Deleted file with multi-slot LFN (0xE5, contiguous clusters 6..=7, FAT zeroed on delete, size 1950 bytes)
    let deleted_bytes = deterministic_payload(2, 1950);
    fat.write_clusters(&[6, 7], &deleted_bytes, false); // FAT entries zeroed on delete!
    fat.append_root_file_entry(
        &mut cursor,
        b"DEL_EV~1PDF",
        Some("Deleted_Forensic_Evidence_LongName.pdf"),
        6,
        deleted_bytes.len() as u32,
        true,
    );

    // 3. TRIM-simulated 0x00 file (clusters 8..=9, 2048 bytes of genuine 0x00, 0 bad sectors!)
    let trimmed_bytes = vec![0u8; 2048];
    fat.write_clusters(&[8, 9], &trimmed_bytes, true);
    fat.append_root_file_entry(
        &mut cursor,
        b"TRIMMED DAT",
        Some("Trimmed_AllZero_SSD.dat"),
        8,
        trimmed_bytes.len() as u32,
        false,
    );

    // 4. Partially bad-sectored file (clusters 10..=11 = 4 sectors = 2048 bytes; 2nd sector will be BadSector!)
    let partial_orig = deterministic_payload(4, 2048);
    fat.write_clusters(&[10, 11], &partial_orig, true);
    fat.append_root_file_entry(
        &mut cursor,
        b"PARTBAD JPG",
        Some("Partial_BadSector_Photo.jpg"),
        10,
        partial_orig.len() as u32,
        false,
    );

    // 5. 100% bad-sectored file (clusters 12..=13 = 4 sectors = 2048 bytes; ALL 4 sectors BadSector!)
    let fullbad_orig = deterministic_payload(5, 2048);
    fat.write_clusters(&[12, 13], &fullbad_orig, true);
    fat.append_root_file_entry(
        &mut cursor,
        b"ALLBAD  DOC",
        Some("Entirely_BadSector_Doc.doc"),
        12,
        fullbad_orig.len() as u32,
        false,
    );

    // Simulate acquired RAW `.dd` image + `.mapfile.json`:
    // Zero out the bad sector ranges in the image (just as Phase 2 Acquire Engine does) AND mark them `BadSector` in Mapfile!
    let mut mapfile = Mapfile::new("fat32-synth", fat.data.len() as u64, 512)?;
    mapfile.update_range(0, fat.data.len() as u64, SectorState::Readable)?;
    // Mark TRIM file's sectors as ZeroedInSource in Mapfile (NOT BadSector!)
    let trim_off = fat.cluster_offset(8) as u64;
    mapfile.update_range(trim_off, 2048, SectorState::ZeroedInSource)?;

    // Mark 1 sector (512B at +512) of `Partial_BadSector_Photo.jpg` as BadSector and zero-fill in image
    let part_bad_off = fat.cluster_offset(10) + 512;
    fat.data[part_bad_off..part_bad_off + 512].fill(0x00);
    mapfile.update_range(part_bad_off as u64, 512, SectorState::BadSector)?;

    // Mark ALL 4 sectors (2048B) of `Entirely_BadSector_Doc.doc` as BadSector and zero-fill in image
    let full_bad_off = fat.cluster_offset(12);
    fat.data[full_bad_off..full_bad_off + 2048].fill(0x00);
    mapfile.update_range(full_bad_off as u64, 2048, SectorState::BadSector)?;

    let mapfile_arc = Arc::new(mapfile);
    let dev = MemoryBlockDevice::new("fat32-synth", 512, fat.data)?;

    // Verify auto-detection recognizes FAT32
    let detected = detect_adapter(&dev)?.ok_or("expected FAT32 adapter")?;
    assert_eq!(detected.name(), "FAT32");

    let adapter = Fat32Adapter::with_mapfile(Arc::clone(&mapfile_arc), 0);
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 5);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, Some(mapfile_arc.as_ref()), 0);
    let out_dir = tmp.path().join("fat32_recovered");

    // (1) Active normal file
    let rec1 = reader.recover_entry_to_dir(
        "ART-000001",
        &entries[0],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(rec1.file_name, "Active_Report_2026.bin");
    assert_eq!(rec1.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(rec1.coverage_bps, 10_000);
    assert_eq!(rec1.sha256_recovered, Some(sha256_hex(&active_bytes)));
    // FAT timestamps must carry `local_unqualified`
    assert_eq!(
        rec1.timestamps_utc.get("modified").map(|t| t.qualification),
        Some(TimestampQualification::LocalUnqualified)
    );
    let saved1 = fs::read(rec1.recovered_local_path.as_deref().ok_or("missing path")?)?;
    assert_eq!(saved1, active_bytes);

    // (2) Deleted file with LFN
    let rec2 = reader.recover_entry_to_dir(
        "ART-000002",
        &entries[1],
        &out_dir,
        StructuralCheckState::Passed,
    )?;
    assert_eq!(rec2.file_name, "Deleted_Forensic_Evidence_LongName.pdf");
    assert_eq!(rec2.discovery_method, "FAT32_Deleted");
    assert_eq!(rec2.status, RecoveryStatus::VerifiedFull);
    assert_eq!(rec2.coverage_bps, 10_000);
    assert_eq!(rec2.sha256_recovered, Some(sha256_hex(&deleted_bytes)));
    assert!(rec2
        .notes
        .as_deref()
        .unwrap_or("")
        .contains("contiguous_allocation_estimated=true"));
    let saved2 = fs::read(rec2.recovered_local_path.as_deref().ok_or("missing path")?)?;
    assert_eq!(saved2, deleted_bytes);

    // (3) TRIMmed 0x00 file -> ZeroedOrTrimmed
    let rec3 = reader.recover_entry_to_dir(
        "ART-000003",
        &entries[2],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(rec3.status, RecoveryStatus::ZeroedOrTrimmed);
    assert_eq!(rec3.coverage_bps, 0);
    assert_eq!(rec3.bad_sector_count, 0);

    // (4) Partially bad-sectored file -> PartialBadSector (75.00% = 7500 bps)
    let mut expected_partial_bytes = partial_orig;
    expected_partial_bytes[512..1024].fill(0x00);
    let rec4 = reader.recover_entry_to_dir(
        "ART-000004",
        &entries[3],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(matches!(
        rec4.status,
        RecoveryStatus::PartialBadSector {
            readable_bytes: 1536,
            total_bytes: 2048,
            ..
        }
    ));
    assert_eq!(rec4.coverage_bps, 7500);
    assert_eq!(rec4.bad_sector_count, 1);
    assert_eq!(rec4.bad_substituted_bytes, 512);
    assert_eq!(
        rec4.sha256_recovered,
        Some(sha256_hex(&expected_partial_bytes))
    );

    // (5) Entirely bad-sectored file -> Failed (NEVER misclassified as ZeroedOrTrimmed!)
    let rec5 = reader.recover_entry_to_dir(
        "ART-000005",
        &entries[4],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(
        matches!(rec5.status, RecoveryStatus::Failed { .. }),
        "100% bad-sector file must be Failed, got {:?}",
        rec5.status
    );
    assert_ne!(rec5.status, RecoveryStatus::ZeroedOrTrimmed);
    assert_eq!(rec5.coverage_bps, 0);
    assert_eq!(rec5.bad_sector_count, 4);
    assert_eq!(rec5.bad_substituted_bytes, 2048);

    Ok(())
}

#[test]
fn fat32_large_volume_deleted_hi_cluster_zeroed_warns_and_blocks_wrong_cluster_recovery(
) -> TestResult {
    // Sparse read-only BlockDevice representing a 70,000-cluster FAT32 volume (> 65,535 clusters!)
    // without allocating 35 MiB of RAM.
    struct SparseLargeFat32Device {
        header_and_root: Vec<u8>,
        root_offset: u64,
        total_bytes: u64,
    }

    impl BlockDevice for SparseLargeFat32Device {
        fn size_bytes(&self) -> u64 {
            self.total_bytes
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn device_id(&self) -> &str {
            "sparse-large-fat32"
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
            if offset >= self.total_bytes {
                return Ok(ReadStatus::Eof);
            }
            buf.fill(0);
            // Sector 0 BPB
            if offset == 0 && buf.len() >= 512 {
                buf[..512].copy_from_slice(&self.header_and_root[..512]);
            }
            // Root directory cluster 2
            if offset == self.root_offset && buf.len() >= 512 {
                buf[..512].copy_from_slice(&self.header_and_root[512..1024]);
            }
            Ok(ReadStatus::Full)
        }
    }

    // 70,000 data clusters (spc = 1 -> 512B/cluster), reserved = 32, fat_sectors = 560 (2 FATs = 1120)
    let total_sectors: u32 = 32 + 1120 + 70_000;
    let mut header_and_root = vec![0u8; 1024];
    let vbr = &mut header_and_root[..512];
    vbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    vbr[13] = 1; // 1 sector/cluster -> 70,000 clusters!
    vbr[14..16].copy_from_slice(&32u16.to_le_bytes());
    vbr[16] = 2;
    vbr[21] = 0xF8;
    vbr[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    vbr[36..40].copy_from_slice(&560u32.to_le_bytes());
    vbr[44..48].copy_from_slice(&2u32.to_le_bytes());
    vbr[82..90].copy_from_slice(b"FAT32   ");
    vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

    // Deleted entry in Root Directory whose original cluster was 0x0001_0010, but Windows zeroed FstClusHI -> 0x0000!
    let slot = &mut header_and_root[512..544];
    slot[0..11].copy_from_slice(b"\xE5IGHCLUSDAT");
    slot[11] = 0x20;
    slot[20..22].copy_from_slice(&0u16.to_le_bytes()); // FstClusHI == 0!
    slot[26..28].copy_from_slice(&0x0010u16.to_le_bytes()); // FstClusLO == 16
    slot[28..32].copy_from_slice(&4096u32.to_le_bytes());

    let dev = SparseLargeFat32Device {
        header_and_root,
        root_offset: (32 + 1120) * 512,
        total_bytes: u64::from(total_sectors) * 512,
    };

    let adapter = Fat32Adapter::new();
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 1);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, None, 0);
    let (rec, out_bytes) = reader.recover_entry_to_writer(
        "ART-HI-01",
        &entries[0],
        Vec::new(),
        StructuralCheckState::Unverified,
    )?;

    // Must NOT silently output wrong low-bank cluster bytes; must warn `FAT32_HI_CLUSTER_ZEROED`!
    assert!(out_bytes.is_empty());
    assert!(matches!(rec.status, RecoveryStatus::Failed { .. }));
    assert_eq!(rec.error_code.as_deref(), Some("FAT32_HI_CLUSTER_ZEROED"));
    let notes = rec.notes.as_deref().unwrap_or("");
    assert!(notes.contains("FAT32_HI_CLUSTER_ZEROED"));
    assert!(notes.contains("carving supplement target"));
    Ok(())
}

#[test]
fn exfat_recovers_active_deleted_reallocated_trimmed_partial_bad_and_full_bad_with_exact_sha256(
) -> TestResult {
    let tmp = TempDir::new()?;
    // 512 sectors (256 KiB), cluster size = 1024B (2 sectors)
    let mut exfat = SyntheticExFatBuilder::new(512);
    let mut slot_cursor = 1usize; // slot 0 is Allocation Bitmap (0x81)
    let kst_utc_plus_9 = 0x80u8 | 36u8; // OffsetValid (0x80) | +36 * 15min (+09:00)

    // 1. Active file using FAT chain (`NoFatChain = false`, fragmented clusters 4 -> 6, size 1750 bytes)
    let active_bytes = deterministic_payload(10, 1750);
    exfat.write_clusters(&[4, 6], &active_bytes, false, true);
    exfat.append_root_file_set(
        &mut slot_cursor,
        "Active_ExFAT_Evidence_한글.xlsx",
        4,
        active_bytes.len() as u64,
        false,
        false,
        kst_utc_plus_9,
    );

    // 2. Deleted file (`0x05`/`0x40`/`0x41`, `NoFatChain = true`, clusters 7..=8 unallocated in Bitmap, size 1900 bytes)
    let deleted_bytes = deterministic_payload(20, 1900);
    exfat.write_clusters(&[7, 8], &deleted_bytes, true, false); // Unallocated in Bitmap!
    exfat.append_root_file_set(
        &mut slot_cursor,
        "Deleted_Camera_Clip_2026_LongFilename.mp4",
        7,
        deleted_bytes.len() as u64,
        true,
        true,
        kst_utc_plus_9,
    );

    // 3. Deleted file whose cluster (cluster 9) was REALLOCATED in Allocation Bitmap (`is_allocated == true`)
    let overwritten_cluster_bytes = deterministic_payload(30, 900);
    exfat.write_clusters(&[9], &overwritten_cluster_bytes, true, true); // Marked ALLOCATED (1) in Bitmap!
    exfat.append_root_file_set(
        &mut slot_cursor,
        "Deleted_But_Reallocated_Conflict.txt",
        9,
        overwritten_cluster_bytes.len() as u64,
        true,
        true,
        kst_utc_plus_9,
    );

    // 4. TRIM-simulated 0x00 file (clusters 10..=11, 2048 bytes of genuine 0x00, 0 bad sectors)
    let trimmed_bytes = vec![0u8; 2048];
    exfat.write_clusters(&[10, 11], &trimmed_bytes, true, true);
    exfat.append_root_file_set(
        &mut slot_cursor,
        "ExFAT_Trimmed_Zeroes.bin",
        10,
        trimmed_bytes.len() as u64,
        true,
        false,
        0x00, // Unqualified local time
    );

    // 5. Partially bad-sectored file (clusters 12..=13 = 2048 bytes; 1st sector 512B is BadSector)
    let partial_orig = deterministic_payload(40, 2048);
    exfat.write_clusters(&[12, 13], &partial_orig, true, true);
    exfat.append_root_file_set(
        &mut slot_cursor,
        "ExFAT_Partial_BadSector.raw",
        12,
        partial_orig.len() as u64,
        true,
        false,
        kst_utc_plus_9,
    );

    // 6. 100% bad-sectored file (clusters 14..=15 = 2048 bytes; ALL 4 sectors BadSector)
    let fullbad_orig = deterministic_payload(50, 2048);
    exfat.write_clusters(&[14, 15], &fullbad_orig, true, true);
    exfat.append_root_file_set(
        &mut slot_cursor,
        "ExFAT_Entirely_BadSector.raw",
        14,
        fullbad_orig.len() as u64,
        true,
        false,
        kst_utc_plus_9,
    );

    let mut mapfile = Mapfile::new("exfat-synth", exfat.data.len() as u64, 512)?;
    mapfile.update_range(0, exfat.data.len() as u64, SectorState::Readable)?;
    mapfile.update_range(
        exfat.cluster_offset(10) as u64,
        2048,
        SectorState::ZeroedInSource,
    )?;

    let pbad_off = exfat.cluster_offset(12);
    exfat.data[pbad_off..pbad_off + 512].fill(0x00);
    mapfile.update_range(pbad_off as u64, 512, SectorState::BadSector)?;

    let fbad_off = exfat.cluster_offset(14);
    exfat.data[fbad_off..fbad_off + 2048].fill(0x00);
    mapfile.update_range(fbad_off as u64, 2048, SectorState::BadSector)?;

    let mapfile_arc = Arc::new(mapfile);
    let dev = MemoryBlockDevice::new("exfat-synth", 512, exfat.data)?;

    let detected = detect_adapter(&dev)?.ok_or("expected exFAT adapter")?;
    assert_eq!(detected.name(), "exFAT");

    let adapter = ExFatAdapter::with_mapfile(Arc::clone(&mapfile_arc), 0);
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 6);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, Some(mapfile_arc.as_ref()), 0);
    let out_dir = tmp.path().join("exfat_recovered");

    // (1) Active fragmented FAT-chained file + UTC+09:00 timestamp normalization (`09:00:00+09:00` -> `00:00:00Z`)
    let r1 = reader.recover_entry_to_dir(
        "ART-EX-01",
        &entries[0],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r1.file_name, "Active_ExFAT_Evidence_한글.xlsx");
    assert_eq!(r1.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r1.sha256_recovered, Some(sha256_hex(&active_bytes)));
    let created_ts = r1.timestamps_utc.get("created").ok_or("missing created")?;
    assert_eq!(created_ts.qualification, TimestampQualification::Utc);
    assert_eq!(created_ts.value, "2026-12-30T00:00:00Z");

    // (2) Deleted NoFatChain file (unallocated in Allocation Bitmap -> clean recovery!)
    let r2 = reader.recover_entry_to_dir(
        "ART-EX-02",
        &entries[1],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r2.file_name, "Deleted_Camera_Clip_2026_LongFilename.mp4");
    assert_eq!(r2.discovery_method, "exFAT_Deleted");
    assert_eq!(r2.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r2.sha256_recovered, Some(sha256_hex(&deleted_bytes)));
    assert!(r2.notes.is_none());

    // (3) Deleted file whose cluster is allocated in Allocation Bitmap -> explicit conflict warning in `notes`!
    let r3 = reader.recover_entry_to_dir(
        "ART-EX-03",
        &entries[2],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(r3
        .notes
        .as_deref()
        .unwrap_or("")
        .contains("EXFAT_CLUSTER_REALLOCATED_CONFLICT"));

    // (4) TRIMmed 0x00 file -> ZeroedOrTrimmed (+ unqualified local timestamp when UtcOffset bit 7 is 0)
    let r4 = reader.recover_entry_to_dir(
        "ART-EX-04",
        &entries[3],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r4.status, RecoveryStatus::ZeroedOrTrimmed);
    assert_eq!(r4.coverage_bps, 0);
    assert_eq!(
        r4.timestamps_utc.get("modified").map(|t| t.qualification),
        Some(TimestampQualification::LocalUnqualified)
    );

    // (5) Partially bad-sectored file -> PartialBadSector
    let mut expected_partial = partial_orig;
    expected_partial[0..512].fill(0x00);
    let r5 = reader.recover_entry_to_dir(
        "ART-EX-05",
        &entries[4],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(matches!(
        r5.status,
        RecoveryStatus::PartialBadSector {
            readable_bytes: 1536,
            total_bytes: 2048,
            ..
        }
    ));
    assert_eq!(r5.coverage_bps, 7500);
    assert_eq!(r5.sha256_recovered, Some(sha256_hex(&expected_partial)));

    // (6) Entirely bad-sectored file -> Failed (strictly outranks ZeroedOrTrimmed!)
    let r6 = reader.recover_entry_to_dir(
        "ART-EX-06",
        &entries[5],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(matches!(r6.status, RecoveryStatus::Failed { .. }));
    assert_ne!(r6.status, RecoveryStatus::ZeroedOrTrimmed);
    assert_eq!(r6.bad_sector_count, 4);
    assert_eq!(r6.bad_substituted_bytes, 2048);

    Ok(())
}

#[test]
fn fat32_cluster_loop_protection_and_partial_bad_sector_over_zeroed_sectors_precedence(
) -> TestResult {
    let mut fat = SyntheticFat32Builder::new(256, 2, 4);
    let mut cursor = 0usize;

    // File A: Declared size = 4096 bytes (4 clusters), but FAT chain loops 3 -> 4 -> 3!
    let loop_payload = deterministic_payload(99, 2048);
    fat.write_clusters(&[3, 4], &loop_payload, false);
    fat.set_fat(3, 4);
    fat.set_fat(4, 3); // Cycle!
    fat.append_root_file_entry(&mut cursor, b"LOOPFILEBIN", None, 3, 4096, false);

    // File B: 2048 bytes (clusters 5..=6) where readable sectors are genuinely 0x00 AND 1 sector is BadSector!
    // Even though 100% of output bytes are 0x00, `PartialBadSector` MUST outrank `ZeroedOrTrimmed`.
    fat.write_clusters(&[5, 6], &[0u8; 2048], true);
    fat.append_root_file_entry(&mut cursor, b"ZERO_BADBIN", None, 5, 2048, false);

    let mut mapfile = Mapfile::new("fat32-edge", fat.data.len() as u64, 512)?;
    mapfile.update_range(0, fat.data.len() as u64, SectorState::Readable)?;
    let bad_off = fat.cluster_offset(5) as u64;
    mapfile.update_range(bad_off, 512, SectorState::BadSector)?;
    mapfile.update_range(bad_off + 512, 1536, SectorState::ZeroedInSource)?;

    let mf_arc = Arc::new(mapfile);
    let dev = MemoryBlockDevice::new("fat32-edge", 512, fat.data)?;
    let adapter = Fat32Adapter::with_mapfile(Arc::clone(&mf_arc), 0);
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 2);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, Some(mf_arc.as_ref()), 0);

    // File A stops cleanly after 2 clusters (2048 bytes < 4096 expected) -> PartialTruncated
    let (rec_loop, loop_out) = reader.recover_entry_to_writer(
        "ART-LOOP-01",
        &entries[0],
        Vec::new(),
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(loop_out, loop_payload);
    assert_eq!(
        rec_loop.status,
        RecoveryStatus::PartialTruncated {
            recovered_bytes: 2048,
            expected_bytes: 4096,
        }
    );
    assert!(rec_loop
        .notes
        .as_deref()
        .unwrap_or("")
        .contains("FAT32_CLUSTER_CHAIN_LOOP_DETECTED"));

    // File B has all-zero bytes AND 1 BadSector -> strictly PartialBadSector (NOT ZeroedOrTrimmed!)
    let (rec_zero_bad, zb_out) = reader.recover_entry_to_writer(
        "ART-ZB-01",
        &entries[1],
        Vec::new(),
        StructuralCheckState::Unverified,
    )?;
    assert!(zb_out.iter().all(|&b| b == 0));
    assert!(matches!(
        rec_zero_bad.status,
        RecoveryStatus::PartialBadSector {
            readable_bytes: 1536,
            total_bytes: 2048,
            ..
        }
    ));
    assert_ne!(rec_zero_bad.status, RecoveryStatus::ZeroedOrTrimmed);

    Ok(())
}
