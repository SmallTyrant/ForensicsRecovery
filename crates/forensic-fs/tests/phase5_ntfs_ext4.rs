#![forbid(unsafe_code)]

use std::fs;
use std::sync::Arc;

use forensic_core::{
    FileSystemAdapter, RecoveryStatus, StructuralCheckState, TimestampQualification,
};
use forensic_fs::{
    active_optional_ffi_features, apply_mft_fixup_in_place, detect_adapter, is_ewf_feature_enabled,
    is_tsk_feature_enabled, Ext4Adapter, MapfileRecoveryReader, NtfsAdapter,
};
use forensic_io::{Mapfile, MemoryBlockDevice, SectorState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn deterministic_bytes(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (((i * 31 + seed * 47 + 13) % 253) + 1) as u8)
        .collect()
}

// ============================================================================
// Synthetic NTFS `$MFT` Builder (with authentic Fixup Array encoding!)
// ============================================================================

struct SyntheticNtfsBuilder {
    bps: usize,
    spc: usize,
    mft_lcn: usize,
    data: Vec<u8>,
}

impl SyntheticNtfsBuilder {
    fn new(total_sectors: usize, mft_lcn: usize) -> Self {
        let bps = 512usize;
        let spc = 2usize; // 1024B per cluster == 1024B per MFT record
        let mut data = vec![0u8; total_sectors * bps];

        // Stamp NTFS VBR at Sector 0
        let vbr = &mut data[0..512];
        vbr[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        vbr[13] = spc as u8;
        vbr[21] = 0xF8;
        vbr[40..48].copy_from_slice(&((total_sectors - 1) as u64).to_le_bytes());
        vbr[48..56].copy_from_slice(&(mft_lcn as u64).to_le_bytes());
        vbr[56..64].copy_from_slice(&2u64.to_le_bytes()); // $MFTMirr
        vbr[64] = (-10i8) as u8; // 2^10 = 1024B MFT record!
        vbr[68] = 1u8;
        vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

        let backup_off = (total_sectors - 1) * bps;
        let vbr_copy = data[0..512].to_vec();
        data[backup_off..backup_off + 512].copy_from_slice(&vbr_copy);

        Self {
            bps,
            spc,
            mft_lcn,
            data,
        }
    }

    fn cluster_size(&self) -> usize {
        self.bps * self.spc
    }

    fn mft_record_offset(&self, record_num: usize) -> usize {
        self.mft_lcn * self.cluster_size() + record_num * 1024
    }

    fn write_clusters(&mut self, start_lcn: usize, payload: &[u8]) {
        let off = start_lcn * self.cluster_size();
        self.data[off..off + payload.len()].copy_from_slice(payload);
    }

    /// Builds a resident NTFS attribute (`0x10`, `0x30`, or resident `0x80`).
    fn build_resident_attr(attr_type: u32, payload: &[u8]) -> Vec<u8> {
        let val_off = 24usize;
        let raw_len = val_off + payload.len();
        let aligned_len = raw_len.div_ceil(8) * 8;
        let mut attr = vec![0u8; aligned_len];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attr[4..8].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        attr[8] = 0; // Resident
        attr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
        attr[val_off..val_off + payload.len()].copy_from_slice(payload);
        attr
    }

    /// Builds a non-resident NTFS `$DATA` (`0x80`) attribute with encoded runlist bytes.
    fn build_non_resident_data_attr(
        real_size: u64,
        alloc_clusters: u64,
        runlist: &[u8],
    ) -> Vec<u8> {
        let run_off = 64usize;
        let raw_len = run_off + runlist.len();
        let aligned_len = raw_len.div_ceil(8) * 8;
        let mut attr = vec![0u8; aligned_len];
        attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        attr[4..8].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        attr[8] = 1; // Non-resident
        attr[16..24].copy_from_slice(&0u64.to_le_bytes()); // start VCN = 0
        attr[24..32].copy_from_slice(&(alloc_clusters.saturating_sub(1)).to_le_bytes()); // end VCN
        attr[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
        let alloc_bytes = alloc_clusters * 1024;
        attr[40..48].copy_from_slice(&alloc_bytes.to_le_bytes());
        attr[48..56].copy_from_slice(&real_size.to_le_bytes());
        attr[56..64].copy_from_slice(&real_size.to_le_bytes());
        attr[run_off..run_off + runlist.len()].copy_from_slice(runlist);
        attr
    }

    fn build_std_info_payload(filetime_100ns: u64) -> Vec<u8> {
        let mut si = vec![0u8; 48];
        for i in 0..4 {
            si[i * 8..(i + 1) * 8].copy_from_slice(&filetime_100ns.to_le_bytes());
        }
        si
    }

    fn build_file_name_payload(parent_record: u64, namespace: u8, name: &str) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let mut fna = vec![0u8; 66 + utf16.len() * 2];
        let parent_ref = (1u64 << 48) | (parent_record & 0x0000_FFFF_FFFF_FFFF);
        fna[0..8].copy_from_slice(&parent_ref.to_le_bytes());
        fna[64] = utf16.len() as u8;
        fna[65] = namespace;
        for (i, &u) in utf16.iter().enumerate() {
            fna[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        fna
    }

    /// Assembles a 1024-byte MFT `FILE` record AND encodes the 2-sector **Update Sequence Array (Fixup Array)**
    /// by saving original bytes `[510..512]` & `[1022..1024]` into USA `[50..54]` and overwriting `[510..512]`
    /// and `[1022..1024]` with `usn`!
    fn stamp_mft_record(
        &mut self,
        record_num: usize,
        flags: u16,
        usn: u16,
        attributes: &[Vec<u8>],
    ) {
        let mut rec = [0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        let usa_off = 48u16;
        let usa_count = 3u16; // 1 USN + 2 512B sectors
        rec[4..6].copy_from_slice(&usa_off.to_le_bytes());
        rec[6..8].copy_from_slice(&usa_count.to_le_bytes());
        rec[16..18].copy_from_slice(&1u16.to_le_bytes()); // sequence_number = 1
        let first_attr_off = 56usize; // 8-byte aligned after USA (48 + 6 = 54 -> 56)
        rec[20..22].copy_from_slice(&(first_attr_off as u16).to_le_bytes());
        rec[22..24].copy_from_slice(&flags.to_le_bytes());

        let mut cursor = first_attr_off;
        for attr in attributes {
            rec[cursor..cursor + attr.len()].copy_from_slice(attr);
            cursor += attr.len();
        }
        // End marker `0xFFFFFFFF`
        rec[cursor..cursor + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        cursor += 8;
        rec[24..28].copy_from_slice(&(cursor as u32).to_le_bytes()); // bytes_in_use
        rec[28..32].copy_from_slice(&1024u32.to_le_bytes());

        // Apply forward NTFS Fixup encoding (simulating exact Windows NTFS driver disk write!):
        let usn_bytes = usn.to_le_bytes();
        let orig_sec0_tail = [rec[510], rec[511]];
        let orig_sec1_tail = [rec[1022], rec[1023]];
        rec[48..50].copy_from_slice(&usn_bytes);
        rec[50..52].copy_from_slice(&orig_sec0_tail);
        rec[52..54].copy_from_slice(&orig_sec1_tail);
        rec[510..512].copy_from_slice(&usn_bytes);
        rec[1022..1024].copy_from_slice(&usn_bytes);

        let dst = self.mft_record_offset(record_num);
        self.data[dst..dst + 1024].copy_from_slice(&rec);
    }
}

// ============================================================================
// Minimal Synthetic ext4 Volume Builder (1024B blocks, 64B GDT, 256B inodes)
// ============================================================================

struct SyntheticExt4Builder {
    block_size: usize,
    inode_table_block: usize,
    inode_size: usize,
    data: Vec<u8>,
}

impl SyntheticExt4Builder {
    fn new(total_blocks: u32) -> Self {
        let block_size = 1024usize;
        let inode_size = 256usize;
        let inodes_count = 64u32;
        let inode_table_block = 5usize; // Blocks 5..21 = 16 KiB inode table (64 * 256B)
        let mut data = vec![0u8; (total_blocks as usize) * block_size];

        // Superblock at offset 1024 (Block 1)
        let sb = &mut data[1024..2048];
        sb[0..4].copy_from_slice(&inodes_count.to_le_bytes());
        sb[4..8].copy_from_slice(&total_blocks.to_le_bytes());
        sb[20..24].copy_from_slice(&1u32.to_le_bytes()); // s_first_data_block = 1 for 1K blocks
        sb[24..28].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size = 0 (1024B)
        sb[32..36].copy_from_slice(&8192u32.to_le_bytes()); // blocks_per_group
        sb[40..44].copy_from_slice(&inodes_count.to_le_bytes()); // inodes_per_group
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes()); // EXT4_SUPER_MAGIC
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // DYNAMIC_REV
        sb[84..88].copy_from_slice(&11u32.to_le_bytes()); // s_first_ino = 11
        sb[88..90].copy_from_slice(&(inode_size as u16).to_le_bytes());
        sb[96..100].copy_from_slice(&0x00C0u32.to_le_bytes()); // INCOMPAT_EXTENTS (0x40) | INCOMPAT_64BIT (0x80)
        sb[254..256].copy_from_slice(&64u16.to_le_bytes()); // 64-byte group descriptor!

        // 64-byte Group 0 Descriptor at Block 2 (offset 2048)
        let gd0 = &mut data[2048..2048 + 64];
        gd0[8..12].copy_from_slice(&(inode_table_block as u32).to_le_bytes());
        gd0[40..44].copy_from_slice(&0u32.to_le_bytes()); // bg_inode_table_hi

        Self {
            block_size,
            inode_table_block,
            inode_size,
            data,
        }
    }

    fn inode_offset(&self, ino: u32) -> usize {
        self.inode_table_block * self.block_size + ((ino as usize) - 1) * self.inode_size
    }

    fn write_block(&mut self, blk: usize, content: &[u8]) {
        let off = blk * self.block_size;
        let take = content.len().min(self.block_size);
        self.data[off..off + take].copy_from_slice(&content[..take]);
    }

    #[allow(clippy::too_many_arguments)]
    fn stamp_inode(
        &mut self,
        ino: u32,
        mode: u16,
        links_count: u16,
        size_bytes: u64,
        mtime: u32,
        dtime: u32,
        use_extents: bool,
        i_block_60: &[u8; 60],
    ) {
        let off = self.inode_offset(ino);
        let raw = &mut self.data[off..off + self.inode_size];
        raw.fill(0);
        raw[0..2].copy_from_slice(&mode.to_le_bytes());
        raw[4..8].copy_from_slice(&((size_bytes & 0xFFFF_FFFF) as u32).to_le_bytes());
        raw[8..12].copy_from_slice(&mtime.to_le_bytes());
        raw[12..16].copy_from_slice(&mtime.to_le_bytes());
        raw[16..20].copy_from_slice(&mtime.to_le_bytes());
        raw[20..24].copy_from_slice(&dtime.to_le_bytes());
        raw[26..28].copy_from_slice(&links_count.to_le_bytes());
        let flags: u32 = if use_extents { 0x0008_0000 } else { 0 };
        raw[32..36].copy_from_slice(&flags.to_le_bytes());
        raw[40..100].copy_from_slice(i_block_60);
        raw[108..112].copy_from_slice(&((size_bytes >> 32) as u32).to_le_bytes());
        raw[128..130].copy_from_slice(&32u16.to_le_bytes()); // i_extra_isize
        raw[144..148].copy_from_slice(&mtime.to_le_bytes()); // i_crtime
    }

    fn build_inline_extent_tree(extents: &[(u32, u16, u64)]) -> [u8; 60] {
        let mut ib = [0u8; 60];
        ib[0..2].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
        ib[2..4].copy_from_slice(&(extents.len() as u16).to_le_bytes()); // eh_entries
        ib[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
        ib[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0 (leaf)
        for (i, &(logical_blk, len_blks, phys_blk)) in extents.iter().take(4).enumerate() {
            let base = 12 + i * 12;
            ib[base..base + 4].copy_from_slice(&logical_blk.to_le_bytes());
            ib[base + 4..base + 6].copy_from_slice(&len_blks.to_le_bytes());
            ib[base + 6..base + 8].copy_from_slice(&((phys_blk >> 32) as u16).to_le_bytes());
            ib[base + 8..base + 12]
                .copy_from_slice(&((phys_blk & 0xFFFF_FFFF) as u32).to_le_bytes());
        }
        ib
    }

    fn build_direct_indirect_iblock(direct: &[u32], single_indirect_blk: u32) -> [u8; 60] {
        let mut ib = [0u8; 60];
        for (i, &b) in direct.iter().take(12).enumerate() {
            ib[i * 4..(i + 1) * 4].copy_from_slice(&b.to_le_bytes());
        }
        ib[12 * 4..13 * 4].copy_from_slice(&single_indirect_blk.to_le_bytes());
        ib
    }

    fn write_dir_entries(entries: &[(u32, u8, &str)], block_size: usize) -> Vec<u8> {
        let mut block = vec![0u8; block_size];
        let mut cursor = 0usize;
        for (idx, &(ino, ftype, name)) in entries.iter().enumerate() {
            let nbytes = name.as_bytes();
            let min_len = (8 + nbytes.len()).div_ceil(4) * 4;
            let rec_len = if idx + 1 == entries.len() {
                block_size - cursor
            } else {
                min_len
            };
            block[cursor..cursor + 4].copy_from_slice(&ino.to_le_bytes());
            block[cursor + 4..cursor + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
            block[cursor + 6] = nbytes.len() as u8;
            block[cursor + 7] = ftype;
            block[cursor + 8..cursor + 8 + nbytes.len()].copy_from_slice(nbytes);
            cursor += rec_len;
        }
        block
    }
}

// ============================================================================
// Phase 5 Unit & Integration Tests
// ============================================================================

#[test]
fn optional_ffi_features_are_disabled_by_default_keeping_pure_rust_standalone() {
    // In default workspace builds (`cargo test --workspace`), external C FFI features are OFF
    assert!(!is_ewf_feature_enabled());
    assert!(!is_tsk_feature_enabled());
    assert!(active_optional_ffi_features().is_empty());
}

#[test]
fn ntfs_mft_fixup_restoration_resident_nonresident_deleted_and_bad_sector_recovery() -> TestResult {
    let tmp = TempDir::new()?;
    // 256 sectors (128 KiB), $MFT starts at LCN 4 (offset 4096). Let $MFT span 32 records (32 KiB = 32 clusters: LCN 4..36).
    let mut ntfs = SyntheticNtfsBuilder::new(256, 4);
    // 2026-12-30T00:00:00Z -> Unix 1,798,588,800 -> FILETIME = (1,798,588,800 + 11,644,473,600) * 10,000,000
    let ft_2026: u64 = (1_798_588_800u64 + 11_644_473_600u64) * 10_000_000u64;

    // Record 0: `$MFT` self-describing non-resident runlist (`0x11, 32, 4, 0x00` -> 32 clusters at LCN 4)
    ntfs.stamp_mft_record(
        0,
        0x0001,
        0x0101,
        &[
            SyntheticNtfsBuilder::build_resident_attr(
                0x30,
                &SyntheticNtfsBuilder::build_file_name_payload(5, 3, "$MFT"),
            ),
            SyntheticNtfsBuilder::build_non_resident_data_attr(32 * 1024, 32, &[0x11, 32, 4, 0x00]),
        ],
    );

    // Record 5: Root Directory `.`
    ntfs.stamp_mft_record(
        5,
        0x0003, // IN_USE | IS_DIRECTORY
        0x0102,
        &[SyntheticNtfsBuilder::build_resident_attr(
            0x30,
            &SyntheticNtfsBuilder::build_file_name_payload(5, 3, "."),
        )],
    );

    // Record 24: Subdirectory `/Documents` (parent = 5)
    ntfs.stamp_mft_record(
        24,
        0x0003, // IN_USE | IS_DIRECTORY
        0x0103,
        &[SyntheticNtfsBuilder::build_resident_attr(
            0x30,
            &SyntheticNtfsBuilder::build_file_name_payload(5, 1, "Documents"),
        )],
    );

    // Record 25: Active Resident `$DATA` file (`550` bytes!) inside `/Documents/Resident_Fixup_Test.txt`
    // Because 550 bytes placed after `$SI` + `$FN` spans bytes ~260..810 of the 1024B MFT record,
    // it STRADDLES byte `510..512` (the Sector 0 Fixup USN word `0xBEEF`!).
    // If Fixup Array restoration were missing or bypassed, bytes at `510..512` would equal `0xEF, 0xBE` instead of original payload!
    let resident_gt = deterministic_bytes(77, 550);
    ntfs.stamp_mft_record(
        25,
        0x0001, // IN_USE
        0xBEEF, // Distinct USN overwriting raw disk offset +510..512!
        &[
            SyntheticNtfsBuilder::build_resident_attr(
                0x10,
                &SyntheticNtfsBuilder::build_std_info_payload(ft_2026),
            ),
            // Include BOTH a DOS 8.3 name and a Win32 name to verify Win32 namespace preference!
            SyntheticNtfsBuilder::build_resident_attr(
                0x30,
                &SyntheticNtfsBuilder::build_file_name_payload(24, 2, "RESIDE~1.TXT"),
            ),
            SyntheticNtfsBuilder::build_resident_attr(
                0x30,
                &SyntheticNtfsBuilder::build_file_name_payload(24, 1, "Resident_Fixup_Test.txt"),
            ),
            SyntheticNtfsBuilder::build_resident_attr(0x80, &resident_gt),
        ],
    );

    // Verify directly that on raw disk BEFORE fixup, byte +510..512 of Record 25 indeed holds USN `0xBEEF`!
    let rec25_disk_off = ntfs.mft_record_offset(25);
    assert_eq!(
        u16::from_le_bytes([
            ntfs.data[rec25_disk_off + 510],
            ntfs.data[rec25_disk_off + 511]
        ]),
        0xBEEF
    );

    // Also test corrupt USN detection on a standalone copy
    let mut bad_fixup_copy = ntfs.data[rec25_disk_off..rec25_disk_off + 1024].to_vec();
    bad_fixup_copy[510] ^= 0xFF;
    assert!(apply_mft_fixup_in_place(&mut bad_fixup_copy).is_err());

    // Record 26: Deleted Non-Resident Fragmented file (`flags = 0x0000` -> Deleted!)
    // Fragment 1: 2 clusters at LCN 50 (2048 bytes)
    // Fragment 2: 1 cluster at LCN 44 (negative signed delta `-6` = `0xFA` in 1-byte two's complement!! Total 2500 bytes)
    let nonres_deleted_gt = deterministic_bytes(88, 2500);
    ntfs.write_clusters(50, &nonres_deleted_gt[0..2048]);
    ntfs.write_clusters(44, &nonres_deleted_gt[2048..2500]);
    let frag_runlist = [
        0x11, 2, 50, // len=2 (1B), lcn_delta=+50 (1B) -> LCN 50
        0x11, 1, 0xFAu8, // len=1 (1B), lcn_delta=-6 (1B signed!) -> LCN 44
        0x00,
    ];
    ntfs.stamp_mft_record(
        26,
        0x0000, // DELETED (`IN_USE == 0`)!
        0x0201,
        &[
            SyntheticNtfsBuilder::build_resident_attr(
                0x10,
                &SyntheticNtfsBuilder::build_std_info_payload(ft_2026),
            ),
            SyntheticNtfsBuilder::build_resident_attr(
                0x30,
                &SyntheticNtfsBuilder::build_file_name_payload(
                    24,
                    1,
                    "Deleted_Fragmented_Report.pdf",
                ),
            ),
            SyntheticNtfsBuilder::build_non_resident_data_attr(
                nonres_deleted_gt.len() as u64,
                3,
                &frag_runlist,
            ),
        ],
    );

    // Record 27: Active Non-Resident file (`2048` bytes at LCN 60..62) with 1 Mapfile BadSector (`512`B)!
    let badsec_orig = deterministic_bytes(99, 2048);
    ntfs.write_clusters(60, &badsec_orig);
    ntfs.stamp_mft_record(
        27,
        0x0001,
        0x0202,
        &[
            SyntheticNtfsBuilder::build_resident_attr(
                0x30,
                &SyntheticNtfsBuilder::build_file_name_payload(5, 1, "Degraded_NTFS.dat"),
            ),
            SyntheticNtfsBuilder::build_non_resident_data_attr(2048, 2, &[0x11, 2, 60, 0x00]),
        ],
    );

    let mut mf = Mapfile::new("ntfs-synth", ntfs.data.len() as u64, 512)?;
    mf.update_range(0, ntfs.data.len() as u64, SectorState::Readable)?;
    let bad_phys = 60 * 1024 + 512;
    ntfs.data[bad_phys..bad_phys + 512].fill(0x00);
    mf.update_range(bad_phys as u64, 512, SectorState::BadSector)?;

    let mf_arc = Arc::new(mf);
    let dev = MemoryBlockDevice::new("ntfs-synth", 512, ntfs.data)?;

    let detected = detect_adapter(&dev)?.ok_or("expected NTFS adapter")?;
    assert_eq!(detected.name(), "NTFS");

    let adapter = NtfsAdapter::with_mapfile(Arc::clone(&mf_arc), 0);
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 3);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, Some(mf_arc.as_ref()), 0);
    let out_dir = tmp.path().join("ntfs_out");

    // (1) Resident file straddling MFT Sector-0 Fixup boundary matches ground-truth SHA-256 100%!
    let r_res = reader.recover_entry_to_dir(
        "ART-NTFS-01",
        &entries[0],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r_res.original_path, "/Documents/Resident_Fixup_Test.txt");
    assert_eq!(r_res.discovery_method, "NTFS_MFT_Active");
    assert_eq!(r_res.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r_res.sha256_recovered, Some(sha256_hex(&resident_gt)));
    let created_ts = r_res.timestamps_utc.get("created").ok_or("no created ts")?;
    assert_eq!(created_ts.qualification, TimestampQualification::Utc);
    assert_eq!(created_ts.value, "2026-12-30T00:00:00Z");
    assert_eq!(
        fs::read(r_res.recovered_local_path.as_deref().ok_or("no path")?)?,
        resident_gt
    );

    // (2) Deleted Non-Resident Fragmented file (with negative signed LCN delta!) matches ground-truth SHA-256 100%!
    let r_del = reader.recover_entry_to_dir(
        "ART-NTFS-02",
        &entries[1],
        &out_dir,
        StructuralCheckState::Passed,
    )?;
    assert_eq!(
        r_del.original_path,
        "/Documents/Deleted_Fragmented_Report.pdf"
    );
    assert_eq!(r_del.discovery_method, "NTFS_MFT_Deleted");
    assert_eq!(r_del.status, RecoveryStatus::VerifiedFull);
    assert_eq!(r_del.sha256_recovered, Some(sha256_hex(&nonres_deleted_gt)));

    // (3) Bad-sectored Non-Resident file -> PartialBadSector (7500 bps)
    let mut expected_bad = badsec_orig;
    expected_bad[512..1024].fill(0x00);
    let r_bad = reader.recover_entry_to_dir(
        "ART-NTFS-03",
        &entries[2],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert!(matches!(
        r_bad.status,
        RecoveryStatus::PartialBadSector {
            readable_bytes: 1536,
            total_bytes: 2048,
            ..
        }
    ));
    assert_eq!(r_bad.coverage_bps, 7500);
    assert_eq!(r_bad.sha256_recovered, Some(sha256_hex(&expected_bad)));

    Ok(())
}

#[test]
fn ext4_recovers_extent_tree_direct_indirect_and_deleted_inodes_with_exact_sha256() -> TestResult {
    let tmp = TempDir::new()?;
    // 128 blocks * 1024B = 128 KiB synthetic 64-bit ext4 volume
    let mut ext4 = SyntheticExt4Builder::new(128);
    let ts_2026: u32 = 1_798_588_800; // 2026-12-30T00:00:00Z
    let ts_del: u32 = 1_798_588_900;

    // Inode 12: Subdirectory `/var_logs` (block 26)
    let sub_dir_blk = SyntheticExt4Builder::write_dir_entries(
        &[
            (12, 2, "."),
            (2, 2, ".."),
            (13, 1, "syslog_extent.log"),
            (14, 1, "legacy_indirect.dat"),
        ],
        1024,
    );
    ext4.write_block(26, &sub_dir_blk);
    ext4.stamp_inode(
        12,
        0x41ED, // S_IFDIR | 0755
        2,
        1024,
        ts_2026,
        0,
        true,
        &SyntheticExt4Builder::build_inline_extent_tree(&[(0, 1, 26)]),
    );

    // Root Directory (Inode 2, block 25) linking `/var_logs` (12)
    let root_dir_blk = SyntheticExt4Builder::write_dir_entries(
        &[(2, 2, "."), (2, 2, ".."), (12, 2, "var_logs")],
        1024,
    );
    ext4.write_block(25, &root_dir_blk);
    ext4.stamp_inode(
        2,
        0x41ED,
        3,
        1024,
        ts_2026,
        0,
        true,
        &SyntheticExt4Builder::build_inline_extent_tree(&[(0, 1, 25)]),
    );

    // Inode 13: Active Extent-Tree file (`/var_logs/syslog_extent.log`, 1800 bytes across blocks 30..=31)
    let extent_file_gt = deterministic_bytes(13, 1800);
    ext4.write_block(30, &extent_file_gt[0..1024]);
    ext4.write_block(31, &extent_file_gt[1024..1800]);
    ext4.stamp_inode(
        13,
        0x81A4, // S_IFREG | 0644
        1,
        extent_file_gt.len() as u64,
        ts_2026,
        0,
        true,
        &SyntheticExt4Builder::build_inline_extent_tree(&[(0, 2, 30)]),
    );

    // Inode 14: Active Direct + Single-Indirect file (`/var_logs/legacy_indirect.dat`, 13 blocks = 12,800 bytes!)
    // Uses 12 Direct blocks (40..52) + Single Indirect block 52 pointing to data block 53!
    let indirect_file_gt = deterministic_bytes(14, 12_800);
    let mut direct_ptrs = [0u32; 12];
    for i in 0..12 {
        let blk = 40 + i;
        direct_ptrs[i] = blk as u32;
        ext4.write_block(blk, &indirect_file_gt[i * 1024..(i + 1) * 1024]);
    }
    let mut single_ind_table = [0u8; 1024];
    single_ind_table[0..4].copy_from_slice(&53u32.to_le_bytes());
    ext4.write_block(52, &single_ind_table);
    ext4.write_block(53, &indirect_file_gt[12 * 1024..12_800]);
    ext4.stamp_inode(
        14,
        0x81A4,
        1,
        indirect_file_gt.len() as u64,
        ts_2026,
        0,
        false, // Direct + Indirect mode!
        &SyntheticExt4Builder::build_direct_indirect_iblock(&direct_ptrs, 52),
    );

    // Inode 15: Deleted Inode (`dtime != 0`, `links_count == 0`) with RESIDUAL intact extent (block 60, 900 bytes)!
    let deleted_residual_gt = deterministic_bytes(15, 900);
    ext4.write_block(60, &deleted_residual_gt);
    ext4.stamp_inode(
        15,
        0x81A4,
        0, // links_count == 0!
        deleted_residual_gt.len() as u64,
        ts_2026,
        ts_del, // dtime != 0!
        true,
        &SyntheticExt4Builder::build_inline_extent_tree(&[(0, 1, 60)]),
    );

    // Inode 16: Deleted Inode (`dtime != 0`, `links_count == 0`) whose extents & size were WIPED on unlink
    // -> Must be reported as `Failed` with explicit carving recommendation in `notes`!
    ext4.stamp_inode(
        16,
        0x81A4,
        0, // links_count == 0
        0, // i_size wiped to 0
        ts_2026,
        ts_del, // dtime != 0
        true,
        &SyntheticExt4Builder::build_inline_extent_tree(&[]), // eh_entries == 0!
    );

    let dev = MemoryBlockDevice::new("ext4-synth", 512, ext4.data)?;
    let detected = detect_adapter(&dev)?.ok_or("expected ext4 adapter")?;
    assert_eq!(detected.name(), "ext4");

    let adapter = Ext4Adapter::new();
    let entries = adapter.scan_entries(&dev)?;
    assert_eq!(entries.len(), 4);

    let reader = MapfileRecoveryReader::new(&dev, &adapter, None, 0);
    let out_dir = tmp.path().join("ext4_out");

    // (1) Active Extent-Tree file
    let r_ext = reader.recover_entry_to_dir(
        "ART-EXT4-01",
        &entries[0],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r_ext.original_path, "/var_logs/syslog_extent.log");
    assert_eq!(r_ext.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r_ext.sha256_recovered, Some(sha256_hex(&extent_file_gt)));

    // (2) Active Direct + Single-Indirect file
    let r_ind = reader.recover_entry_to_dir(
        "ART-EXT4-02",
        &entries[1],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r_ind.original_path, "/var_logs/legacy_indirect.dat");
    assert_eq!(r_ind.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r_ind.sha256_recovered, Some(sha256_hex(&indirect_file_gt)));

    // (3) Deleted Inode #15 with residual extent -> recovered cleanly with `deleted` UTC timestamp!
    let r_del_ok = reader.recover_entry_to_dir(
        "ART-EXT4-03",
        &entries[2],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r_del_ok.discovery_method, "ext4_Deleted");
    assert_eq!(r_del_ok.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(
        r_del_ok.sha256_recovered,
        Some(sha256_hex(&deleted_residual_gt))
    );
    assert!(r_del_ok.timestamps_utc.contains_key("deleted"));

    // (4) Deleted Inode #16 with wiped extents -> `RecoveryStatus::Failed` + carving recommendation note!
    let r_del_wiped = reader.recover_entry_to_dir(
        "ART-EXT4-04",
        &entries[3],
        &out_dir,
        StructuralCheckState::Unverified,
    )?;
    assert_eq!(r_del_wiped.discovery_method, "ext4_Deleted");
    assert!(matches!(r_del_wiped.status, RecoveryStatus::Failed { .. }));
    assert_eq!(
        r_del_wiped.error_code.as_deref(),
        Some("EXT4_DELETED_EXTENTS_WIPED")
    );
    assert!(r_del_wiped
        .notes
        .as_deref()
        .unwrap_or("")
        .contains("carving recommended"));

    Ok(())
}

#[test]
fn ext2_zeroed_inode_directory_slack_restores_original_filename() -> TestResult {
    let mut ext2 = SyntheticExt4Builder::new(128);
    let ts_2026 = 1_798_588_800u32;
    let ts_del = 1_798_588_900u32;

    // Build root directory block mimicking Linux ext2 unlink:
    // `.` (ino 2), `..` (ino 2), `Algol.txt` (ino 12, rec_len widened over deleted `Bellatrix.txt` whose inode was zeroed to 0!),
    // followed by `Canopus.txt` (ino 14).
    let mut root_blk = vec![0u8; 1024];
    // 0..12: `.`
    root_blk[0..4].copy_from_slice(&2u32.to_le_bytes());
    root_blk[4..6].copy_from_slice(&12u16.to_le_bytes());
    root_blk[6] = 1;
    root_blk[7] = 2;
    root_blk[8] = b'.';
    // 12..24: `..`
    root_blk[12..16].copy_from_slice(&2u32.to_le_bytes());
    root_blk[16..18].copy_from_slice(&12u16.to_le_bytes());
    root_blk[18] = 2;
    root_blk[19] = 2;
    root_blk[20..22].copy_from_slice(b"..");
    // 24..68: `Algol.txt` (ino 12, actual_used = 20, widened rec_len = 44 covering deleted slack at 44..68!)
    root_blk[24..28].copy_from_slice(&12u32.to_le_bytes());
    root_blk[28..30].copy_from_slice(&44u16.to_le_bytes());
    root_blk[30] = 9;
    root_blk[31] = 1;
    root_blk[32..41].copy_from_slice(b"Algol.txt");
    // 44..68: Deleted slack entry `Bellatrix.txt` with `s_ino == 0`, `rec_len = 24`, `name_len = 13`, `file_type = 1`
    root_blk[44..48].copy_from_slice(&0u32.to_le_bytes());
    root_blk[48..50].copy_from_slice(&24u16.to_le_bytes());
    root_blk[50] = 13;
    root_blk[51] = 1;
    root_blk[52..65].copy_from_slice(b"Bellatrix.txt");
    // 68..1024: `Canopus.txt` (ino 14)
    root_blk[68..72].copy_from_slice(&14u32.to_le_bytes());
    root_blk[72..74].copy_from_slice(&(1024u16 - 68).to_le_bytes());
    root_blk[74] = 11;
    root_blk[75] = 1;
    root_blk[76..87].copy_from_slice(b"Canopus.txt");

    ext2.write_block(20, &root_blk);
    let mut root_ptrs = [0u32; 12];
    root_ptrs[0] = 20;
    ext2.stamp_inode(
        2,
        0x41ED,
        2,
        1024,
        ts_2026,
        0,
        false,
        &SyntheticExt4Builder::build_direct_indirect_iblock(&root_ptrs, 0),
    );

    // Active inode 12 (`Algol.txt`) & active inode 14 (`Canopus.txt`)
    let mut p12 = [0u32; 12];
    p12[0] = 21;
    ext2.write_block(21, b"ALGOL_CONTENT");
    ext2.stamp_inode(
        12,
        0x81A4,
        1,
        13,
        ts_2026,
        0,
        false,
        &SyntheticExt4Builder::build_direct_indirect_iblock(&p12, 0),
    );

    let mut p14 = [0u32; 12];
    p14[0] = 23;
    ext2.write_block(23, b"CANOPUS_CONTENT");
    ext2.stamp_inode(
        14,
        0x81A4,
        1,
        15,
        ts_2026,
        0,
        false,
        &SyntheticExt4Builder::build_direct_indirect_iblock(&p14, 0),
    );

    // Orphan deleted inode 13 (`dtime != 0, links = 0`) bracketed between 12 and 14 -> MUST restore as `Bellatrix.txt`!
    let mut p13 = [0u32; 12];
    p13[0] = 22;
    ext2.write_block(22, b"BELLATRIX_DELETED_PAYLOAD");
    ext2.stamp_inode(
        13,
        0x81A4,
        0,
        25,
        ts_2026,
        ts_del,
        false,
        &SyntheticExt4Builder::build_direct_indirect_iblock(&p13, 0),
    );

    let dev = MemoryBlockDevice::new("ext2-slack-test", 512, ext2.data)?;
    let adapter = Ext4Adapter::new();
    let entries = adapter.scan_entries(&dev)?;

    let del = entries
        .iter()
        .find(|e| e.is_deleted)
        .ok_or("expected deleted ext2 inode #13")?;
    assert_eq!(del.file_name, "Bellatrix.txt");
    assert_eq!(del.original_path, "/Bellatrix.txt");
    assert!(del
        .extra_attributes
        .get("forensic_notes")
        .is_some_and(|n| n.contains("EXT2_SLACK_NAME_CORRELATED")));

    Ok(())
}
