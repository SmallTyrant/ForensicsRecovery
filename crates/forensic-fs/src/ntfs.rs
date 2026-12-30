use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;

use forensic_core::{
    BlockDevice, CoreResult, FileReadOutcome, FileSystemAdapter, ForensicError, PhysicalExtent,
    ReadStatus, ScannedEntry, TimestampEntry,
};
use forensic_io::Mapfile;

use crate::common::{
    decode_ntfs_filetime_utc, push_coalesced_extent, stream_entry_with_mapfile, ATTR_ERROR_CODE,
    ATTR_FORENSIC_NOTES, ATTR_RESIDENT_RESTORED_HEX, ATTR_UNRECOVERABLE_RUN,
};

/// NTFS Fixup Array (Update Sequence Array) sector stride in bytes.
pub const NTFS_FIXUP_SECTOR_STRIDE: usize = 512;
const NTFS_ROOT_DIR_RECORD_NUM: u64 = 5;
const NTFS_FIRST_USER_RECORD_NUM: u64 = 16;
const MAX_MFT_RECORDS_SCAN: u64 = 2_000_000;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

const MFT_FLAG_IN_USE: u16 = 0x0001;
const MFT_FLAG_IS_DIRECTORY: u16 = 0x0002;

#[derive(Debug, Clone)]
struct NtfsBootLayout {
    cluster_size_bytes: u64,
    volume_size_bytes: u64,
    mft_start_offset_bytes: u64,
    mft_record_size_bytes: usize,
}

impl NtfsBootLayout {
    fn parse(vbr: &[u8; 512], device_size: u64) -> Option<Self> {
        if &vbr[3..11] != b"NTFS    " || vbr[510..512] != [0x55, 0xAA] {
            return None;
        }
        let bps = u16::from_le_bytes([vbr[11], vbr[12]]);
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        if !vbr[14..21].iter().all(|&b| b == 0)
            || !vbr[22..24].iter().all(|&b| b == 0)
            || !vbr[32..36].iter().all(|&b| b == 0)
        {
            return None;
        }

        let raw_spc = vbr[13];
        let cluster_size_bytes = if raw_spc != 0 && raw_spc <= 128 && raw_spc.is_power_of_two() {
            u64::from(bps) * u64::from(raw_spc)
        } else {
            let signed = raw_spc as i8;
            if !(-21..=-1).contains(&signed) {
                return None;
            }
            let cb = 1u64.checked_shl((-signed) as u32)?;
            if cb < u64::from(bps) || cb > 2 * 1024 * 1024 {
                return None;
            }
            cb
        };

        let total_sectors = u64::from_le_bytes([
            vbr[40], vbr[41], vbr[42], vbr[43], vbr[44], vbr[45], vbr[46], vbr[47],
        ]);
        let mft_lcn = u64::from_le_bytes([
            vbr[48], vbr[49], vbr[50], vbr[51], vbr[52], vbr[53], vbr[54], vbr[55],
        ]);
        if total_sectors < 8 || mft_lcn == 0 {
            return None;
        }

        let declared_fs_bytes = total_sectors.checked_mul(u64::from(bps))?;
        if declared_fs_bytes > device_size {
            return None;
        }
        let volume_size_bytes = device_size.min(declared_fs_bytes.saturating_add(u64::from(bps)));

        let rec_spec = vbr[64] as i8;
        let mft_record_size_u64 = if rec_spec > 0 {
            let mult = rec_spec as u64;
            if !mult.is_power_of_two() || mult > 64 {
                return None;
            }
            cluster_size_bytes.checked_mul(mult)?
        } else {
            if !(-15..=-9).contains(&rec_spec) {
                return None;
            }
            1u64.checked_shl((-rec_spec) as u32)?
        };

        if !(512..=65_536).contains(&mft_record_size_u64)
            || !mft_record_size_u64.is_multiple_of(NTFS_FIXUP_SECTOR_STRIDE as u64)
        {
            return None;
        }

        let mft_start_offset_bytes = mft_lcn.checked_mul(cluster_size_bytes)?;
        if mft_start_offset_bytes.saturating_add(mft_record_size_u64) > volume_size_bytes {
            return None;
        }

        Some(Self {
            cluster_size_bytes,
            volume_size_bytes,
            mft_start_offset_bytes,
            mft_record_size_bytes: mft_record_size_u64 as usize,
        })
    }
}

/// Validates an MFT `FILE` record header and restores all sector-end 2-byte words using the
/// NTFS **Update Sequence Array (Fixup Array)**.
pub fn apply_mft_fixup_in_place(record: &mut [u8]) -> Result<(), String> {
    if record.len() < NTFS_FIXUP_SECTOR_STRIDE
        || !record.len().is_multiple_of(NTFS_FIXUP_SECTOR_STRIDE)
    {
        return Err(format!("invalid MFT record buffer size {}", record.len()));
    }
    if &record[0..4] != b"FILE" {
        return Err(String::from("MFT record does not start with 'FILE' magic"));
    }

    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize;
    let num_sectors = record.len() / NTFS_FIXUP_SECTOR_STRIDE;

    if usa_count != num_sectors + 1 {
        return Err(format!(
            "invalid USA count {usa_count} for {num_sectors}-sector MFT record"
        ));
    }
    let usa_end = usa_offset.saturating_add(usa_count.saturating_mul(2));
    if usa_offset < 42 || usa_end > record.len() {
        return Err(format!(
            "USA table [{usa_offset}..{usa_end}) out of MFT record bounds"
        ));
    }

    let usn = [record[usa_offset], record[usa_offset + 1]];

    for sec_idx in 0..num_sectors {
        let tail_off = (sec_idx + 1) * NTFS_FIXUP_SECTOR_STRIDE - 2;
        let on_disk_tag = [record[tail_off], record[tail_off + 1]];
        if on_disk_tag != usn {
            return Err(format!(
                "MFT Fixup USN mismatch at sector {sec_idx} tail (expected {:02X}{:02X}, found {:02X}{:02X})",
                usn[0], usn[1], on_disk_tag[0], on_disk_tag[1]
            ));
        }
        let saved_off = usa_offset + (1 + sec_idx) * 2;
        let restored_word = [record[saved_off], record[saved_off + 1]];
        record[tail_off..tail_off + 2].copy_from_slice(&restored_word);
    }

    Ok(())
}

/// Decodes NTFS Non-Resident Data Runs (variable-length cluster count + signed two's-complement delta LCN).
pub fn decode_ntfs_data_runs(
    runlist: &[u8],
    cluster_size_bytes: u64,
    volume_size_bytes: u64,
) -> (Vec<PhysicalExtent>, Vec<String>) {
    let mut extents = Vec::new();
    let mut notes = Vec::new();
    let mut cursor = 0usize;
    let mut prev_lcn: i64 = 0;

    while cursor < runlist.len() {
        let header = runlist[cursor];
        cursor += 1;
        if header == 0x00 {
            break;
        }

        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;

        if len_size == 0 || len_size > 8 || off_size > 8 {
            notes.push(format!(
                "NTFS_RUNLIST_INVALID_HEADER: invalid run header byte 0x{header:02X}"
            ));
            break;
        }
        if cursor.saturating_add(len_size).saturating_add(off_size) > runlist.len() {
            notes.push(String::from(
                "NTFS_RUNLIST_TRUNCATED: run descriptor truncated",
            ));
            break;
        }

        let mut cluster_count = 0u64;
        for i in 0..len_size {
            cluster_count |= u64::from(runlist[cursor + i]) << (i * 8);
        }
        cursor += len_size;

        if cluster_count == 0 {
            notes.push(String::from(
                "NTFS_RUNLIST_ZERO_LENGTH: zero-cluster data run",
            ));
            break;
        }

        if off_size == 0 {
            // Sparse data run (unallocated virtual zero clusters)
            notes.push(format!(
                "NTFS_SPARSE_DATA_RUN: skipped {cluster_count} sparse virtual cluster(s)"
            ));
            continue;
        }

        // Signed two's-complement little-endian LCN delta
        let mut raw_delta = 0u64;
        for i in 0..off_size {
            raw_delta |= u64::from(runlist[cursor + i]) << (i * 8);
        }
        let sign_bit = 1u64 << (off_size * 8 - 1);
        let signed_delta: i64 = if off_size < 8 && (raw_delta & sign_bit) != 0 {
            let sign_ext_mask = !((1u64 << (off_size * 8)) - 1);
            (raw_delta | sign_ext_mask) as i64
        } else {
            raw_delta as i64
        };
        cursor += off_size;

        let Some(curr_lcn) = prev_lcn.checked_add(signed_delta) else {
            notes.push(String::from("NTFS_RUNLIST_LCN_OVERFLOW"));
            break;
        };
        if curr_lcn < 0 {
            notes.push(format!(
                "NTFS_RUNLIST_NEGATIVE_LCN: computed negative LCN {curr_lcn}"
            ));
            break;
        }
        prev_lcn = curr_lcn;

        let phys_off = (curr_lcn as u64).saturating_mul(cluster_size_bytes);
        let byte_len = cluster_count.saturating_mul(cluster_size_bytes);
        if phys_off.saturating_add(byte_len) > volume_size_bytes {
            notes.push(format!(
                "NTFS_RUNLIST_OUT_OF_BOUNDS: extent [{phys_off}..{}) exceeds volume size {volume_size_bytes}",
                phys_off.saturating_add(byte_len)
            ));
            break;
        }

        push_coalesced_extent(&mut extents, phys_off, byte_len);
    }

    (extents, notes)
}

#[derive(Debug, Clone)]
struct ParsedFileNameAttr {
    parent_record_num: u64,
    namespace: u8,
    name: String,
}

#[derive(Debug, Clone)]
enum ParsedDataPayload {
    Resident {
        phys_offset: u64,
        restored_bytes: Vec<u8>,
    },
    NonResident {
        real_size: u64,
        extents: Vec<PhysicalExtent>,
        notes: Vec<String>,
    },
}

#[derive(Debug, Clone)]
struct ParsedMftRecord {
    record_num: u64,
    in_use: bool,
    is_directory: bool,
    parent_record_num: Option<u64>,
    file_name: Option<String>,
    timestamps_utc: BTreeMap<String, TimestampEntry>,
    data: Option<ParsedDataPayload>,
}

fn namespace_rank(ns: u8) -> u8 {
    match ns {
        1 => 4, // Win32
        3 => 3, // Win32 & DOS
        0 => 2, // POSIX
        2 => 1, // DOS 8.3 fallback
        _ => 0,
    }
}

fn parse_single_mft_record(
    record_num: u64,
    record_phys_offset: u64,
    raw_record: &[u8],
    layout: &NtfsBootLayout,
) -> Option<ParsedMftRecord> {
    if &raw_record[0..4] != b"FILE" {
        return None;
    }

    let mut buf = raw_record.to_vec();
    if apply_mft_fixup_in_place(&mut buf).is_err() {
        return None;
    }

    let first_attr_off = u16::from_le_bytes([buf[20], buf[21]]) as usize;
    let flags = u16::from_le_bytes([buf[22], buf[23]]);
    let bytes_in_use =
        (u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize).min(buf.len());

    if first_attr_off >= bytes_in_use || first_attr_off < 42 {
        return None;
    }

    let in_use = (flags & MFT_FLAG_IN_USE) != 0;
    let is_directory = (flags & MFT_FLAG_IS_DIRECTORY) != 0;

    let mut timestamps_utc = BTreeMap::new();
    let mut best_fn: Option<ParsedFileNameAttr> = None;
    let mut data_attr: Option<ParsedDataPayload> = None;

    let mut off = first_attr_off;
    while off + 8 <= bytes_in_use {
        let attr_type = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len =
            u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]) as usize;
        if attr_len < 24 || off + attr_len > bytes_in_use {
            break;
        }

        let attr = &buf[off..off + attr_len];
        let non_resident = attr[8];
        let attr_name_len = attr[9];

        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 => {
                let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                if val_off + val_len <= attr.len() && val_len >= 32 {
                    let si = &attr[val_off..val_off + val_len];
                    let c_ft = u64::from_le_bytes([
                        si[0], si[1], si[2], si[3], si[4], si[5], si[6], si[7],
                    ]);
                    let m_ft = u64::from_le_bytes([
                        si[8], si[9], si[10], si[11], si[12], si[13], si[14], si[15],
                    ]);
                    let mft_ft = u64::from_le_bytes([
                        si[16], si[17], si[18], si[19], si[20], si[21], si[22], si[23],
                    ]);
                    let a_ft = u64::from_le_bytes([
                        si[24], si[25], si[26], si[27], si[28], si[29], si[30], si[31],
                    ]);

                    if let Some(ts) = decode_ntfs_filetime_utc(c_ft) {
                        timestamps_utc.insert(String::from("created"), ts);
                    }
                    if let Some(ts) = decode_ntfs_filetime_utc(m_ft) {
                        timestamps_utc.insert(String::from("modified"), ts);
                    }
                    if let Some(ts) = decode_ntfs_filetime_utc(mft_ft) {
                        timestamps_utc.insert(String::from("mft_modified"), ts);
                    }
                    if let Some(ts) = decode_ntfs_filetime_utc(a_ft) {
                        timestamps_utc.insert(String::from("accessed"), ts);
                    }
                }
            }
            ATTR_FILE_NAME if non_resident == 0 => {
                let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                if val_off + val_len <= attr.len() && val_len >= 66 {
                    let fna = &attr[val_off..val_off + val_len];
                    let parent_ref = u64::from_le_bytes([
                        fna[0], fna[1], fna[2], fna[3], fna[4], fna[5], fna[6], fna[7],
                    ]);
                    let parent_record_num = parent_ref & 0x0000_FFFF_FFFF_FFFF;
                    let char_count = fna[64] as usize;
                    let namespace = fna[65];
                    let name_bytes_end = 66 + char_count * 2;
                    if name_bytes_end <= fna.len() {
                        let mut units = Vec::with_capacity(char_count);
                        for pair in fna[66..name_bytes_end].as_chunks::<2>().0 {
                            units.push(u16::from_le_bytes(*pair));
                        }
                        let decoded = String::from_utf16_lossy(&units);
                        if !decoded.is_empty() {
                            let replace = match &best_fn {
                                None => true,
                                Some(prev) => {
                                    namespace_rank(namespace) >= namespace_rank(prev.namespace)
                                }
                            };
                            if replace {
                                best_fn = Some(ParsedFileNameAttr {
                                    parent_record_num,
                                    namespace,
                                    name: decoded,
                                });
                            }
                        }
                    }
                }
            }
            // Default unnamed `$DATA` stream (`attr_name_len == 0`)
            ATTR_DATA if attr_name_len == 0 && data_attr.is_none() => {
                if non_resident == 0 {
                    let val_len =
                        u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                    let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                    if val_off + val_len <= attr.len() {
                        let phys_offset = record_phys_offset
                            .saturating_add(off as u64)
                            .saturating_add(val_off as u64);
                        data_attr = Some(ParsedDataPayload::Resident {
                            phys_offset,
                            restored_bytes: attr[val_off..val_off + val_len].to_vec(),
                        });
                    }
                } else if attr.len() >= 64 {
                    let runlist_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    let real_size = u64::from_le_bytes([
                        attr[48], attr[49], attr[50], attr[51], attr[52], attr[53], attr[54],
                        attr[55],
                    ]);
                    if runlist_off < attr.len() {
                        let (extents, notes) = decode_ntfs_data_runs(
                            &attr[runlist_off..],
                            layout.cluster_size_bytes,
                            layout.volume_size_bytes,
                        );
                        data_attr = Some(ParsedDataPayload::NonResident {
                            real_size,
                            extents,
                            notes,
                        });
                    }
                }
            }
            _ => {}
        }

        off += attr_len;
    }

    Some(ParsedMftRecord {
        record_num,
        in_use,
        is_directory,
        parent_record_num: best_fn.as_ref().map(|f| f.parent_record_num),
        file_name: best_fn.map(|f| f.name),
        timestamps_utc,
        data: data_attr,
    })
}

/// Pure-Rust read-only NTFS (`$MFT`) [`FileSystemAdapter`].
#[derive(Default)]
pub struct NtfsAdapter {
    mapfile: Option<(Arc<Mapfile>, u64)>,
}

impl NtfsAdapter {
    pub const fn new() -> Self {
        Self { mapfile: None }
    }

    /// Creates an [`NtfsAdapter`] bound to a [`Mapfile`] (and partition physical `base_offset`)
    /// so `read_file` automatically consults `Mapfile::query_bad_ranges()` first.
    pub fn with_mapfile(mapfile: Arc<Mapfile>, partition_base_offset: u64) -> Self {
        Self {
            mapfile: Some((mapfile, partition_base_offset)),
        }
    }

    fn read_boot_layout(device: &dyn BlockDevice) -> CoreResult<Option<NtfsBootLayout>> {
        let mut s0 = [0u8; 512];
        match device.read_at(0, &mut s0)? {
            ReadStatus::Full => Ok(NtfsBootLayout::parse(&s0, device.size_bytes())),
            _ => Ok(None),
        }
    }

    fn read_record_bytes_clean(
        device: &dyn BlockDevice,
        phys_offset: u64,
        dst: &mut [u8],
    ) -> CoreResult<bool> {
        match device.read_at(phys_offset, dst)? {
            ReadStatus::Full => Ok(true),
            ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            } => {
                let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                Ok(readable_bytes.saturating_add(bad_sum) == dst.len())
            }
            _ => Ok(false),
        }
    }

    fn reconstruct_full_path(
        parent_num: Option<u64>,
        file_name: &str,
        dir_table: &BTreeMap<u64, (String, Option<u64>)>,
    ) -> String {
        let mut components = vec![String::from(file_name)];
        let mut visited = BTreeSet::new();
        let mut cur_opt = parent_num;

        while let Some(cur) = cur_opt {
            if cur == NTFS_ROOT_DIR_RECORD_NUM || !visited.insert(cur) {
                break;
            }
            match dir_table.get(&cur) {
                Some((dir_name, next_parent)) => {
                    if dir_name != "." && !dir_name.is_empty() {
                        components.push(dir_name.clone());
                    }
                    cur_opt = *next_parent;
                }
                None => {
                    components.push(format!("[OrphanDir#{cur}]"));
                    break;
                }
            }
        }

        components.reverse();
        format!("/{}", components.join("/"))
    }
}

impl FileSystemAdapter for NtfsAdapter {
    fn name(&self) -> &'static str {
        "NTFS"
    }

    fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool> {
        Ok(Self::read_boot_layout(device)?.is_some())
    }

    fn scan_entries(&self, device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>> {
        let layout = Self::read_boot_layout(device)?.ok_or_else(|| {
            ForensicError::UnsupportedFileSystem {
                reason: String::from("device does not contain a valid NTFS VBR"),
            }
        })?;

        // Step 1: Parse MFT Record 0 (`$MFT`) to obtain the full `$MFT` table physical extents!
        let mut rec0_buf = vec![0u8; layout.mft_record_size_bytes];
        if !Self::read_record_bytes_clean(device, layout.mft_start_offset_bytes, &mut rec0_buf)? {
            return Err(ForensicError::CorruptedMetadata {
                reason: String::from("unable to read NTFS $MFT Record 0"),
            });
        }

        let mft_extents =
            match parse_single_mft_record(0, layout.mft_start_offset_bytes, &rec0_buf, &layout) {
                Some(ParsedMftRecord {
                    data:
                        Some(ParsedDataPayload::NonResident {
                            extents, real_size, ..
                        }),
                    ..
                }) if !extents.is_empty() => {
                    // Clamp total MFT byte span to `real_size`
                    let mut clamped = Vec::with_capacity(extents.len());
                    let mut rem = real_size;
                    for ex in extents {
                        if rem == 0 {
                            break;
                        }
                        let take = ex.length_bytes.min(rem);
                        clamped.push(PhysicalExtent::new(ex.physical_offset, take));
                        rem -= take;
                    }
                    clamped
                }
                _ => {
                    // Fallback if Record 0 lacks a non-resident runlist: scan contiguous records from `mft_start_offset_bytes`
                    let max_span = layout
                        .volume_size_bytes
                        .saturating_sub(layout.mft_start_offset_bytes)
                        .min((layout.mft_record_size_bytes as u64) * 4096);
                    vec![PhysicalExtent::new(layout.mft_start_offset_bytes, max_span)]
                }
            };

        // Step 2: Walk all MFT records across `mft_extents`
        let rec_size = layout.mft_record_size_bytes as u64;
        let mut parsed_records: Vec<ParsedMftRecord> = Vec::new();
        let mut dir_table: BTreeMap<u64, (String, Option<u64>)> = BTreeMap::new();
        dir_table.insert(NTFS_ROOT_DIR_RECORD_NUM, (String::from("."), None));

        let mut rec_buf = vec![0u8; layout.mft_record_size_bytes];
        let mut global_rec_num = 0u64;

        'ext_loop: for ext in &mft_extents {
            let num_in_ext = ext.length_bytes / rec_size;
            for idx in 0..num_in_ext {
                if global_rec_num >= MAX_MFT_RECORDS_SCAN {
                    break 'ext_loop;
                }
                let phys_off = ext.physical_offset + idx * rec_size;
                let rec_num = global_rec_num;
                global_rec_num += 1;

                if !Self::read_record_bytes_clean(device, phys_off, &mut rec_buf)? {
                    continue;
                }
                let Some(parsed) = parse_single_mft_record(rec_num, phys_off, &rec_buf, &layout)
                else {
                    continue;
                };

                if parsed.is_directory {
                    if let Some(ref dname) = parsed.file_name {
                        dir_table.insert(rec_num, (dname.clone(), parsed.parent_record_num));
                    }
                    continue;
                }

                // Skip NTFS internal metafiles (records 0..16)
                if rec_num < NTFS_FIRST_USER_RECORD_NUM {
                    continue;
                }
                parsed_records.push(parsed);
            }
        }

        // Step 3: Build `ScannedEntry` list with reconstructed directory paths
        let mut entries = Vec::with_capacity(parsed_records.len());
        for rec in parsed_records {
            let Some(file_name) = rec.file_name else {
                continue;
            };
            let is_deleted = !rec.in_use;
            let original_path =
                Self::reconstruct_full_path(rec.parent_record_num, &file_name, &dir_table);

            let mut extra_attributes = BTreeMap::new();
            extra_attributes.insert(
                String::from("mft_record_number"),
                rec.record_num.to_string(),
            );

            let (size_bytes, physical_extents) = match rec.data {
                Some(ParsedDataPayload::Resident {
                    phys_offset,
                    restored_bytes,
                }) => {
                    let sz = restored_bytes.len() as u64;
                    extra_attributes
                        .insert(String::from("ntfs_resident_data"), String::from("true"));
                    if sz > 0 {
                        extra_attributes.insert(
                            String::from(ATTR_RESIDENT_RESTORED_HEX),
                            hex::encode(&restored_bytes),
                        );
                        (sz, vec![PhysicalExtent::new(phys_offset, sz)])
                    } else {
                        (0, Vec::new())
                    }
                }
                Some(ParsedDataPayload::NonResident {
                    real_size,
                    extents,
                    notes,
                }) => {
                    extra_attributes
                        .insert(String::from("ntfs_resident_data"), String::from("false"));
                    if real_size > 0 && extents.is_empty() {
                        extra_attributes
                            .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                        extra_attributes.insert(
                            String::from(ATTR_ERROR_CODE),
                            String::from("NTFS_DATA_RUN_LOST"),
                        );
                        let msg = if notes.is_empty() {
                            String::from("NTFS_DATA_RUN_LOST: non-resident $DATA runlist is empty; carving recommended")
                        } else {
                            notes.join("; ")
                        };
                        extra_attributes.insert(String::from(ATTR_FORENSIC_NOTES), msg);
                    } else if !notes.is_empty() {
                        extra_attributes
                            .insert(String::from(ATTR_FORENSIC_NOTES), notes.join("; "));
                    }
                    (real_size, extents)
                }
                None => {
                    extra_attributes
                        .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                    extra_attributes.insert(
                        String::from(ATTR_ERROR_CODE),
                        String::from("NTFS_MISSING_DATA_ATTR"),
                    );
                    extra_attributes.insert(
                        String::from(ATTR_FORENSIC_NOTES),
                        String::from("NTFS_MISSING_DATA_ATTR: MFT record has no $DATA attribute"),
                    );
                    (0, Vec::new())
                }
            };

            entries.push(ScannedEntry {
                entry_id: format!("NTFS-MFT-{:06}", rec.record_num),
                discovery_method: String::from(if is_deleted {
                    "NTFS_MFT_Deleted"
                } else {
                    "NTFS_MFT_Active"
                }),
                original_path,
                file_name,
                size_bytes,
                is_deleted,
                physical_extents,
                timestamps_utc: rec.timestamps_utc,
                extra_attributes,
            });
        }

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
