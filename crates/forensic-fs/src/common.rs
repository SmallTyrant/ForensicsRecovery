use std::io::Write;

use forensic_core::{
    BlockDevice, ByteRange, CoreResult, FileReadOutcome, PhysicalExtent, ReadStatus, ScannedEntry,
    TimestampEntry,
};
use forensic_io::Mapfile;
use sha2::{Digest, Sha256};

/// Extra attribute key carrying joined forensic notes from `scan_entries` into `ArtifactRecord.notes`.
pub const ATTR_FORENSIC_NOTES: &str = "forensic_notes";
/// Extra attribute key carrying a machine-readable warning/error code (e.g., `FAT32_HI_CLUSTER_ZEROED`).
pub const ATTR_ERROR_CODE: &str = "error_code";
/// Extra attribute key set to `"true"` when a deleted entry's data run cannot be trusted and requires carving.
pub const ATTR_UNRECOVERABLE_RUN: &str = "unrecoverable_data_run";
/// Extra attribute key holding post-Fixup hex payload for NTFS Resident `$DATA` attributes (< 1 KiB),
/// ensuring sector-end Fixup words inside an MFT record are restored while still checking `Mapfile` bad sectors.
pub const ATTR_RESIDENT_RESTORED_HEX: &str = "ntfs_resident_restored_hex";

const STREAM_IO_CHUNK: usize = 64 * 1024;

/// Appends a [`PhysicalExtent`] while coalescing adjacent contiguous extents on disk.
pub fn push_coalesced_extent(extents: &mut Vec<PhysicalExtent>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = extents.last_mut() {
        if last.physical_offset.saturating_add(last.length_bytes) == offset {
            last.length_bytes = last.length_bytes.saturating_add(len);
            return;
        }
    }
    extents.push(PhysicalExtent::new(offset, len));
}

pub fn merge_sorted_byte_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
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

/// Streaming [`Write`] wrapper that forwards all bytes to an inner writer while computing SHA-256 on the fly.
pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    pub fn finalize(mut self) -> std::io::Result<(W, String, u64)> {
        self.inner.flush()?;
        let hex_digest = hex::encode(self.hasher.finalize());
        Ok((self.inner, hex_digest, self.bytes_written))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Streams `entry.physical_extents` (clamped to `entry.size_bytes`) from `device` into `writer`,
/// consulting `mapfile.query_bad_ranges()` BEFORE reading each extent and merging any live
/// `ReadStatus::BadSector` ranges returned by `device`.
pub fn stream_entry_with_mapfile(
    device: &dyn BlockDevice,
    entry: &ScannedEntry,
    mapfile_ctx: Option<(&Mapfile, u64)>,
    writer: &mut dyn Write,
) -> CoreResult<FileReadOutcome> {
    if entry.size_bytes == 0 || entry.physical_extents.is_empty() {
        return Ok(FileReadOutcome {
            recovered_bytes: 0,
            readable_bytes: 0,
            bad_sector_count: 0,
            bad_substituted_bytes: 0,
            bad_ranges: Vec::new(),
            all_bytes_zero: false,
        });
    }

    // Special fast path for Fixup-restored NTFS Resident `$DATA` attributes:
    // Still queries `Mapfile::query_bad_ranges` FIRST and probes `device.read_at` for live BadSector faults,
    // while emitting the post-Fixup restored bytes for intact sectors!
    if let Some(res_hex) = entry.extra_attributes.get(ATTR_RESIDENT_RESTORED_HEX) {
        if let Ok(mut restored) = hex::decode(res_hex) {
            restored.truncate(entry.size_bytes as usize);
            let ext = entry.physical_extents[0];
            let take = restored.len() as u64;
            let part_base = mapfile_ctx.map_or(0u64, |(_, b)| b);
            let sector_bytes = u64::from(
                mapfile_ctx
                    .map(|(mf, _)| mf.sector_size)
                    .unwrap_or_else(|| device.sector_size())
                    .max(1),
            );
            let global_start = part_base.saturating_add(ext.physical_offset);
            let global_range = ByteRange::new(global_start, take);

            let mut bad_candidates = match mapfile_ctx {
                Some((mf, _)) => mf.query_bad_ranges(global_start, take),
                None => Vec::new(),
            };
            let mut probe_buf = vec![0u8; restored.len()];
            if let ReadStatus::BadSector { bad_ranges, .. } =
                device.read_at(ext.physical_offset, &mut probe_buf)?
            {
                for br in bad_ranges {
                    let gbr = ByteRange::new(part_base.saturating_add(br.offset), br.len);
                    if gbr.overlaps(&global_range) {
                        let s = gbr.offset.max(global_range.offset);
                        let e = gbr.end_exclusive().min(global_range.end_exclusive());
                        if e > s {
                            bad_candidates.push(ByteRange::new(s, e - s));
                        }
                    }
                }
            }

            let merged_bad = merge_sorted_byte_ranges(bad_candidates);
            let mut bad_substituted_bytes = 0u64;
            for br in &merged_bad {
                let ls = (br.offset - global_start) as usize;
                let le = ls + (br.len as usize);
                restored[ls..le].fill(0x00);
                bad_substituted_bytes = bad_substituted_bytes.saturating_add(br.len);
            }

            let all_bytes_zero = !restored.is_empty() && restored.iter().all(|&b| b == 0);
            writer.write_all(&restored)?;
            let bad_sector_count = merged_bad.iter().fold(0u64, |acc, r| {
                acc.saturating_add(r.len.div_ceil(sector_bytes))
            });

            return Ok(FileReadOutcome {
                recovered_bytes: take,
                readable_bytes: take.saturating_sub(bad_substituted_bytes),
                bad_sector_count,
                bad_substituted_bytes,
                bad_ranges: merged_bad,
                all_bytes_zero,
            });
        }
    }

    let part_base = mapfile_ctx.map_or(0u64, |(_, base)| base);
    let sector_bytes = u64::from(
        mapfile_ctx
            .map(|(mf, _)| mf.sector_size)
            .unwrap_or_else(|| device.sector_size())
            .max(1),
    );

    let mut buf = vec![0u8; STREAM_IO_CHUNK];
    let mut remaining_logical = entry.size_bytes;
    let mut recovered_bytes = 0u64;
    let mut readable_bytes = 0u64;
    let mut bad_substituted_bytes = 0u64;
    let mut all_bad_ranges: Vec<ByteRange> = Vec::new();
    let mut all_bytes_zero = true;

    for ext in &entry.physical_extents {
        if remaining_logical == 0 {
            break;
        }
        let ext_take = ext.length_bytes.min(remaining_logical);
        if ext_take == 0 {
            continue;
        }

        // 1. Query Mapfile FIRST for this extent's physical range!
        let global_ext_start = part_base.saturating_add(ext.physical_offset);
        let mapfile_bad_in_ext: Vec<ByteRange> = match mapfile_ctx {
            Some((mf, _)) => mf.query_bad_ranges(global_ext_start, ext_take),
            None => Vec::new(),
        };

        let mut ext_pos = 0u64;
        while ext_pos < ext_take {
            let req_len = ((ext_take - ext_pos) as usize).min(STREAM_IO_CHUNK);
            let dev_off = ext.physical_offset.saturating_add(ext_pos);
            let global_off = part_base.saturating_add(dev_off);

            let status = device.read_at(dev_off, &mut buf[..req_len])?;
            let (actual_len, live_bad_local) = match status {
                ReadStatus::Eof => break,
                ReadStatus::Full => (req_len, Vec::new()),
                ReadStatus::Partial { bytes_read } => (bytes_read.min(req_len), Vec::new()),
                ReadStatus::BadSector {
                    readable_bytes: rb,
                    bad_ranges,
                } => {
                    let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                    let got = rb.saturating_add(bad_sum).min(req_len);
                    let shifted: Vec<ByteRange> = bad_ranges
                        .into_iter()
                        .map(|r| ByteRange::new(part_base.saturating_add(r.offset), r.len))
                        .collect();
                    (got, shifted)
                }
            };

            if actual_len == 0 {
                break;
            }

            let chunk_global_range = ByteRange::new(global_off, actual_len as u64);
            let mut chunk_bad: Vec<ByteRange> = Vec::new();

            for mb in &mapfile_bad_in_ext {
                if mb.overlaps(&chunk_global_range) {
                    let s = mb.offset.max(chunk_global_range.offset);
                    let e = mb.end_exclusive().min(chunk_global_range.end_exclusive());
                    if e > s {
                        chunk_bad.push(ByteRange::new(s, e - s));
                    }
                }
            }
            for lb in live_bad_local {
                if lb.overlaps(&chunk_global_range) {
                    let s = lb.offset.max(chunk_global_range.offset);
                    let e = lb.end_exclusive().min(chunk_global_range.end_exclusive());
                    if e > s {
                        chunk_bad.push(ByteRange::new(s, e - s));
                    }
                }
            }

            let merged_chunk_bad = merge_sorted_byte_ranges(chunk_bad);
            let mut chunk_bad_bytes = 0u64;
            for br in &merged_chunk_bad {
                let local_s = (br.offset - global_off) as usize;
                let local_e = local_s + (br.len as usize);
                // Enforce 0x00 fill on bad sectors for deterministic LBA alignment
                buf[local_s..local_e].fill(0x00);
                chunk_bad_bytes = chunk_bad_bytes.saturating_add(br.len);
                all_bad_ranges.push(*br);
            }

            let slice = &buf[..actual_len];
            if all_bytes_zero && !slice.iter().all(|&b| b == 0) {
                all_bytes_zero = false;
            }

            writer.write_all(slice)?;

            let act_u64 = actual_len as u64;
            recovered_bytes = recovered_bytes.saturating_add(act_u64);
            bad_substituted_bytes = bad_substituted_bytes.saturating_add(chunk_bad_bytes);
            readable_bytes = readable_bytes.saturating_add(act_u64.saturating_sub(chunk_bad_bytes));
            remaining_logical = remaining_logical.saturating_sub(act_u64);
            ext_pos = ext_pos.saturating_add(act_u64);

            if actual_len < req_len {
                break;
            }
        }
    }

    let bad_ranges = merge_sorted_byte_ranges(all_bad_ranges);
    let bad_sector_count = bad_ranges.iter().fold(0u64, |acc, r| {
        acc.saturating_add(r.len.div_ceil(sector_bytes))
    });

    Ok(FileReadOutcome {
        recovered_bytes,
        readable_bytes,
        bad_sector_count,
        bad_substituted_bytes,
        bad_ranges,
        all_bytes_zero: recovered_bytes > 0 && all_bytes_zero,
    })
}

// ============================================================================
// Pure-Integer DOS / FAT / exFAT Timestamp & Civil Calendar UTC Helpers
// ============================================================================

/// Howard Hinnant's pure-integer `days_from_civil` (days since 1970-01-01).
const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Howard Hinnant's pure-integer `civil_from_days` (`days` since 1970-01-01 -> `(year, month, day)`).
const fn civil_from_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

/// Decodes a FAT 16-bit date and 16-bit time (+ optional 10ms tenths `0..=199`) as `local_unqualified`.
pub fn decode_fat_local_timestamp(
    raw_date: u16,
    raw_time: u16,
    tenths_10ms: u8,
) -> Option<TimestampEntry> {
    if raw_date == 0 {
        return None;
    }
    let year = 1980 + i32::from((raw_date >> 9) & 0x7F);
    let month = u32::from((raw_date >> 5) & 0x0F);
    let day = u32::from(raw_date & 0x1F);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let hour = u32::from((raw_time >> 11) & 0x1F);
    let minute = u32::from((raw_time >> 5) & 0x3F);
    let base_sec = u32::from((raw_time & 0x1F) * 2);
    let extra_sec = u32::from((tenths_10ms.min(199)) / 100);
    let second = (base_sec + extra_sec).min(59);

    if hour > 23 || minute > 59 {
        return None;
    }

    Some(TimestampEntry::local_unqualified(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
    )))
}

/// Decodes a FAT 16-bit date-only field (e.g. `DIR_LstAccDate`) as `local_unqualified`.
pub fn decode_fat_local_date_only(raw_date: u16) -> Option<TimestampEntry> {
    if raw_date == 0 {
        return None;
    }
    let year = 1980 + i32::from((raw_date >> 9) & 0x7F);
    let month = u32::from((raw_date >> 5) & 0x0F);
    let day = u32::from(raw_date & 0x1F);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(TimestampEntry::local_unqualified(format!(
        "{year:04}-{month:02}-{day:02}"
    )))
}

/// Decodes an exFAT 32-bit timestamp + `10ms` increment + `UtcOffset` byte (`0x80` valid flag + 7-bit signed 15-min steps).
///
/// When bit 7 of `utc_offset_byte` is set, shifts local time by `-offset` into true normalized ISO-8601 UTC (`...Z`).
/// When bit 7 is clear, preserves the timestamp as `local_unqualified`.
pub fn decode_exfat_timestamp(
    raw_ts: u32,
    ten_ms: u8,
    utc_offset_byte: u8,
) -> Option<TimestampEntry> {
    if raw_ts == 0 {
        return None;
    }
    let year = 1980 + ((raw_ts >> 25) & 0x7F) as i32;
    let month = (raw_ts >> 21) & 0x0F;
    let day = (raw_ts >> 16) & 0x1F;
    let hour = (raw_ts >> 11) & 0x1F;
    let minute = (raw_ts >> 5) & 0x3F;
    let base_sec = (raw_ts & 0x1F) * 2;
    let extra_sec = u32::from((ten_ms.min(199)) / 100);
    let second = (base_sec + extra_sec).min(59);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }

    if (utc_offset_byte & 0x80) == 0 {
        return Some(TimestampEntry::local_unqualified(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )));
    }

    let raw7 = utc_offset_byte & 0x7F;
    let quarter_hours: i64 = if (raw7 & 0x40) != 0 {
        i64::from(raw7) - 128
    } else {
        i64::from(raw7)
    };
    let offset_seconds = quarter_hours * 15 * 60;

    let local_epoch_days = days_from_civil(year, month, day);
    let local_day_seconds = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_total_seconds = local_epoch_days * 86_400 + local_day_seconds - offset_seconds;

    let utc_days = utc_total_seconds.div_euclid(86_400);
    let rem_secs = utc_total_seconds.rem_euclid(86_400);
    let (uy, um, ud) = civil_from_days(utc_days);
    let uh = rem_secs / 3600;
    let umin = (rem_secs % 3600) / 60;
    let usec = rem_secs % 60;

    Some(TimestampEntry::utc(format!(
        "{uy:04}-{um:02}-{ud:02}T{uh:02}:{umin:02}:{usec:02}Z"
    )))
}

/// Converts a Unix epoch timestamp (`i64` seconds since `1970-01-01T00:00:00Z`) to ISO-8601 UTC.
pub fn decode_unix_epoch_utc(unix_seconds: i64) -> Option<TimestampEntry> {
    if unix_seconds <= 0 {
        return None;
    }
    let days = unix_seconds.div_euclid(86_400);
    let rem = unix_seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    if !(1970..=9999).contains(&y) {
        return None;
    }
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    Some(TimestampEntry::utc(format!(
        "{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z"
    )))
}

/// Converts a Windows NTFS FILETIME (`u64` 100-nanosecond ticks since `1601-01-01T00:00:00Z`) to ISO-8601 UTC.
pub fn decode_ntfs_filetime_utc(filetime_100ns: u64) -> Option<TimestampEntry> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if filetime_100ns == 0 {
        return None;
    }
    let secs_since_1601 = (filetime_100ns / TICKS_PER_SEC) as i64;
    let unix_secs = secs_since_1601 - EPOCH_DIFF_SECS;
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    if !(1601..=9999).contains(&y) {
        return None;
    }
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    Some(TimestampEntry::utc(format!(
        "{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z"
    )))
}
