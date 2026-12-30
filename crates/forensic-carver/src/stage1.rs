use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use forensic_core::{BlockDevice, ByteRange, ReadStatus};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{CarverError, CarverResult};

/// Overlap bytes added beyond each Stage 1 parallel scan chunk so multi-byte headers
/// straddling a 1 MiB chunk boundary are never missed.
pub const STAGE1_OVERLAP_BYTES: u64 = 64;

/// Default Stage 1 parallel scan chunk size (`1 MiB`).
pub const DEFAULT_STAGE1_CHUNK_SIZE: u64 = 1024 * 1024;

/// Coarse signature family matched in Stage 1 (ZIP is refined into `Zip` / `Docx` / `Xlsx` in Stage 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureFamily {
    Jpeg,
    Png,
    ZipContainer,
    Pdf,
    Mp4,
}

/// Candidate file-start byte offset discovered in Stage 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HeaderCandidate {
    pub offset: u64,
    pub family: SignatureFamily,
}

/// Scope of disk ranges to scan during carving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CarveScope {
    /// Scan the entire device / partition image (`0..size_bytes`), useful when partition tables or FS metadata are severely damaged.
    Full,
    /// Scan only unallocated space by subtracting active file-system extents and metadata regions.
    Unallocated { excluded_ranges: Vec<ByteRange> },
}

/// Subtracts `excluded_ranges` from `[0, total_size_bytes)` and returns sorted, non-overlapping unallocated windows.
pub fn compute_scan_windows(total_size_bytes: u64, scope: &CarveScope) -> Vec<ByteRange> {
    if total_size_bytes == 0 {
        return Vec::new();
    }
    match scope {
        CarveScope::Full => vec![ByteRange::new(0, total_size_bytes)],
        CarveScope::Unallocated { excluded_ranges } => {
            let mut sorted_ex = excluded_ranges.clone();
            sorted_ex.retain(|r| r.len > 0 && r.offset < total_size_bytes);
            if sorted_ex.is_empty() {
                return vec![ByteRange::new(0, total_size_bytes)];
            }
            sorted_ex.sort_by_key(|r| (r.offset, r.len));

            let mut merged_ex: Vec<ByteRange> = Vec::with_capacity(sorted_ex.len());
            for r in sorted_ex {
                let clamped_end = r.end_exclusive().min(total_size_bytes);
                let clamped = ByteRange::new(r.offset, clamped_end - r.offset);
                if let Some(last) = merged_ex.last_mut() {
                    if clamped.offset <= last.end_exclusive() {
                        let new_end = last.end_exclusive().max(clamped.end_exclusive());
                        last.len = new_end - last.offset;
                        continue;
                    }
                }
                merged_ex.push(clamped);
            }

            let mut windows = Vec::new();
            let mut cursor = 0u64;
            for ex in merged_ex {
                if ex.offset > cursor {
                    windows.push(ByteRange::new(cursor, ex.offset - cursor));
                }
                cursor = cursor.max(ex.end_exclusive());
            }
            if cursor < total_size_bytes {
                windows.push(ByteRange::new(cursor, total_size_bytes - cursor));
            }
            windows
        }
    }
}

const fn is_plausible_jpeg_third_marker(b: u8) -> bool {
    matches!(
        b,
        0xC0 | 0xC1 | 0xC2 | 0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE
    )
}

/// Executes Stage 1 Parallel Header Scanning over `device` using `rayon` + `aho-corasick` (SIMD `memchr` prefilter).
///
/// Guarantees deterministic output by sorting and deduplicating all collected candidates by ascending `(offset, family)`.
pub fn scan_headers_parallel(
    device: &dyn BlockDevice,
    scope: &CarveScope,
    chunk_size_bytes: u64,
) -> CarverResult<Vec<HeaderCandidate>> {
    let total_bytes = device.size_bytes();
    let windows = compute_scan_windows(total_bytes, scope);
    if windows.is_empty() {
        return Ok(Vec::new());
    }

    let step = chunk_size_bytes.max(4096);

    // Pattern table:
    // 0: JPEG SOI + marker prefix `\xFF\xD8\xFF`
    // 1: PNG 8-byte signature `\x89PNG\r\n\x1A\n`
    // 2: ZIP/DOCX/XLSX local header `PK\x03\x04`
    // 3: PDF `%PDF-`
    // 4: MP4 `ftyp` (at box offset +4, so candidate start is `match_offset - 4`)
    let patterns: [&[u8]; 5] = [
        b"\xFF\xD8\xFF",
        b"\x89PNG\r\n\x1A\n",
        b"PK\x03\x04",
        b"%PDF-",
        b"ftyp",
    ];

    let matcher: AhoCorasick = AhoCorasickBuilder::new()
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .map_err(|e| CarverError::PatternBuild(e.to_string()))?;

    // Partition windows into `(window_start, window_end, primary_start, primary_end)` work units
    let mut work_units: Vec<(u64, u64, u64, u64)> = Vec::new();
    for win in &windows {
        let win_end = win.end_exclusive();
        let mut p_start = win.offset;
        while p_start < win_end {
            let p_end = (p_start + step).min(win_end);
            work_units.push((win.offset, win_end, p_start, p_end));
            p_start = p_end;
        }
    }

    let chunk_results: Vec<CarverResult<Vec<HeaderCandidate>>> = work_units
        .into_par_iter()
        .map(|(win_start, win_end, primary_start, primary_end)| {
            // Extend read by 4 bytes backward (when `primary_start > win_start`, so `ftyp` at `primary_start + 4` has its 4-byte size prefix!)
            // and `STAGE1_OVERLAP_BYTES` (64B) forward across chunk boundary so multi-byte headers are never split.
            let read_start = if primary_start >= win_start.saturating_add(4) {
                primary_start - 4
            } else {
                win_start
            };
            let read_end = primary_end
                .saturating_add(STAGE1_OVERLAP_BYTES)
                .min(win_end);
            let read_len = (read_end - read_start) as usize;
            if read_len == 0 {
                return Ok(Vec::new());
            }

            let mut buf = vec![0u8; read_len];
            let valid_len = match device.read_at(read_start, &mut buf)? {
                ReadStatus::Full => read_len,
                ReadStatus::Partial { bytes_read } => bytes_read,
                ReadStatus::BadSector {
                    readable_bytes,
                    bad_ranges,
                } => {
                    let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                    readable_bytes.saturating_add(bad_sum).min(read_len)
                }
                ReadStatus::Eof => return Ok(Vec::new()),
            };

            let slice = &buf[..valid_len];
            let mut local_hits = Vec::new();

            for mat in matcher.find_iter(slice) {
                let pat_id = mat.pattern().as_usize();
                let pos = mat.start();
                let match_abs = read_start + (pos as u64);

                match pat_id {
                    0 => {
                        // JPEG: must own `match_abs` in `[primary_start, primary_end)` and have plausible 4th marker byte
                        if match_abs >= primary_start
                            && match_abs < primary_end
                            && pos + 3 < slice.len()
                            && is_plausible_jpeg_third_marker(slice[pos + 3])
                        {
                            local_hits.push(HeaderCandidate {
                                offset: match_abs,
                                family: SignatureFamily::Jpeg,
                            });
                        }
                    }
                    1 => {
                        // PNG
                        if match_abs >= primary_start && match_abs < primary_end {
                            local_hits.push(HeaderCandidate {
                                offset: match_abs,
                                family: SignatureFamily::Png,
                            });
                        }
                    }
                    2 => {
                        // ZIP / DOCX / XLSX Local File Header `PK\x03\x04`
                        if match_abs >= primary_start
                            && match_abs < primary_end
                            && pos + 30 <= slice.len()
                        {
                            let name_len = u16::from_le_bytes([slice[pos + 26], slice[pos + 27]]);
                            if (1..=1024).contains(&name_len) {
                                local_hits.push(HeaderCandidate {
                                    offset: match_abs,
                                    family: SignatureFamily::ZipContainer,
                                });
                            }
                        }
                    }
                    3 => {
                        // PDF `%PDF-1.` or `%PDF-2.`
                        if match_abs >= primary_start
                            && match_abs < primary_end
                            && pos + 7 <= slice.len()
                            && (slice[pos + 5] == b'1' || slice[pos + 5] == b'2')
                            && slice[pos + 6] == b'.'
                        {
                            local_hits.push(HeaderCandidate {
                                offset: match_abs,
                                family: SignatureFamily::Pdf,
                            });
                        }
                    }
                    4 if pos >= 4 && match_abs >= win_start + 4 => {
                        // MP4 `ftyp` sits at box_start + 4!
                        let box_start = match_abs - 4;
                        if box_start >= primary_start
                            && box_start < primary_end
                            && pos + 8 <= slice.len()
                        {
                            let ftyp_size = u32::from_be_bytes([
                                slice[pos - 4],
                                slice[pos - 3],
                                slice[pos - 2],
                                slice[pos - 1],
                            ]);
                            let brand_ok = slice[pos + 4..pos + 8]
                                .iter()
                                .all(|b| b.is_ascii_graphic() || *b == b' ');
                            if (16..=4096).contains(&ftyp_size)
                                && ftyp_size.is_multiple_of(4)
                                && brand_ok
                            {
                                local_hits.push(HeaderCandidate {
                                    offset: box_start,
                                    family: SignatureFamily::Mp4,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }

            Ok(local_hits)
        })
        .collect();

    let mut all_candidates = Vec::new();
    for res in chunk_results {
        all_candidates.extend(res?);
    }

    // Deterministic ascending sort + deduplication across parallel threads
    all_candidates.sort();
    all_candidates.dedup();

    Ok(all_candidates)
}
