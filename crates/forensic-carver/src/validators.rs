use forensic_core::{BlockDevice, CoreResult, ReadStatus};
use memchr::memchr;
use serde::{Deserialize, Serialize};

use crate::crc32::Crc32Hasher;
use crate::stage1::SignatureFamily;

const CURSOR_WINDOW_BYTES: usize = 64 * 1024;

/// Final identified carved file format (refining `ZipContainer` into `Zip`, `Docx`, or `Xlsx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CarvedFileType {
    Jpeg,
    Png,
    Zip,
    Docx,
    Xlsx,
    Pdf,
    Mp4,
}

impl CarvedFileType {
    pub const fn extension(&self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Zip => "zip",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pdf => "pdf",
            Self::Mp4 => "mp4",
        }
    }

    pub const fn discovery_method(&self) -> &'static str {
        match self {
            Self::Jpeg => "Carving_JPEG",
            Self::Png => "Carving_PNG",
            Self::Zip => "Carving_ZIP",
            Self::Docx => "Carving_DOCX",
            Self::Xlsx => "Carving_XLSX",
            Self::Pdf => "Carving_PDF",
            Self::Mp4 => "Carving_MP4",
        }
    }
}

/// Outcome of Stage 2 streaming format validation starting at a candidate offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    /// Header hit was random noise rather than a real file structure; do not extract.
    RejectFalsePositive,
    /// Complete structure + footer + internal checksums verified cleanly (`carved_len` bytes).
    VerifiedFull {
        file_type: CarvedFileType,
        carved_len: u64,
    },
    /// File began validly but hit `max_carve_size`, device EOF, or overwrite before reaching footer.
    PartialTruncated {
        file_type: CarvedFileType,
        carved_len: u64,
        expected_len: u64,
        reason: String,
    },
    /// Footer/container boundary was reached, but internal CRC32 or structural cross-check failed.
    CarvedConflict {
        file_type: CarvedFileType,
        carved_len: u64,
        reason: String,
    },
}

/// O(1)-memory (`64 KiB` window) forward streaming reader over [`BlockDevice`] bounded by `max_len`.
struct BoundedStreamCursor<'a> {
    device: &'a dyn BlockDevice,
    start_offset: u64,
    max_len: u64,
    buf: Vec<u8>,
    buf_rel_start: u64,
    buf_valid_len: usize,
}

impl<'a> BoundedStreamCursor<'a> {
    fn new(device: &'a dyn BlockDevice, start_offset: u64, max_carve_size: u64) -> Self {
        let avail_on_dev = device.size_bytes().saturating_sub(start_offset);
        let max_len = avail_on_dev.min(max_carve_size);
        Self {
            device,
            start_offset,
            max_len,
            buf: vec![0u8; CURSOR_WINDOW_BYTES],
            buf_rel_start: 0,
            buf_valid_len: 0,
        }
    }

    const fn max_len(&self) -> u64 {
        self.max_len
    }

    fn refill_at(&mut self, rel_offset: u64) -> CoreResult<bool> {
        if rel_offset >= self.max_len {
            self.buf_rel_start = rel_offset;
            self.buf_valid_len = 0;
            return Ok(false);
        }
        let to_read = ((self.max_len - rel_offset) as usize).min(self.buf.len());
        let phys = self.start_offset.saturating_add(rel_offset);
        let got = match self.device.read_at(phys, &mut self.buf[..to_read])? {
            ReadStatus::Full => to_read,
            ReadStatus::Partial { bytes_read } => bytes_read,
            ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            } => {
                let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                readable_bytes.saturating_add(bad_sum).min(to_read)
            }
            ReadStatus::Eof => 0,
        };
        self.buf_rel_start = rel_offset;
        self.buf_valid_len = got;
        Ok(got > 0)
    }

    fn read_byte(&mut self, rel_offset: u64) -> CoreResult<Option<u8>> {
        if rel_offset >= self.max_len {
            return Ok(None);
        }
        let buf_end = self.buf_rel_start + (self.buf_valid_len as u64);
        if (rel_offset < self.buf_rel_start || rel_offset >= buf_end)
            && !self.refill_at(rel_offset)?
        {
            return Ok(None);
        }
        let idx = (rel_offset - self.buf_rel_start) as usize;
        Ok(self.buf.get(idx).copied())
    }

    fn read_exact_rel(&mut self, mut rel_offset: u64, mut dst: &mut [u8]) -> CoreResult<bool> {
        if rel_offset.saturating_add(dst.len() as u64) > self.max_len {
            return Ok(false);
        }
        while !dst.is_empty() {
            let buf_end = self.buf_rel_start + (self.buf_valid_len as u64);
            if (rel_offset < self.buf_rel_start || rel_offset >= buf_end)
                && !self.refill_at(rel_offset)?
            {
                return Ok(false);
            }
            let local_idx = (rel_offset - self.buf_rel_start) as usize;
            let avail = self.buf_valid_len.saturating_sub(local_idx);
            if avail == 0 {
                return Ok(false);
            }
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[local_idx..local_idx + take]);
            dst = &mut dst[take..];
            rel_offset += take as u64;
        }
        Ok(true)
    }

    /// Streams `[rel_offset, rel_offset + len)` into an incremental `Crc32Hasher` without buffering `len` in RAM.
    fn update_crc32_range(
        &mut self,
        mut rel_offset: u64,
        mut len: u64,
        crc: &mut Crc32Hasher,
    ) -> CoreResult<bool> {
        if rel_offset.saturating_add(len) > self.max_len {
            return Ok(false);
        }
        while len > 0 {
            let buf_end = self.buf_rel_start + (self.buf_valid_len as u64);
            if (rel_offset < self.buf_rel_start || rel_offset >= buf_end)
                && !self.refill_at(rel_offset)?
            {
                return Ok(false);
            }
            let local_idx = (rel_offset - self.buf_rel_start) as usize;
            let avail = self.buf_valid_len.saturating_sub(local_idx);
            if avail == 0 {
                return Ok(false);
            }
            let take = (avail as u64).min(len) as usize;
            crc.update(&self.buf[local_idx..local_idx + take]);
            rel_offset += take as u64;
            len -= take as u64;
        }
        Ok(true)
    }

    /// Fast `memchr`-accelerated scan for the next `0xFF` byte at or after `rel_offset`.
    fn find_next_0xff(&mut self, mut rel_offset: u64) -> CoreResult<Option<u64>> {
        while rel_offset < self.max_len {
            let buf_end = self.buf_rel_start + (self.buf_valid_len as u64);
            if (rel_offset < self.buf_rel_start || rel_offset >= buf_end)
                && !self.refill_at(rel_offset)?
            {
                return Ok(None);
            }
            let local_idx = (rel_offset - self.buf_rel_start) as usize;
            let active = &self.buf[local_idx..self.buf_valid_len];
            if let Some(found) = memchr(0xFF, active) {
                return Ok(Some(rel_offset + (found as u64)));
            }
            rel_offset = buf_end;
        }
        Ok(None)
    }
}

/// Dispatches Stage 2 streaming validation for `family` at `start_offset` with `max_carve_size`.
pub fn validate_candidate_stream(
    device: &dyn BlockDevice,
    start_offset: u64,
    family: SignatureFamily,
    max_carve_size: u64,
) -> CoreResult<ValidationOutcome> {
    let mut cursor = BoundedStreamCursor::new(device, start_offset, max_carve_size);
    match family {
        SignatureFamily::Jpeg => validate_jpeg(&mut cursor),
        SignatureFamily::Png => validate_png(&mut cursor),
        SignatureFamily::ZipContainer => validate_zip_container(&mut cursor),
        SignatureFamily::Pdf => validate_pdf(&mut cursor),
        SignatureFamily::Mp4 => validate_mp4(&mut cursor),
    }
}

// ============================================================================
// 1. JPEG Precision Marker-State-Machine Parser (Skips EXIF Thumbnail FF D9!)
// ============================================================================

fn validate_jpeg(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut soi = [0u8; 2];
    if !cursor.read_exact_rel(0, &mut soi)? || soi != [0xFF, 0xD8] {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let mut pos = 2u64;
    let mut valid_segments_seen = 0u32;
    let mut saw_sof_or_dqt = false;
    let mut saw_sos = false;

    loop {
        let Some(first_b) = cursor.read_byte(pos)? else {
            return Ok(if valid_segments_seen >= 2 || saw_sos {
                ValidationOutcome::PartialTruncated {
                    file_type: CarvedFileType::Jpeg,
                    carved_len: cursor.max_len(),
                    expected_len: cursor.max_len().saturating_add(2),
                    reason: String::from(
                        "reached max_carve_size or EOF before outer JPEG EOI (FF D9)",
                    ),
                }
            } else {
                ValidationOutcome::RejectFalsePositive
            });
        };

        if first_b != 0xFF {
            // Unexpected non-marker byte outside SOS entropy stream
            return Ok(if saw_sos || valid_segments_seen >= 2 {
                ValidationOutcome::CarvedConflict {
                    file_type: CarvedFileType::Jpeg,
                    carved_len: pos,
                    reason: format!(
                        "corrupt JPEG marker synchronization at relative offset {pos} (expected 0xFF, got 0x{first_b:02X})"
                    ),
                }
            } else {
                ValidationOutcome::RejectFalsePositive
            });
        }

        // Skip fill 0xFF bytes
        pos += 1;
        let marker = loop {
            let Some(b) = cursor.read_byte(pos)? else {
                return Ok(ValidationOutcome::PartialTruncated {
                    file_type: CarvedFileType::Jpeg,
                    carved_len: cursor.max_len(),
                    expected_len: cursor.max_len().saturating_add(1),
                    reason: String::from("truncated inside JPEG marker prefix"),
                });
            };
            pos += 1;
            if b != 0xFF {
                break b;
            }
        };

        match marker {
            // Outer EOI (End of Image)
            0xD9 => {
                if !saw_sos && valid_segments_seen == 0 {
                    return Ok(ValidationOutcome::RejectFalsePositive);
                }
                if !saw_sos || !saw_sof_or_dqt {
                    return Ok(ValidationOutcome::CarvedConflict {
                        file_type: CarvedFileType::Jpeg,
                        carved_len: pos,
                        reason: String::from(
                            "JPEG reached FF D9 without a complete SOF/DQT + SOS image scan",
                        ),
                    });
                }
                return Ok(ValidationOutcome::VerifiedFull {
                    file_type: CarvedFileType::Jpeg,
                    carved_len: pos,
                });
            }
            // Standalone markers with NO 2-byte length field
            0x01 | 0xD0..=0xD7 => {
                continue;
            }
            0x00 | 0xD8 => {
                // Unescaped 0xFF00 or duplicate outer SOI outside APPn payload -> structural conflict
                return Ok(if valid_segments_seen >= 2 {
                    ValidationOutcome::CarvedConflict {
                        file_type: CarvedFileType::Jpeg,
                        carved_len: pos,
                        reason: format!(
                            "unexpected marker 0xFF{marker:02X} outside JPEG entropy stream"
                        ),
                    }
                } else {
                    ValidationOutcome::RejectFalsePositive
                });
            }
            // SOS (Start of Scan, `FF DA`): skip SOS header length, then parse byte-stuffed entropy data!
            0xDA => {
                let mut len_be = [0u8; 2];
                if !cursor.read_exact_rel(pos, &mut len_be)? {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type: CarvedFileType::Jpeg,
                        carved_len: cursor.max_len(),
                        expected_len: pos + 2,
                        reason: String::from("truncated reading JPEG SOS header length"),
                    });
                }
                let seg_len = u16::from_be_bytes(len_be);
                if seg_len < 6 {
                    return Ok(ValidationOutcome::RejectFalsePositive);
                }
                let after_sos_hdr = pos.saturating_add(u64::from(seg_len));
                if after_sos_hdr > cursor.max_len() {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type: CarvedFileType::Jpeg,
                        carved_len: cursor.max_len(),
                        expected_len: after_sos_hdr,
                        reason: String::from("truncated inside JPEG SOS header"),
                    });
                }
                pos = after_sos_hdr;
                saw_sos = true;

                // Entropy scan loop using fast `memchr(0xFF)` jumps:
                // - `FF 00`: stuffed literal 0xFF -> continue scan
                // - `FF D0..=D7` (RSTn): restart marker -> continue scan
                // - `FF FF ...`: fill bytes -> check following byte
                // - `FF D9` (EOI): outer JPEG finished!
                // - Any other `FF <marker>`: end of this scan (e.g. progressive JPEG next DHT/SOS/EOI); step back 2 bytes to outer marker loop!
                loop {
                    let Some(ff_off) = cursor.find_next_0xff(pos)? else {
                        return Ok(ValidationOutcome::PartialTruncated {
                            file_type: CarvedFileType::Jpeg,
                            carved_len: cursor.max_len(),
                            expected_len: cursor.max_len().saturating_add(2),
                            reason: String::from(
                                "JPEG entropy scan hit max_carve_size or EOF before FF D9",
                            ),
                        });
                    };

                    let mut next_pos = ff_off + 1;
                    let code = loop {
                        let Some(c) = cursor.read_byte(next_pos)? else {
                            return Ok(ValidationOutcome::PartialTruncated {
                                file_type: CarvedFileType::Jpeg,
                                carved_len: cursor.max_len(),
                                expected_len: cursor.max_len().saturating_add(1),
                                reason: String::from("JPEG truncated at trailing 0xFF in scan"),
                            });
                        };
                        next_pos += 1;
                        if c != 0xFF {
                            break c;
                        }
                    };

                    match code {
                        0x00 | 0xD0..=0xD7 => {
                            pos = next_pos;
                        }
                        0xD9 => {
                            return Ok(if saw_sof_or_dqt {
                                ValidationOutcome::VerifiedFull {
                                    file_type: CarvedFileType::Jpeg,
                                    carved_len: next_pos,
                                }
                            } else {
                                ValidationOutcome::CarvedConflict {
                                    file_type: CarvedFileType::Jpeg,
                                    carved_len: next_pos,
                                    reason: String::from("JPEG SOS+EOI lacked SOF/DQT tables"),
                                }
                            });
                        }
                        _ => {
                            // Rewind to the `0xFF` immediately preceding `code` so the outer marker parser handles it
                            pos = next_pos - 2;
                            break;
                        }
                    }
                }
            }
            // Standard length-prefixed JPEG segments (`APP0..APP15` `E0..EF` including EXIF `FF E1`, `DQT` `DB`, `DHT` `C4`, `SOFn` `C0..CF`, `DRI` `DD`, `COM` `FE`)
            _ => {
                if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF | 0xDB) {
                    saw_sof_or_dqt = true;
                }
                let mut len_be = [0u8; 2];
                if !cursor.read_exact_rel(pos, &mut len_be)? {
                    return Ok(if valid_segments_seen >= 1 {
                        ValidationOutcome::PartialTruncated {
                            file_type: CarvedFileType::Jpeg,
                            carved_len: cursor.max_len(),
                            expected_len: pos + 2,
                            reason: String::from("truncated reading JPEG segment length"),
                        }
                    } else {
                        ValidationOutcome::RejectFalsePositive
                    });
                }
                let seg_len = u16::from_be_bytes(len_be);
                if seg_len < 2 {
                    return Ok(if valid_segments_seen >= 2 {
                        ValidationOutcome::CarvedConflict {
                            file_type: CarvedFileType::Jpeg,
                            carved_len: pos,
                            reason: format!(
                                "invalid JPEG segment length {seg_len} (< 2) for marker 0xFF{marker:02X}"
                            ),
                        }
                    } else {
                        ValidationOutcome::RejectFalsePositive
                    });
                }
                let next_seg = pos.saturating_add(u64::from(seg_len));
                if next_seg > cursor.max_len() {
                    return Ok(if valid_segments_seen >= 1 {
                        ValidationOutcome::PartialTruncated {
                            file_type: CarvedFileType::Jpeg,
                            carved_len: cursor.max_len(),
                            expected_len: next_seg,
                            reason: format!(
                                "JPEG segment 0xFF{marker:02X} length ({seg_len}) exceeded max_carve_size or EOF"
                            ),
                        }
                    } else {
                        ValidationOutcome::RejectFalsePositive
                    });
                }
                // Crucially skips the ENTIRE segment payload (`seg_len` bytes), jumping cleanly past any embedded EXIF thumbnail `FF D8 ... FF D9`!
                pos = next_seg;
                valid_segments_seen += 1;
            }
        }
    }
}

// ============================================================================
// 2. PNG 8-Byte Signature + Chunk Length / Type / CRC32 + IEND Validator
// ============================================================================

fn validate_png(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut sig = [0u8; 8];
    if !cursor.read_exact_rel(0, &mut sig)? || &sig != b"\x89PNG\r\n\x1A\n" {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let mut pos = 8u64;
    let mut chunk_index = 0u32;
    let mut crc_failure: Option<String> = None;

    loop {
        let mut hdr = [0u8; 8];
        if !cursor.read_exact_rel(pos, &mut hdr)? {
            return Ok(if chunk_index > 0 {
                ValidationOutcome::PartialTruncated {
                    file_type: CarvedFileType::Png,
                    carved_len: cursor.max_len(),
                    expected_len: pos + 12,
                    reason: String::from("PNG truncated before IEND chunk header"),
                }
            } else {
                ValidationOutcome::RejectFalsePositive
            });
        }

        let chunk_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let chunk_type = [hdr[4], hdr[5], hdr[6], hdr[7]];
        if !chunk_type.iter().all(|b| b.is_ascii_alphabetic()) {
            return Ok(if chunk_index > 0 {
                ValidationOutcome::CarvedConflict {
                    file_type: CarvedFileType::Png,
                    carved_len: pos,
                    reason: String::from(
                        "invalid non-ASCII PNG chunk type encountered before IEND",
                    ),
                }
            } else {
                ValidationOutcome::RejectFalsePositive
            });
        }

        if chunk_index == 0 && (&chunk_type != b"IHDR" || chunk_len != 13) {
            return Ok(ValidationOutcome::RejectFalsePositive);
        }

        let payload_pos = pos + 8;
        let crc_pos = payload_pos.saturating_add(u64::from(chunk_len));
        let next_chunk_pos = crc_pos.saturating_add(4);

        if next_chunk_pos > cursor.max_len() {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: CarvedFileType::Png,
                carved_len: cursor.max_len(),
                expected_len: next_chunk_pos,
                reason: format!(
                    "PNG chunk '{}' ({chunk_len} bytes) exceeded max_carve_size or EOF",
                    String::from_utf8_lossy(&chunk_type)
                ),
            });
        }

        let mut crc = Crc32Hasher::new();
        crc.update(&chunk_type);
        if !cursor.update_crc32_range(payload_pos, u64::from(chunk_len), &mut crc)? {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: CarvedFileType::Png,
                carved_len: cursor.max_len(),
                expected_len: next_chunk_pos,
                reason: String::from("PNG truncated inside chunk payload"),
            });
        }

        let mut stored_crc_be = [0u8; 4];
        if !cursor.read_exact_rel(crc_pos, &mut stored_crc_be)? {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: CarvedFileType::Png,
                carved_len: cursor.max_len(),
                expected_len: next_chunk_pos,
                reason: String::from("PNG truncated reading chunk CRC32"),
            });
        }

        let stored_crc = u32::from_be_bytes(stored_crc_be);
        let computed_crc = crc.finalize();
        if stored_crc != computed_crc && crc_failure.is_none() {
            crc_failure = Some(format!(
                "PNG chunk '{}' CRC32 mismatch (stored=0x{stored_crc:08X}, computed=0x{computed_crc:08X})",
                String::from_utf8_lossy(&chunk_type)
            ));
        }

        pos = next_chunk_pos;
        chunk_index += 1;

        if &chunk_type == b"IEND" {
            if chunk_len != 0 && crc_failure.is_none() {
                crc_failure = Some(format!("PNG IEND chunk had non-zero length {chunk_len}"));
            }
            return Ok(match crc_failure {
                Some(reason) => ValidationOutcome::CarvedConflict {
                    file_type: CarvedFileType::Png,
                    carved_len: pos,
                    reason,
                },
                None => ValidationOutcome::VerifiedFull {
                    file_type: CarvedFileType::Png,
                    carved_len: pos,
                },
            });
        }
    }
}

// ============================================================================
// 3. ZIP / DOCX / XLSX Local Headers + EOCD + CRC32 Validator
// ============================================================================

#[derive(Debug, Clone)]
struct LocalZipRecordMeta {
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    has_data_descriptor: bool,
}

fn find_next_zip_signature(
    cursor: &mut BoundedStreamCursor<'_>,
    mut pos: u64,
) -> CoreResult<Option<(u64, [u8; 4])>> {
    while pos + 4 <= cursor.max_len() {
        let mut b4 = [0u8; 4];
        if !cursor.read_exact_rel(pos, &mut b4)? {
            return Ok(None);
        }
        if b4[0] == b'P'
            && b4[1] == b'K'
            && matches!((b4[2], b4[3]), (3, 4) | (1, 2) | (5, 6) | (7, 8))
        {
            return Ok(Some((pos, b4)));
        }
        pos += 1;
    }
    Ok(None)
}

fn validate_zip_container(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut magic = [0u8; 4];
    if !cursor.read_exact_rel(0, &mut magic)? || &magic != b"PK\x03\x04" {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let mut pos = 0u64;
    let mut file_type = CarvedFileType::Zip;
    let mut local_records: Vec<LocalZipRecordMeta> = Vec::new();
    let mut cd_entries_seen = 0usize;
    let mut cd_start_offset: Option<u64> = None;
    let mut conflict_reason: Option<String> = None;

    loop {
        let mut sig = [0u8; 4];
        if !cursor.read_exact_rel(pos, &mut sig)? {
            return Ok(if !local_records.is_empty() {
                ValidationOutcome::PartialTruncated {
                    file_type,
                    carved_len: cursor.max_len(),
                    expected_len: cursor.max_len().saturating_add(22),
                    reason: String::from(
                        "ZIP/OOXML truncated before End of Central Directory (EOCD)",
                    ),
                }
            } else {
                ValidationOutcome::RejectFalsePositive
            });
        }

        match &sig {
            // Local File Header `PK\x03\x04`
            b"PK\x03\x04" => {
                let mut lfh = [0u8; 30];
                if !cursor.read_exact_rel(pos, &mut lfh)? {
                    return Ok(if local_records.is_empty() {
                        ValidationOutcome::RejectFalsePositive
                    } else {
                        ValidationOutcome::PartialTruncated {
                            file_type,
                            carved_len: cursor.max_len(),
                            expected_len: pos + 30,
                            reason: String::from("truncated inside ZIP Local File Header"),
                        }
                    });
                }

                let gp_flags = u16::from_le_bytes([lfh[6], lfh[7]]);
                let method = u16::from_le_bytes([lfh[8], lfh[9]]);
                let crc32 = u32::from_le_bytes([lfh[14], lfh[15], lfh[16], lfh[17]]);
                let comp_size = u32::from_le_bytes([lfh[18], lfh[19], lfh[20], lfh[21]]);
                let uncomp_size = u32::from_le_bytes([lfh[22], lfh[23], lfh[24], lfh[25]]);
                let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as usize;
                let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as usize;

                if name_len == 0 || name_len > 1024 {
                    return Ok(if local_records.is_empty() {
                        ValidationOutcome::RejectFalsePositive
                    } else {
                        ValidationOutcome::CarvedConflict {
                            file_type,
                            carved_len: pos,
                            reason: String::from("corrupt ZIP local filename length"),
                        }
                    });
                }

                let name_pos = pos + 30;
                let mut name_buf = vec![0u8; name_len];
                if !cursor.read_exact_rel(name_pos, &mut name_buf)? {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: cursor.max_len(),
                        expected_len: name_pos + (name_len as u64),
                        reason: String::from("truncated inside ZIP entry filename"),
                    });
                }

                if name_buf.starts_with(b"word/") {
                    file_type = CarvedFileType::Docx;
                } else if name_buf.starts_with(b"xl/") {
                    file_type = CarvedFileType::Xlsx;
                }

                let data_pos = name_pos + (name_len as u64) + (extra_len as u64);
                let has_data_desc = (gp_flags & 0x0008) != 0;

                if !has_data_desc {
                    let after_data = data_pos.saturating_add(u64::from(comp_size));
                    if after_data > cursor.max_len() {
                        return Ok(ValidationOutcome::PartialTruncated {
                            file_type,
                            carved_len: cursor.max_len(),
                            expected_len: after_data,
                            reason: String::from(
                                "ZIP entry payload exceeded max_carve_size or EOF",
                            ),
                        });
                    }

                    // Direct streaming payload CRC32 verification for Stored (uncompressed, method == 0) entries!
                    if method == 0 {
                        if comp_size != uncomp_size && conflict_reason.is_none() {
                            conflict_reason = Some(String::from(
                                "ZIP stored entry has comp_size != uncomp_size",
                            ));
                        }
                        let mut hasher = Crc32Hasher::new();
                        if !cursor.update_crc32_range(
                            data_pos,
                            u64::from(comp_size),
                            &mut hasher,
                        )? {
                            return Ok(ValidationOutcome::PartialTruncated {
                                file_type,
                                carved_len: cursor.max_len(),
                                expected_len: after_data,
                                reason: String::from("ZIP truncated hashing stored entry payload"),
                            });
                        }
                        let actual_crc = hasher.finalize();
                        if actual_crc != crc32 && conflict_reason.is_none() {
                            conflict_reason = Some(format!(
                                "ZIP entry '{}' CRC32 mismatch (header=0x{crc32:08X}, computed=0x{actual_crc:08X})",
                                String::from_utf8_lossy(&name_buf)
                            ));
                        }
                    }

                    local_records.push(LocalZipRecordMeta {
                        crc32,
                        comp_size,
                        uncomp_size,
                        has_data_descriptor: false,
                    });
                    pos = after_data;
                } else {
                    // Data descriptor mode (bit 3 set): locate next PK signature
                    local_records.push(LocalZipRecordMeta {
                        crc32,
                        comp_size,
                        uncomp_size,
                        has_data_descriptor: true,
                    });
                    let Some((next_pk, next_sig)) = find_next_zip_signature(cursor, data_pos)?
                    else {
                        return Ok(ValidationOutcome::PartialTruncated {
                            file_type,
                            carved_len: cursor.max_len(),
                            expected_len: cursor.max_len().saturating_add(22),
                            reason: String::from(
                                "ZIP data-descriptor stream truncated before next PK record",
                            ),
                        });
                    };
                    pos = if &next_sig == b"PK\x07\x08" {
                        next_pk + 16
                    } else {
                        next_pk
                    };
                }
            }
            // Central Directory File Header `PK\x01\x02`
            b"PK\x01\x02" => {
                if cd_start_offset.is_none() {
                    cd_start_offset = Some(pos);
                }
                let mut cdh = [0u8; 46];
                if !cursor.read_exact_rel(pos, &mut cdh)? {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: cursor.max_len(),
                        expected_len: pos + 46,
                        reason: String::from("ZIP truncated inside Central Directory Header"),
                    });
                }

                let cd_crc = u32::from_le_bytes([cdh[16], cdh[17], cdh[18], cdh[19]]);
                let cd_comp = u32::from_le_bytes([cdh[20], cdh[21], cdh[22], cdh[23]]);
                let cd_uncomp = u32::from_le_bytes([cdh[24], cdh[25], cdh[26], cdh[27]]);
                let name_len = u16::from_le_bytes([cdh[28], cdh[29]]) as u64;
                let extra_len = u16::from_le_bytes([cdh[30], cdh[31]]) as u64;
                let comment_len = u16::from_le_bytes([cdh[32], cdh[33]]) as u64;

                if let Some(local_meta) = local_records.get(cd_entries_seen) {
                    if !local_meta.has_data_descriptor
                        && (local_meta.crc32 != cd_crc
                            || local_meta.comp_size != cd_comp
                            || local_meta.uncomp_size != cd_uncomp)
                        && conflict_reason.is_none()
                    {
                        conflict_reason = Some(format!(
                            "ZIP Central Directory entry #{cd_entries_seen} CRC/size disagrees with Local File Header"
                        ));
                    }
                }

                let next_pos = pos + 46 + name_len + extra_len + comment_len;
                if next_pos > cursor.max_len() {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: cursor.max_len(),
                        expected_len: next_pos,
                        reason: String::from("ZIP Central Directory entry exceeded max_carve_size"),
                    });
                }
                cd_entries_seen += 1;
                pos = next_pos;
            }
            // End of Central Directory `PK\x05\x06` (EOCD)
            b"PK\x05\x06" => {
                if local_records.is_empty() {
                    return Ok(ValidationOutcome::RejectFalsePositive);
                }
                let mut eocd = [0u8; 22];
                if !cursor.read_exact_rel(pos, &mut eocd)? {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: cursor.max_len(),
                        expected_len: pos + 22,
                        reason: String::from("ZIP truncated inside EOCD record"),
                    });
                }
                let total_entries_eocd = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
                let cd_size_eocd = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]);
                let cd_off_eocd = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]);
                let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;

                let end_pos = pos + 22 + comment_len;
                if end_pos > cursor.max_len() {
                    return Ok(ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: cursor.max_len(),
                        expected_len: end_pos,
                        reason: String::from("ZIP EOCD comment exceeded max_carve_size or EOF"),
                    });
                }

                if total_entries_eocd != cd_entries_seen && conflict_reason.is_none() {
                    conflict_reason = Some(format!(
                        "ZIP EOCD entry count ({total_entries_eocd}) != observed CD entries ({cd_entries_seen})"
                    ));
                }
                if let Some(actual_cd_off) = cd_start_offset {
                    let actual_cd_size = pos.saturating_sub(actual_cd_off);
                    if (u64::from(cd_off_eocd) != actual_cd_off
                        || u64::from(cd_size_eocd) != actual_cd_size)
                        && conflict_reason.is_none()
                    {
                        conflict_reason = Some(format!(
                            "ZIP EOCD directory offset/size ({cd_off_eocd}/{cd_size_eocd}) != actual ({actual_cd_off}/{actual_cd_size})"
                        ));
                    }
                }

                return Ok(match conflict_reason {
                    Some(reason) => ValidationOutcome::CarvedConflict {
                        file_type,
                        carved_len: end_pos,
                        reason,
                    },
                    None => ValidationOutcome::VerifiedFull {
                        file_type,
                        carved_len: end_pos,
                    },
                });
            }
            _ => {
                return Ok(if local_records.is_empty() {
                    ValidationOutcome::RejectFalsePositive
                } else {
                    ValidationOutcome::PartialTruncated {
                        file_type,
                        carved_len: pos,
                        expected_len: pos + 22,
                        reason: String::from(
                            "ZIP stream overwritten or fragmented before reaching EOCD",
                        ),
                    }
                });
            }
        }
    }
}

// ============================================================================
// 4. PDF (`%PDF-` + Object / Xref Check + `%%EOF`) Validator
// ============================================================================

fn validate_pdf(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut hdr = [0u8; 8];
    if !cursor.read_exact_rel(0, &mut hdr)? || &hdr[0..5] != b"%PDF-" {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }
    if !(hdr[5] == b'1' || hdr[5] == b'2') || hdr[6] != b'.' || !hdr[7].is_ascii_digit() {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    // Stream through PDF in overlapping 4 KiB windows searching for `obj` / `endobj` / `startxref` and `%%EOF`
    let step = 4096usize;
    let overlap = 32usize;
    let mut win = vec![0u8; step + overlap];
    let mut pos = 0u64;
    let mut saw_obj = false;
    let mut saw_startxref = false;
    let mut last_eof_end: Option<u64> = None;

    while pos < cursor.max_len() {
        let remain = (cursor.max_len() - pos) as usize;
        let take = remain.min(win.len());
        if !cursor.read_exact_rel(pos, &mut win[..take])? {
            break;
        }
        let slice = &win[..take];

        if !saw_obj && slice.windows(6).any(|w| w == b"endobj") {
            saw_obj = true;
        }
        if !saw_startxref && slice.windows(9).any(|w| w == b"startxref") {
            saw_startxref = true;
        }

        for (i, w) in slice.windows(5).enumerate() {
            if w == b"%%EOF" {
                let mut end_rel = pos + (i as u64) + 5;
                if cursor.read_byte(end_rel)? == Some(b'\r') {
                    end_rel += 1;
                }
                if cursor.read_byte(end_rel)? == Some(b'\n') {
                    end_rel += 1;
                }
                last_eof_end = Some(end_rel);

                // Check if immediately followed by an incremental PDF update revision (`0..9` or `%`);
                // if followed by NUL padding or non-PDF bytes, stop cleanly right at this `%%EOF`!
                let next_b = cursor.read_byte(end_rel)?.unwrap_or(0);
                let continues_revision = next_b.is_ascii_digit() || next_b == b'%';
                if !continues_revision {
                    return Ok(if saw_obj && saw_startxref {
                        ValidationOutcome::VerifiedFull {
                            file_type: CarvedFileType::Pdf,
                            carved_len: end_rel,
                        }
                    } else {
                        ValidationOutcome::CarvedConflict {
                            file_type: CarvedFileType::Pdf,
                            carved_len: end_rel,
                            reason: String::from(
                                "PDF reached %%EOF without complete endobj/startxref structure",
                            ),
                        }
                    });
                }
            }
        }

        if take <= step {
            break;
        }
        pos += step as u64;
    }

    if let Some(end_rel) = last_eof_end {
        return Ok(if saw_obj && saw_startxref {
            ValidationOutcome::VerifiedFull {
                file_type: CarvedFileType::Pdf,
                carved_len: end_rel,
            }
        } else {
            ValidationOutcome::CarvedConflict {
                file_type: CarvedFileType::Pdf,
                carved_len: end_rel,
                reason: String::from("PDF reached %%EOF without valid object/xref structure"),
            }
        });
    }

    Ok(if saw_obj {
        ValidationOutcome::PartialTruncated {
            file_type: CarvedFileType::Pdf,
            carved_len: cursor.max_len(),
            expected_len: cursor.max_len().saturating_add(16),
            reason: String::from("PDF hit max_carve_size or EOF before %%EOF"),
        }
    } else {
        ValidationOutcome::RejectFalsePositive
    })
}

// ============================================================================
// 5. MP4 (`ftyp` + Top-Level Atom `moov`, `mdat`, etc. Size-Chain Validator)
// ============================================================================

fn is_known_mp4_top_atom(fourcc: &[u8; 4]) -> bool {
    matches!(
        fourcc,
        b"ftyp"
            | b"styp"
            | b"pdin"
            | b"moov"
            | b"moof"
            | b"mfra"
            | b"mdat"
            | b"free"
            | b"skip"
            | b"wide"
            | b"meta"
            | b"uuid"
            | b"udta"
            | b"edts"
    )
}

fn validate_mp4(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut first_hdr = [0u8; 8];
    if !cursor.read_exact_rel(0, &mut first_hdr)? || &first_hdr[4..8] != b"ftyp" {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let ftyp_size = u64::from(u32::from_be_bytes([
        first_hdr[0],
        first_hdr[1],
        first_hdr[2],
        first_hdr[3],
    ]));
    if !(16..=4096).contains(&ftyp_size)
        || !ftyp_size.is_multiple_of(4)
        || ftyp_size > cursor.max_len()
    {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let mut pos = ftyp_size;
    let mut saw_moov = false;
    let mut saw_mdat_or_moof = false;
    let mut atoms_count = 1u32;

    while pos < cursor.max_len() {
        let mut hdr = [0u8; 8];
        if !cursor.read_exact_rel(pos, &mut hdr)? {
            break;
        }

        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let fourcc = [hdr[4], hdr[5], hdr[6], hdr[7]];

        if !is_known_mp4_top_atom(&fourcc) {
            // Reached unallocated slack / next disk data after consuming complete MP4 atoms!
            break;
        }

        let atom_size: u64 = if size32 == 1 {
            let mut ext64 = [0u8; 8];
            if !cursor.read_exact_rel(pos + 8, &mut ext64)? {
                return Ok(ValidationOutcome::PartialTruncated {
                    file_type: CarvedFileType::Mp4,
                    carved_len: cursor.max_len(),
                    expected_len: pos + 16,
                    reason: String::from("MP4 truncated reading 64-bit atom largesize"),
                });
            }
            let sz = u64::from_be_bytes(ext64);
            if sz < 16 {
                return Ok(ValidationOutcome::CarvedConflict {
                    file_type: CarvedFileType::Mp4,
                    carved_len: pos,
                    reason: format!("invalid MP4 64-bit atom size {sz} (< 16)"),
                });
            }
            sz
        } else if size32 >= 8 {
            u64::from(size32)
        } else {
            // `size32 < 8` (including `0`) on a known fourcc -> invalid/corrupt size chain
            return Ok(ValidationOutcome::CarvedConflict {
                file_type: CarvedFileType::Mp4,
                carved_len: pos,
                reason: format!(
                    "MP4 atom '{}' declared invalid size {size32}",
                    String::from_utf8_lossy(&fourcc)
                ),
            });
        };

        let next_pos = pos.saturating_add(atom_size);
        if next_pos > cursor.max_len() {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: CarvedFileType::Mp4,
                carved_len: cursor.max_len(),
                expected_len: next_pos,
                reason: format!(
                    "MP4 atom '{}' ({atom_size} bytes) exceeded max_carve_size or EOF",
                    String::from_utf8_lossy(&fourcc)
                ),
            });
        }

        if &fourcc == b"moov" {
            saw_moov = true;
        }
        if &fourcc == b"mdat" || &fourcc == b"moof" {
            saw_mdat_or_moof = true;
        }

        atoms_count += 1;
        pos = next_pos;
    }

    if atoms_count < 2 {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    if saw_moov && saw_mdat_or_moof {
        Ok(ValidationOutcome::VerifiedFull {
            file_type: CarvedFileType::Mp4,
            carved_len: pos,
        })
    } else {
        Ok(ValidationOutcome::CarvedConflict {
            file_type: CarvedFileType::Mp4,
            carved_len: pos,
            reason: format!(
                "MP4 atom chain incomplete at offset {pos} (saw_moov={saw_moov}, saw_mdat={saw_mdat_or_moof})"
            ),
        })
    }
}
