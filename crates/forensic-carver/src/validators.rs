use forensic_core::{BlockDevice, CoreResult, ReadStatus};
use memchr::memchr;
use serde::{Deserialize, Serialize};

use crate::crc32::Crc32Hasher;
use crate::stage1::SignatureFamily;

const CURSOR_WINDOW_BYTES: usize = 64 * 1024;

/// Final identified carved file format (refining `ZipContainer` into `Zip`, `Docx`, `Xlsx`, `Pptx`, or `Hwpx`,
/// and ISO-BMFF `ftyp` into `Mp4` or `Heic`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CarvedFileType {
    Jpeg,
    Png,
    Zip,
    Docx,
    Xlsx,
    Pptx,
    Hwpx,
    Hwp,
    Pdf,
    Mp4,
    Heic,
    SevenZip,
}

impl CarvedFileType {
    pub const fn extension(&self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Zip => "zip",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Hwpx => "hwpx",
            Self::Hwp => "hwp",
            Self::Pdf => "pdf",
            Self::Mp4 => "mp4",
            Self::Heic => "heic",
            Self::SevenZip => "7z",
        }
    }

    pub const fn discovery_method(&self) -> &'static str {
        match self {
            Self::Jpeg => "Carving_JPEG",
            Self::Png => "Carving_PNG",
            Self::Zip => "Carving_ZIP",
            Self::Docx => "Carving_DOCX",
            Self::Xlsx => "Carving_XLSX",
            Self::Pptx => "Carving_PPTX",
            Self::Hwpx => "Carving_HWPX",
            Self::Hwp => "Carving_HWP",
            Self::Pdf => "Carving_PDF",
            Self::Mp4 => "Carving_MP4",
            Self::Heic => "Carving_HEIC",
            Self::SevenZip => "Carving_7Z",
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
        SignatureFamily::OleCompound => validate_ole_hwp(&mut cursor),
        SignatureFamily::SevenZip => validate_7z(&mut cursor),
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
                } else if name_buf.starts_with(b"ppt/") {
                    file_type = CarvedFileType::Pptx;
                } else if name_buf == b"Contents/header.xml"
                    || name_buf.starts_with(b"Contents/section")
                    || name_buf == b"Contents/content.hpf"
                {
                    file_type = CarvedFileType::Hwpx;
                }

                let data_pos = name_pos + (name_len as u64) + (extra_len as u64);
                if name_buf == b"mimetype" && method == 0 && (7..=64).contains(&comp_size) {
                    let mut mime_buf = [0u8; 64];
                    let mlen = comp_size as usize;
                    if cursor.read_exact_rel(data_pos, &mut mime_buf[..mlen])?
                        && mime_buf[..mlen].windows(7).any(|w| w == b"hwp+zip")
                    {
                        file_type = CarvedFileType::Hwpx;
                    }
                }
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
// 4. PDF (`%PDF-` + Linearized `/L` & Incremental Revision Aware `%%EOF`) Validator
// ============================================================================

/// Extracts the declared total file length `/L <bytes>` from an Adobe Linearized PDF
/// (`Fast Web View`) parameter dictionary within the first 1024 bytes, if present.
fn parse_pdf_linearized_length(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<Option<u64>> {
    let probe_len = (cursor.max_len() as usize).min(1024);
    if probe_len < 32 {
        return Ok(None);
    }
    let mut head = vec![0u8; probe_len];
    if !cursor.read_exact_rel(0, &mut head)? {
        return Ok(None);
    }
    let Some(lin_pos) = head.windows(11).position(|w| w == b"/Linearized") else {
        return Ok(None);
    };
    let tail = &head[lin_pos + 11..];
    // Find `/L` followed by whitespace and digits inside the linearization dictionary
    let mut i = 0usize;
    while i + 2 < tail.len() {
        if tail[i] == b'>' && tail[i + 1] == b'>' {
            break;
        }
        if tail[i] == b'/' && tail[i + 1] == b'L' && tail[i + 2].is_ascii_whitespace() {
            let mut j = i + 2;
            while j < tail.len() && tail[j].is_ascii_whitespace() {
                j += 1;
            }
            let num_start = j;
            while j < tail.len() && tail[j].is_ascii_digit() {
                j += 1;
            }
            if j > num_start {
                if let Ok(s) = std::str::from_utf8(&tail[num_start..j]) {
                    if let Ok(len_val) = s.parse::<u64>() {
                        if len_val >= 64 {
                            return Ok(Some(len_val));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    Ok(None)
}

/// Checks whether the stream after `%%EOF` (skipping up to 512 bytes of PDF whitespace/padding)
/// continues with another object/revision of the *same* PDF (while stopping cleanly before a new `%PDF-`).
fn pdf_continues_after_eof(
    cursor: &mut BoundedStreamCursor<'_>,
    start_rel: u64,
) -> CoreResult<bool> {
    let mut p = start_rel;
    let limit = start_rel.saturating_add(512).min(cursor.max_len());
    while p < limit {
        let Some(b) = cursor.read_byte(p)? else {
            return Ok(false);
        };
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C) {
            p += 1;
        } else {
            break;
        }
    }
    if p >= cursor.max_len() {
        return Ok(false);
    }

    let peek_len = ((cursor.max_len() - p) as usize).min(32);
    let mut peek = vec![0u8; peek_len];
    if !cursor.read_exact_rel(p, &mut peek)? {
        return Ok(false);
    }

    // Never concatenate two adjacent independent PDFs!
    if peek.starts_with(b"%PDF-") {
        return Ok(false);
    }
    if peek[0] == b'%' {
        return Ok(true);
    }
    if peek.starts_with(b"xref") || peek.starts_with(b"trailer") {
        return Ok(true);
    }
    if peek[0].is_ascii_digit() && peek.windows(4).any(|w| w == b" obj") {
        return Ok(true);
    }
    Ok(false)
}

fn validate_pdf(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut hdr = [0u8; 8];
    if !cursor.read_exact_rel(0, &mut hdr)? || &hdr[0..5] != b"%PDF-" {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }
    if !(hdr[5] == b'1' || hdr[5] == b'2') || hdr[6] != b'.' || !hdr[7].is_ascii_digit() {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let linearized_len = parse_pdf_linearized_length(cursor)?;

    // Stream through PDF in overlapping 4 KiB windows searching for `endobj` / `startxref` and `%%EOF`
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
                if last_eof_end.is_some_and(|prev| end_rel <= prev) {
                    continue;
                }
                last_eof_end = Some(end_rel);

                // Linearized PDFs (`Fast Web View`) emit an intermediate `%%EOF` after the first-page xref
                // well before the declared `/L <total_len>` end of file — keep scanning until `expected_len`!
                if let Some(exp_len) = linearized_len {
                    if end_rel.saturating_add(4) < exp_len {
                        continue;
                    }
                    // Reached the declared linearized end-of-file!
                    if end_rel <= exp_len.saturating_add(4) {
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

                // For non-linearized PDFs, skip whitespace after `%%EOF` to detect incremental updates
                // while stopping cleanly before NUL slack, random disk bytes, or an adjacent `%PDF-`.
                if !pdf_continues_after_eof(cursor, end_rel)? {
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

    if let Some(exp_len) = linearized_len {
        if exp_len > cursor.max_len() {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: CarvedFileType::Pdf,
                carved_len: cursor.max_len(),
                expected_len: exp_len,
                reason: format!("Linearized PDF ({exp_len} bytes) exceeded max_carve_size or EOF"),
            });
        }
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
// 5. MP4 & HEIC (`ftyp` + Top-Level ISO-BMFF Atom Size-Chain Validator)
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
            | b"pict"
            | b"uuid"
            | b"udta"
            | b"edts"
    )
}

fn is_heif_brand(brand: &[u8]) -> bool {
    matches!(
        brand,
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"mif1" | b"msf1"
    )
}

fn detect_iso_bmff_file_type(
    cursor: &mut BoundedStreamCursor<'_>,
    ftyp_size: u64,
) -> CoreResult<CarvedFileType> {
    let inspect_len = (ftyp_size as usize).min(256);
    if inspect_len < 12 {
        return Ok(CarvedFileType::Mp4);
    }
    let mut ftyp_buf = vec![0u8; inspect_len];
    if !cursor.read_exact_rel(0, &mut ftyp_buf)? {
        return Ok(CarvedFileType::Mp4);
    }
    if is_heif_brand(&ftyp_buf[8..12]) {
        return Ok(CarvedFileType::Heic);
    }
    let mut off = 16usize;
    while off + 4 <= inspect_len {
        if is_heif_brand(&ftyp_buf[off..off + 4]) {
            return Ok(CarvedFileType::Heic);
        }
        off += 4;
    }
    Ok(CarvedFileType::Mp4)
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

    let container_type = detect_iso_bmff_file_type(cursor, ftyp_size)?;

    let mut pos = ftyp_size;
    let mut saw_moov = false;
    let mut saw_meta = false;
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
            // Reached unallocated slack / next disk data after consuming complete ISO-BMFF atoms!
            break;
        }

        let atom_size: u64 = if size32 == 1 {
            let mut ext64 = [0u8; 8];
            if !cursor.read_exact_rel(pos + 8, &mut ext64)? {
                return Ok(ValidationOutcome::PartialTruncated {
                    file_type: container_type,
                    carved_len: cursor.max_len(),
                    expected_len: pos + 16,
                    reason: String::from("ISO-BMFF truncated reading 64-bit atom largesize"),
                });
            }
            let sz = u64::from_be_bytes(ext64);
            if sz < 16 {
                return Ok(ValidationOutcome::CarvedConflict {
                    file_type: container_type,
                    carved_len: pos,
                    reason: format!("invalid ISO-BMFF 64-bit atom size {sz} (< 16)"),
                });
            }
            sz
        } else if size32 >= 8 {
            u64::from(size32)
        } else {
            // `size32 < 8` (including `0`) on a known fourcc -> invalid/corrupt size chain
            return Ok(ValidationOutcome::CarvedConflict {
                file_type: container_type,
                carved_len: pos,
                reason: format!(
                    "ISO-BMFF atom '{}' declared invalid size {size32}",
                    String::from_utf8_lossy(&fourcc)
                ),
            });
        };

        let next_pos = pos.saturating_add(atom_size);
        if next_pos > cursor.max_len() {
            return Ok(ValidationOutcome::PartialTruncated {
                file_type: container_type,
                carved_len: cursor.max_len(),
                expected_len: next_pos,
                reason: format!(
                    "ISO-BMFF atom '{}' ({atom_size} bytes) exceeded max_carve_size or EOF",
                    String::from_utf8_lossy(&fourcc)
                ),
            });
        }

        if &fourcc == b"moov" {
            saw_moov = true;
        }
        if &fourcc == b"meta" {
            saw_meta = true;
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

    let structurally_complete = match container_type {
        CarvedFileType::Heic => (saw_meta || saw_moov) && saw_mdat_or_moof,
        _ => saw_moov && saw_mdat_or_moof,
    };

    if structurally_complete {
        Ok(ValidationOutcome::VerifiedFull {
            file_type: container_type,
            carved_len: pos,
        })
    } else {
        Ok(ValidationOutcome::CarvedConflict {
            file_type: container_type,
            carved_len: pos,
            reason: format!(
                "ISO-BMFF atom chain incomplete at offset {pos} (saw_moov={saw_moov}, saw_meta={saw_meta}, saw_mdat={saw_mdat_or_moof})"
            ),
        })
    }
}

// ============================================================================
// 6. Hancom HWP v5 (`MS-CFB` OLE2 Header + FAT Allocation + Directory Stream Check)
// ============================================================================

const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const OLE_FREESECT: u32 = 0xFFFF_FFFF;
const OLE_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const OLE_MAX_REGULAR_SEC: u32 = 0xFFFF_FFFA;

fn decode_ole_dir_entry_name(entry: &[u8; 128]) -> Option<String> {
    let byte_len = u16::from_le_bytes([entry[64], entry[65]]) as usize;
    if !(2..=64).contains(&byte_len) || !byte_len.is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::with_capacity(byte_len / 2);
    for &[lo, hi] in entry[..byte_len].as_chunks::<2>().0 {
        let u = u16::from_le_bytes([lo, hi]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units))
}

fn validate_ole_hwp(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut hdr = [0u8; 512];
    if !cursor.read_exact_rel(0, &mut hdr)? || hdr[0..8] != OLE_MAGIC {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let major_ver = u16::from_le_bytes([hdr[26], hdr[27]]);
    let byte_order = u16::from_le_bytes([hdr[28], hdr[29]]);
    let sector_shift = u16::from_le_bytes([hdr[30], hdr[31]]);
    let mini_shift = u16::from_le_bytes([hdr[32], hdr[33]]);

    if byte_order != 0xFFFE
        || !matches!(major_ver, 3 | 4)
        || !matches!(sector_shift, 9 | 12)
        || mini_shift != 6
    {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let sector_size = 1u64 << sector_shift;
    let num_fat_sectors = u32::from_le_bytes([hdr[44], hdr[45], hdr[46], hdr[47]]);
    let first_dir_sec = u32::from_le_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
    let first_difat_sec = u32::from_le_bytes([hdr[68], hdr[69], hdr[70], hdr[71]]);
    let num_difat_sectors = u32::from_le_bytes([hdr[72], hdr[73], hdr[74], hdr[75]]);

    if num_fat_sectors == 0 || num_fat_sectors > 4096 || first_dir_sec > OLE_MAX_REGULAR_SEC {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    // Collect FAT sector IDs from header DIFAT[0..109] + optional DIFAT sector chain
    let mut fat_sec_ids: Vec<u32> = Vec::with_capacity(num_fat_sectors.min(512) as usize);
    let mut max_allocated_sec: u32 = first_dir_sec;

    for i in 0..109usize {
        if fat_sec_ids.len() >= num_fat_sectors as usize {
            break;
        }
        let base = 76 + i * 4;
        let sid = u32::from_le_bytes([hdr[base], hdr[base + 1], hdr[base + 2], hdr[base + 3]]);
        if sid <= OLE_MAX_REGULAR_SEC {
            max_allocated_sec = max_allocated_sec.max(sid);
            fat_sec_ids.push(sid);
        }
    }

    let mut difat_sid = first_difat_sec;
    let mut difat_hops = 0u32;
    let entries_per_difat = ((sector_size / 4) - 1) as usize;
    let mut sec_buf = vec![0u8; sector_size as usize];

    while difat_sid <= OLE_MAX_REGULAR_SEC
        && difat_hops < num_difat_sectors.min(64)
        && fat_sec_ids.len() < num_fat_sectors as usize
    {
        max_allocated_sec = max_allocated_sec.max(difat_sid);
        let off = (u64::from(difat_sid) + 1).saturating_mul(sector_size);
        if !cursor.read_exact_rel(off, &mut sec_buf)? {
            break;
        }
        for i in 0..entries_per_difat {
            if fat_sec_ids.len() >= num_fat_sectors as usize {
                break;
            }
            let base = i * 4;
            let sid = u32::from_le_bytes([
                sec_buf[base],
                sec_buf[base + 1],
                sec_buf[base + 2],
                sec_buf[base + 3],
            ]);
            if sid <= OLE_MAX_REGULAR_SEC {
                max_allocated_sec = max_allocated_sec.max(sid);
                fat_sec_ids.push(sid);
            }
        }
        let next_base = entries_per_difat * 4;
        difat_sid = u32::from_le_bytes([
            sec_buf[next_base],
            sec_buf[next_base + 1],
            sec_buf[next_base + 2],
            sec_buf[next_base + 3],
        ]);
        difat_hops += 1;
    }

    if fat_sec_ids.is_empty() {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    // Walk FAT sectors to find highest allocated sector ID and look up next directory sectors
    let entries_per_fat = (sector_size / 4) as u32;
    let mut truncated_reading_fat = false;
    let mut first_fat_map: Vec<u32> = Vec::new();

    for (fat_idx, &fat_sid) in fat_sec_ids.iter().enumerate() {
        let fat_off = (u64::from(fat_sid) + 1).saturating_mul(sector_size);
        if !cursor.read_exact_rel(fat_off, &mut sec_buf)? {
            truncated_reading_fat = true;
            break;
        }
        for slot in 0..entries_per_fat {
            let b = (slot as usize) * 4;
            let val =
                u32::from_le_bytes([sec_buf[b], sec_buf[b + 1], sec_buf[b + 2], sec_buf[b + 3]]);
            if fat_idx == 0 {
                first_fat_map.push(val);
            }
            if val != OLE_FREESECT {
                let represented_sid = (fat_idx as u32)
                    .saturating_mul(entries_per_fat)
                    .saturating_add(slot);
                max_allocated_sec = max_allocated_sec.max(represented_sid);
                if val <= OLE_MAX_REGULAR_SEC {
                    max_allocated_sec = max_allocated_sec.max(val);
                }
            }
        }
    }

    // Inspect directory sector chain (up to 16 sectors) to verify Hancom HWP v5 streams (`FileHeader`, `DocInfo`/`BodyText`)
    let mut saw_hwp_file_header = false;
    let mut saw_hwp_body_or_docinfo = false;
    let mut dir_sid = first_dir_sec;
    let mut dir_hops = 0u32;

    while dir_sid <= OLE_MAX_REGULAR_SEC && dir_hops < 16 {
        let dir_off = (u64::from(dir_sid) + 1).saturating_mul(sector_size);
        if !cursor.read_exact_rel(dir_off, &mut sec_buf)? {
            break;
        }
        for entry_arr in sec_buf.as_chunks::<128>().0 {
            let obj_type = entry_arr[66];
            if !matches!(obj_type, 1 | 2 | 5) {
                continue;
            }
            if let Some(name) = decode_ole_dir_entry_name(entry_arr) {
                if name == "FileHeader" || name.contains("HwpSummaryInformation") {
                    saw_hwp_file_header = true;
                }
                if matches!(
                    name.as_str(),
                    "BodyText" | "DocInfo" | "ViewText" | "PrvText" | "PrvImage"
                ) {
                    saw_hwp_body_or_docinfo = true;
                }
            }
        }

        dir_sid = match first_fat_map.get(dir_sid as usize).copied() {
            Some(next) if next <= OLE_MAX_REGULAR_SEC && next != dir_sid => next,
            _ => OLE_ENDOFCHAIN,
        };
        dir_hops += 1;
    }

    if !saw_hwp_file_header && !saw_hwp_body_or_docinfo {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let expected_len = (u64::from(max_allocated_sec) + 2).saturating_mul(sector_size);
    if truncated_reading_fat || expected_len > cursor.max_len() {
        return Ok(ValidationOutcome::PartialTruncated {
            file_type: CarvedFileType::Hwp,
            carved_len: cursor.max_len(),
            expected_len: expected_len.max(cursor.max_len().saturating_add(sector_size)),
            reason: format!(
                "HWP OLE2 container ({expected_len} bytes) exceeded max_carve_size or EOF"
            ),
        });
    }

    if saw_hwp_file_header && saw_hwp_body_or_docinfo {
        Ok(ValidationOutcome::VerifiedFull {
            file_type: CarvedFileType::Hwp,
            carved_len: expected_len,
        })
    } else {
        Ok(ValidationOutcome::CarvedConflict {
            file_type: CarvedFileType::Hwp,
            carved_len: expected_len,
            reason: String::from(
                "HWP OLE2 directory missing companion BodyText/DocInfo or FileHeader stream",
            ),
        })
    }
}

// ============================================================================
// 7. 7-Zip Archive (`37 7A BC AF 27 1C` + StartHeader CRC32 + NextHeader CRC32)
// ============================================================================

const SEVEN_ZIP_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

fn validate_7z(cursor: &mut BoundedStreamCursor<'_>) -> CoreResult<ValidationOutcome> {
    let mut sig_hdr = [0u8; 32];
    if !cursor.read_exact_rel(0, &mut sig_hdr)? || sig_hdr[0..6] != SEVEN_ZIP_MAGIC {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let major_ver = sig_hdr[6];
    let minor_ver = sig_hdr[7];
    if major_ver != 0 || minor_ver > 16 {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let start_header_crc = u32::from_le_bytes([sig_hdr[8], sig_hdr[9], sig_hdr[10], sig_hdr[11]]);
    let mut start_crc_hasher = Crc32Hasher::new();
    start_crc_hasher.update(&sig_hdr[12..32]);
    if start_crc_hasher.finalize() != start_header_crc {
        // Random 6-byte magic collision in raw disk sectors -> reject cleanly
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let next_header_offset = u64::from_le_bytes([
        sig_hdr[12],
        sig_hdr[13],
        sig_hdr[14],
        sig_hdr[15],
        sig_hdr[16],
        sig_hdr[17],
        sig_hdr[18],
        sig_hdr[19],
    ]);
    let next_header_size = u64::from_le_bytes([
        sig_hdr[20],
        sig_hdr[21],
        sig_hdr[22],
        sig_hdr[23],
        sig_hdr[24],
        sig_hdr[25],
        sig_hdr[26],
        sig_hdr[27],
    ]);
    let next_header_crc = u32::from_le_bytes([sig_hdr[28], sig_hdr[29], sig_hdr[30], sig_hdr[31]]);

    if next_header_size == 0 && next_header_offset > 0 {
        return Ok(ValidationOutcome::RejectFalsePositive);
    }

    let Some(next_hdr_pos) = 32u64.checked_add(next_header_offset) else {
        return Ok(ValidationOutcome::RejectFalsePositive);
    };
    let Some(total_len) = next_hdr_pos.checked_add(next_header_size) else {
        return Ok(ValidationOutcome::RejectFalsePositive);
    };

    if total_len > cursor.max_len() {
        return Ok(ValidationOutcome::PartialTruncated {
            file_type: CarvedFileType::SevenZip,
            carved_len: cursor.max_len(),
            expected_len: total_len,
            reason: format!("7z archive ({total_len} bytes) exceeded max_carve_size or EOF"),
        });
    }

    let mut next_crc_hasher = Crc32Hasher::new();
    if !cursor.update_crc32_range(next_hdr_pos, next_header_size, &mut next_crc_hasher)? {
        return Ok(ValidationOutcome::PartialTruncated {
            file_type: CarvedFileType::SevenZip,
            carved_len: cursor.max_len(),
            expected_len: total_len,
            reason: String::from("7z truncated reading trailing NextHeader metadata"),
        });
    }

    let actual_next_crc = next_crc_hasher.finalize();
    if actual_next_crc == next_header_crc {
        Ok(ValidationOutcome::VerifiedFull {
            file_type: CarvedFileType::SevenZip,
            carved_len: total_len,
        })
    } else {
        Ok(ValidationOutcome::CarvedConflict {
            file_type: CarvedFileType::SevenZip,
            carved_len: total_len,
            reason: format!(
                "7z NextHeader CRC32 mismatch (stored=0x{next_header_crc:08X}, computed=0x{actual_next_crc:08X})"
            ),
        })
    }
}
