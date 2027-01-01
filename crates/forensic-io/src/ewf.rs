#![forbid(unsafe_code)]

//! Pure-Rust read-only Expert Witness Compression Format v1 (`.E01`, `.E02`, ...) [`BlockDevice`].
//!
//! Operates 100% in safe Rust (`MIT OR Apache-2.0`) using `flate2` zlib decompression without
//! linking external `libewf` (LGPLv3+) C libraries.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use flate2::read::ZlibDecoder;
use forensic_core::{BlockDevice, CoreResult, ForensicError, ReadStatus};

use crate::file_device::FileBlockDevice;

/// 8-byte EVF v1 magic signature (`"EVF\x09\x0d\x0a\xff\x00"`).
pub const EVF_V1_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00];

const EWF_FILE_HEADER_LEN: u64 = 13;
const EWF_SECTION_HEADER_LEN: u64 = 76;
const MAX_EWF_SEGMENTS: usize = 2048;
const MAX_EWF_CHUNK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct EwfChunkEntry {
    segment_idx: usize,
    file_offset: u64,
    bound_len: usize,
    is_compressed: bool,
}

struct CachedChunk {
    chunk_idx: usize,
    data: Vec<u8>,
}

/// Read-only [`BlockDevice`] decoding single or multi-segment `.E01` (EWF v1) forensic images.
pub struct PureRustEwfDevice {
    segments: Vec<FileBlockDevice>,
    device_id: String,
    sector_size: u32,
    chunk_size_bytes: usize,
    total_size_bytes: u64,
    chunks: Vec<EwfChunkEntry>,
    cache: Mutex<Option<CachedChunk>>,
}

impl PureRustEwfDevice {
    /// Checks whether `path` starts with the 8-byte `EVF\x09\x0d\x0a\xff\x00` signature.
    pub fn is_ewf_file(path: &Path) -> CoreResult<bool> {
        let mut f = match File::open(path) {
            Ok(file) => file,
            Err(_) => return Ok(false),
        };
        let mut sig = [0u8; 8];
        match f.read_exact(&mut sig) {
            Ok(()) => Ok(sig == EVF_V1_SIGNATURE),
            Err(_) => Ok(false),
        }
    }

    /// Discovers ordered `.E01`, `.E02` .. `.E99`, `.EAA` .. `.EZZ` segment paths starting at `first_path`.
    pub fn discover_segment_paths(first_path: &Path) -> Vec<PathBuf> {
        let Some(ext) = first_path.extension().and_then(|e| e.to_str()) else {
            return vec![first_path.to_path_buf()];
        };
        let is_lower = ext.chars().next().is_some_and(char::is_lowercase);
        let prefix_char = if is_lower { 'e' } else { 'E' };
        let stem_path = first_path.with_extension("");

        if !ext.eq_ignore_ascii_case("e01") {
            return vec![first_path.to_path_buf()];
        }

        let mut paths = vec![first_path.to_path_buf()];
        for idx in 2..=MAX_EWF_SEGMENTS {
            let next_ext = format_ewf_extension(prefix_char, idx, is_lower);
            let mut os = stem_path.as_os_str().to_os_string();
            os.push(".");
            os.push(&next_ext);
            let candidate = PathBuf::from(os);
            if candidate.is_file() {
                paths.push(candidate);
            } else {
                break;
            }
        }
        paths
    }

    /// Opens a `.E01` segment chain strictly read-only and parses all volume & chunk offset tables.
    pub fn open(first_path: &Path) -> CoreResult<Self> {
        let seg_paths = Self::discover_segment_paths(first_path);
        let mut segments = Vec::with_capacity(seg_paths.len());
        for p in &seg_paths {
            segments.push(FileBlockDevice::open(p)?);
        }

        let device_id = segments
            .first()
            .map(|s| s.device_id().to_string())
            .unwrap_or_else(|| first_path.display().to_string());

        let mut bytes_per_sector: u32 = 512;
        let mut sectors_per_chunk: u32 = 64;
        let mut total_sectors: Option<u64> = None;
        let mut expected_chunks: Option<u32> = None;
        let mut chunks: Vec<EwfChunkEntry> = Vec::new();

        for (seg_idx, seg_dev) in segments.iter().enumerate() {
            let seg_len = seg_dev.size_bytes();
            if seg_len < EWF_FILE_HEADER_LEN + EWF_SECTION_HEADER_LEN {
                return Err(ForensicError::CorruptedMetadata {
                    reason: format!(
                        "EWF segment #{} is too small ({seg_len} bytes)",
                        seg_idx + 1
                    ),
                });
            }

            let mut hdr = [0u8; 13];
            read_exact_dev(seg_dev, 0, &mut hdr)?;
            if hdr[0..8] != EVF_V1_SIGNATURE {
                return Err(ForensicError::CorruptedMetadata {
                    reason: format!("EWF segment #{} missing EVF v1 signature", seg_idx + 1),
                });
            }

            let mut sec_off = EWF_FILE_HEADER_LEN;
            let mut last_sectors_end: Option<u64> = None;
            let mut saw_table_for_current_sectors = false;
            let mut safety_hops = 0usize;

            while sec_off + EWF_SECTION_HEADER_LEN <= seg_len && safety_hops < 65_536 {
                safety_hops += 1;
                let mut shdr = [0u8; 76];
                read_exact_dev(seg_dev, sec_off, &mut shdr)?;

                let raw_type = &shdr[0..16];
                let nul_pos = raw_type.iter().position(|&b| b == 0).unwrap_or(16);
                let sec_type = std::str::from_utf8(&raw_type[..nul_pos])
                    .unwrap_or("")
                    .trim();
                let next_off = u64::from_le_bytes([
                    shdr[16], shdr[17], shdr[18], shdr[19], shdr[20], shdr[21], shdr[22], shdr[23],
                ]);
                let sec_size = u64::from_le_bytes([
                    shdr[24], shdr[25], shdr[26], shdr[27], shdr[28], shdr[29], shdr[30], shdr[31],
                ]);

                match sec_type {
                    "volume" | "disk" | "data" if total_sectors.is_none() => {
                        let body_off = sec_off + EWF_SECTION_HEADER_LEN;
                        let avail = seg_len.saturating_sub(body_off).min(94) as usize;
                        if avail >= 20 {
                            let mut vbuf = vec![0u8; avail];
                            read_exact_dev(seg_dev, body_off, &mut vbuf)?;
                            let c_cnt = u32::from_le_bytes([vbuf[4], vbuf[5], vbuf[6], vbuf[7]]);
                            let spc = u32::from_le_bytes([vbuf[8], vbuf[9], vbuf[10], vbuf[11]]);
                            let bps = u32::from_le_bytes([vbuf[12], vbuf[13], vbuf[14], vbuf[15]]);
                            if (512..=65_536).contains(&bps) && spc > 0 {
                                bytes_per_sector = bps;
                                sectors_per_chunk = spc;
                                if c_cnt > 0 {
                                    expected_chunks = Some(c_cnt);
                                }
                                let max_from_chunks =
                                    u64::from(c_cnt).saturating_mul(u64::from(spc));
                                let sec_u64 = if avail >= 24 {
                                    u64::from_le_bytes([
                                        vbuf[16], vbuf[17], vbuf[18], vbuf[19], vbuf[20], vbuf[21],
                                        vbuf[22], vbuf[23],
                                    ])
                                } else {
                                    u64::from(u32::from_le_bytes([
                                        vbuf[16], vbuf[17], vbuf[18], vbuf[19],
                                    ]))
                                };
                                if sec_u64 > 0
                                    && (max_from_chunks == 0 || sec_u64 <= max_from_chunks)
                                {
                                    total_sectors = Some(sec_u64);
                                } else {
                                    let sec_u32 = u64::from(u32::from_le_bytes([
                                        vbuf[16], vbuf[17], vbuf[18], vbuf[19],
                                    ]));
                                    if sec_u32 > 0 {
                                        total_sectors = Some(sec_u32);
                                    } else if max_from_chunks > 0 {
                                        total_sectors = Some(max_from_chunks);
                                    }
                                }
                            }
                        }
                    }
                    "sectors" => {
                        let end_bound = if sec_size > EWF_SECTION_HEADER_LEN {
                            sec_off.saturating_add(sec_size).min(seg_len)
                        } else if next_off > sec_off {
                            next_off.min(seg_len)
                        } else {
                            seg_len
                        };
                        last_sectors_end = Some(end_bound);
                        saw_table_for_current_sectors = false;
                    }
                    "table" | "table2" => {
                        // Skip mirror `table2` if we already parsed primary `table` for this sectors block
                        if sec_type == "table2" && saw_table_for_current_sectors {
                            // already parsed primary table
                        } else {
                            let body_off = sec_off + EWF_SECTION_HEADER_LEN;
                            if body_off + 24 <= seg_len {
                                let mut thdr = [0u8; 24];
                                read_exact_dev(seg_dev, body_off, &mut thdr)?;
                                let entry_count =
                                    u32::from_le_bytes([thdr[0], thdr[1], thdr[2], thdr[3]])
                                        as usize;
                                let base_off = u64::from_le_bytes([
                                    thdr[8], thdr[9], thdr[10], thdr[11], thdr[12], thdr[13],
                                    thdr[14], thdr[15],
                                ]);
                                let arr_bytes = entry_count.saturating_mul(4);
                                let arr_off = body_off + 24;
                                if entry_count > 0 && arr_off + (arr_bytes as u64) <= seg_len {
                                    let mut raw_entries = vec![0u8; arr_bytes];
                                    read_exact_dev(seg_dev, arr_off, &mut raw_entries)?;

                                    let chunk_plain = (bytes_per_sector as usize)
                                        .saturating_mul(sectors_per_chunk as usize)
                                        .max(512);
                                    let max_chunk_disk =
                                        (chunk_plain + 4096).min(MAX_EWF_CHUNK_BYTES);

                                    let mut parsed_offs: Vec<(u64, bool)> =
                                        Vec::with_capacity(entry_count);
                                    for &[b0, b1, b2, b3] in raw_entries.as_chunks::<4>().0 {
                                        let v = u32::from_le_bytes([b0, b1, b2, b3]);
                                        let comp = (v & 0x8000_0000) != 0;
                                        let rel = u64::from(v & 0x7FFF_FFFF);
                                        parsed_offs.push((base_off.saturating_add(rel), comp));
                                    }

                                    let fallback_end = last_sectors_end
                                        .filter(|&e| {
                                            parsed_offs.last().is_some_and(|&(lo, _)| e > lo)
                                        })
                                        .unwrap_or_else(|| {
                                            if sec_off > parsed_offs.last().map_or(0, |&(lo, _)| lo)
                                            {
                                                sec_off
                                            } else if next_off > sec_off {
                                                next_off.min(seg_len)
                                            } else {
                                                seg_len
                                            }
                                        });

                                    for idx in 0..parsed_offs.len() {
                                        let (c_off, is_comp) = parsed_offs[idx];
                                        let next_c_off = if idx + 1 < parsed_offs.len() {
                                            parsed_offs[idx + 1].0
                                        } else {
                                            fallback_end
                                        };
                                        let span = next_c_off
                                            .saturating_sub(c_off)
                                            .min(max_chunk_disk as u64)
                                            as usize;
                                        let bound_len = if span > 0 {
                                            span
                                        } else {
                                            max_chunk_disk
                                                .min(seg_len.saturating_sub(c_off) as usize)
                                        };
                                        chunks.push(EwfChunkEntry {
                                            segment_idx: seg_idx,
                                            file_offset: c_off,
                                            bound_len,
                                            is_compressed: is_comp,
                                        });
                                    }
                                    saw_table_for_current_sectors = true;
                                }
                            }
                        }
                    }
                    "done" | "next" => break,
                    _ => {}
                }

                if next_off == 0 || next_off <= sec_off {
                    break;
                }
                sec_off = next_off;
            }
        }

        if chunks.is_empty() {
            return Err(ForensicError::CorruptedMetadata {
                reason: String::from("EWF container contains zero sector chunk entries"),
            });
        }

        let chunk_size_bytes =
            (bytes_per_sector as usize).saturating_mul(sectors_per_chunk as usize);
        if chunk_size_bytes == 0 || chunk_size_bytes > MAX_EWF_CHUNK_BYTES {
            return Err(ForensicError::CorruptedMetadata {
                reason: format!("invalid EWF chunk_size_bytes ({chunk_size_bytes})"),
            });
        }

        if let Some(exp) = expected_chunks {
            if chunks.len() > exp as usize {
                chunks.truncate(exp as usize);
            }
        }

        let max_logical = (chunks.len() as u64).saturating_mul(chunk_size_bytes as u64);
        let total_size_bytes = match total_sectors {
            Some(secs) => secs
                .saturating_mul(u64::from(bytes_per_sector))
                .min(max_logical),
            None => max_logical,
        };

        Ok(Self {
            segments,
            device_id,
            sector_size: bytes_per_sector,
            chunk_size_bytes,
            total_size_bytes,
            chunks,
            cache: Mutex::new(None),
        })
    }

    fn decode_chunk(&self, chunk_idx: usize) -> CoreResult<Vec<u8>> {
        let entry = self.chunks.get(chunk_idx).copied().ok_or_else(|| {
            ForensicError::CorruptedMetadata {
                reason: format!("EWF chunk index {chunk_idx} out of bounds"),
            }
        })?;
        let seg = self.segments.get(entry.segment_idx).ok_or_else(|| {
            ForensicError::CorruptedMetadata {
                reason: format!("EWF segment index {} out of bounds", entry.segment_idx),
            }
        })?;

        let chunk_start_logical = (chunk_idx as u64).saturating_mul(self.chunk_size_bytes as u64);
        let expected_plain = (self.total_size_bytes.saturating_sub(chunk_start_logical))
            .min(self.chunk_size_bytes as u64) as usize;

        let avail_in_seg = seg.size_bytes().saturating_sub(entry.file_offset) as usize;
        let to_read = entry.bound_len.min(avail_in_seg);
        if to_read == 0 {
            return Err(ForensicError::CorruptedMetadata {
                reason: format!("EWF chunk {chunk_idx} points past end of segment"),
            });
        }

        let mut raw = vec![0u8; to_read];
        read_exact_dev(seg, entry.file_offset, &mut raw)?;

        if entry.is_compressed {
            let mut decoder = ZlibDecoder::new(&raw[..]);
            let mut out = Vec::with_capacity(expected_plain);
            decoder
                .read_to_end(&mut out)
                .map_err(|e| ForensicError::CorruptedMetadata {
                    reason: format!("EWF zlib decompression failed on chunk {chunk_idx}: {e}"),
                })?;
            if out.len() > expected_plain {
                out.truncate(expected_plain);
            } else if out.len() < expected_plain {
                out.resize(expected_plain, 0u8);
            }
            Ok(out)
        } else {
            // Uncompressed EWF chunk stores raw sector bytes followed by a 4-byte Adler32 checksum
            let take = expected_plain.min(raw.len());
            let mut out = Vec::with_capacity(expected_plain);
            out.extend_from_slice(&raw[..take]);
            if out.len() < expected_plain {
                out.resize(expected_plain, 0u8);
            }
            Ok(out)
        }
    }
}

impl BlockDevice for PureRustEwfDevice {
    fn size_bytes(&self) -> u64 {
        self.total_size_bytes
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        if offset >= self.total_size_bytes {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let max_avail = (self.total_size_bytes - offset).min(buf.len() as u64) as usize;
        let mut copied = 0usize;

        while copied < max_avail {
            let cur_off = offset + copied as u64;
            let chunk_idx = (cur_off / (self.chunk_size_bytes as u64)) as usize;
            let in_chunk_off = (cur_off % (self.chunk_size_bytes as u64)) as usize;

            let mut guard = self.cache.lock().map_err(|_| {
                ForensicError::Io(std::io::Error::other("PureRustEwfDevice cache poisoned"))
            })?;

            let need_load = match guard.as_ref() {
                Some(c) => c.chunk_idx != chunk_idx,
                None => true,
            };
            if need_load {
                let decoded = self.decode_chunk(chunk_idx)?;
                *guard = Some(CachedChunk {
                    chunk_idx,
                    data: decoded,
                });
            }

            let Some(cached) = guard.as_ref() else {
                break;
            };
            if in_chunk_off >= cached.data.len() {
                break;
            }
            let can_take = (cached.data.len() - in_chunk_off).min(max_avail - copied);
            if can_take == 0 {
                break;
            }
            buf[copied..copied + can_take]
                .copy_from_slice(&cached.data[in_chunk_off..in_chunk_off + can_take]);
            copied += can_take;
        }

        if copied == 0 {
            Ok(ReadStatus::Eof)
        } else if copied == buf.len() {
            Ok(ReadStatus::Full)
        } else {
            Ok(ReadStatus::Partial { bytes_read: copied })
        }
    }
}

fn read_exact_dev(dev: &FileBlockDevice, offset: u64, dst: &mut [u8]) -> CoreResult<()> {
    match dev.read_at(offset, dst)? {
        ReadStatus::Full => Ok(()),
        ReadStatus::Partial { bytes_read } => Err(ForensicError::CorruptedMetadata {
            reason: format!(
                "unexpected EOF reading EWF at offset {offset} (wanted {}, got {bytes_read})",
                dst.len()
            ),
        }),
        ReadStatus::Eof => Err(ForensicError::CorruptedMetadata {
            reason: format!("unexpected EOF reading EWF at offset {offset}"),
        }),
        ReadStatus::BadSector { .. } => Err(ForensicError::CorruptedMetadata {
            reason: format!("bad sector reading EWF container at offset {offset}"),
        }),
    }
}

fn format_ewf_extension(prefix_char: char, seg_num: usize, is_lower: bool) -> String {
    if seg_num <= 99 {
        format!("{prefix_char}{seg_num:02}")
    } else {
        // EnCase >99 naming: 100 -> EAA, 101 -> EAB ...
        let n = seg_num - 100;
        let base = if is_lower { b'a' } else { b'A' };
        let c1 = (base + ((n / (26 * 26)) % 26) as u8) as char;
        let c2 = (base + ((n / 26) % 26) as u8) as char;
        let c3 = (base + (n % 26) as u8) as char;
        if n < 26 * 26 {
            format!("{prefix_char}{c2}{c3}")
        } else {
            format!("{c1}{c2}{c3}")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use tempfile::TempDir;

    use super::*;

    fn write_ewf_section_hdr(buf: &mut Vec<u8>, sec_type: &str, next_off: u64, sec_size: u64) {
        let mut hdr = [0u8; 76];
        let tb = sec_type.as_bytes();
        let copy_len = tb.len().min(15);
        hdr[..copy_len].copy_from_slice(&tb[..copy_len]);
        hdr[16..24].copy_from_slice(&next_off.to_le_bytes());
        hdr[24..32].copy_from_slice(&sec_size.to_le_bytes());
        buf.extend_from_slice(&hdr);
    }

    #[test]
    fn pure_rust_ewf_reads_compressed_and_uncompressed_chunks_across_e01_e02(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let e01_path = tmp.path().join("evidence.E01");
        let e02_path = tmp.path().join("evidence.E02");

        // Logical image: 3 chunks * (2 sectors/chunk * 512B) = 3072 bytes
        let mut c0 = vec![0xA1u8; 1024];
        c0[0..12].copy_from_slice(b"CHUNK0_START");
        let mut c1 = vec![0xB2u8; 1024];
        c1[500..512].copy_from_slice(b"CHUNK1_BOUND");
        let mut c2 = vec![0xC3u8; 1024];
        c2[1012..1024].copy_from_slice(b"CHUNK2_FINAL");

        let mut enc0 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc0.write_all(&c0)?;
        let z0 = enc0.finish()?;

        let mut enc2 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc2.write_all(&c2)?;
        let z2 = enc2.finish()?;

        // Segment 1 (.E01): volume + sectors(chunk 0 compressed, chunk 1 uncompressed) + table + next
        let mut s1 = Vec::new();
        s1.extend_from_slice(&EVF_V1_SIGNATURE);
        s1.push(0x01);
        s1.extend_from_slice(&1u16.to_le_bytes());
        s1.extend_from_slice(&0u16.to_le_bytes()); // offset 13

        let vol_off = s1.len() as u64;
        let mut vol_body = [0u8; 94];
        vol_body[0] = 0x01;
        vol_body[4..8].copy_from_slice(&3u32.to_le_bytes()); // 3 chunks total
        vol_body[8..12].copy_from_slice(&2u32.to_le_bytes()); // 2 sectors/chunk
        vol_body[12..16].copy_from_slice(&512u32.to_le_bytes()); // 512B/sector
        vol_body[16..24].copy_from_slice(&6u64.to_le_bytes()); // 6 sectors = 3072B
        let sectors1_off = vol_off + 76 + vol_body.len() as u64;
        write_ewf_section_hdr(&mut s1, "volume", sectors1_off, 76 + vol_body.len() as u64);
        s1.extend_from_slice(&vol_body);

        let c0_off = sectors1_off + 76;
        let c1_off = c0_off + z0.len() as u64;
        let c1_disk_len = c1.len() + 4; // +4B Adler32 trailer
        let table1_off = c1_off + c1_disk_len as u64;
        write_ewf_section_hdr(&mut s1, "sectors", table1_off, table1_off - sectors1_off);
        s1.extend_from_slice(&z0);
        s1.extend_from_slice(&c1);
        s1.extend_from_slice(&0u32.to_le_bytes());

        let mut t1_body = Vec::new();
        t1_body.extend_from_slice(&2u32.to_le_bytes()); // 2 entries
        t1_body.extend_from_slice(&0u32.to_le_bytes());
        t1_body.extend_from_slice(&0u64.to_le_bytes()); // base_offset = 0
        t1_body.extend_from_slice(&0u32.to_le_bytes());
        t1_body.extend_from_slice(&0u32.to_le_bytes());
        t1_body.extend_from_slice(&((c0_off as u32) | 0x8000_0000).to_le_bytes());
        t1_body.extend_from_slice(&(c1_off as u32).to_le_bytes());
        let next_sec_off = table1_off + 76 + t1_body.len() as u64;
        write_ewf_section_hdr(&mut s1, "table", next_sec_off, 76 + t1_body.len() as u64);
        s1.extend_from_slice(&t1_body);
        write_ewf_section_hdr(&mut s1, "next", next_sec_off, 0);
        std::fs::write(&e01_path, &s1)?;

        // Segment 2 (.E02): sectors(chunk 2 compressed) + table (with non-zero base_offset!) + done
        let mut s2 = Vec::new();
        s2.extend_from_slice(&EVF_V1_SIGNATURE);
        s2.push(0x01);
        s2.extend_from_slice(&2u16.to_le_bytes());
        s2.extend_from_slice(&0u16.to_le_bytes());
        let sectors2_off = s2.len() as u64;
        let c2_off = sectors2_off + 76;
        let table2_off = c2_off + z2.len() as u64;
        write_ewf_section_hdr(&mut s2, "sectors", table2_off, table2_off - sectors2_off);
        s2.extend_from_slice(&z2);

        let mut t2_body = Vec::new();
        t2_body.extend_from_slice(&1u32.to_le_bytes());
        t2_body.extend_from_slice(&0u32.to_le_bytes());
        t2_body.extend_from_slice(&80u64.to_le_bytes()); // base_offset = 80
        t2_body.extend_from_slice(&0u32.to_le_bytes());
        t2_body.extend_from_slice(&0u32.to_le_bytes());
        t2_body.extend_from_slice(&(((c2_off - 80) as u32) | 0x8000_0000).to_le_bytes());
        let done_off = table2_off + 76 + t2_body.len() as u64;
        write_ewf_section_hdr(&mut s2, "table", done_off, 76 + t2_body.len() as u64);
        s2.extend_from_slice(&t2_body);
        write_ewf_section_hdr(&mut s2, "done", done_off, 0);
        std::fs::write(&e02_path, &s2)?;

        assert!(PureRustEwfDevice::is_ewf_file(&e01_path)?);
        let dev = PureRustEwfDevice::open(&e01_path)?;
        assert_eq!(dev.size_bytes(), 3072);
        assert_eq!(dev.sector_size(), 512);

        // Cross-chunk & cross-segment read spanning all 3072 bytes!
        let mut full = vec![0u8; 3072];
        assert_eq!(dev.read_at(0, &mut full)?, ReadStatus::Full);
        assert_eq!(&full[0..1024], &c0[..]);
        assert_eq!(&full[1024..2048], &c1[..]);
        assert_eq!(&full[2048..3072], &c2[..]);

        // Unaligned cross-boundary slice read (bytes 1016..2060)
        let mut span = vec![0u8; 1044];
        assert_eq!(dev.read_at(1016, &mut span)?, ReadStatus::Full);
        assert_eq!(&span[..], &full[1016..2060]);

        Ok(())
    }
}
