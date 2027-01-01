#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use forensic_core::{BlockDevice, CoreResult, ForensicError, ReadStatus};

/// Default logical sector size used for regular disk image files unless specified otherwise.
pub const DEFAULT_FILE_SECTOR_SIZE: u32 = 512;

/// Strictly read-only [`BlockDevice`] backed by a regular file (`.dd`, `.img`, `.raw`, or arbitrary test image).
///
/// Works safely on all host file systems and supports arbitrary file lengths (including sizes not divisible by 512 or 4096).
pub struct FileBlockDevice {
    file: File,
    #[cfg(not(any(windows, unix)))]
    fallback_lock: std::sync::Mutex<()>,
    path: PathBuf,
    canonical_path: Option<PathBuf>,
    device_id: String,
    size_bytes: u64,
    sector_size: u32,
}

impl FileBlockDevice {
    /// Opens `path` strictly in read-only mode (`O_RDONLY` / `GENERIC_READ`) with 512-byte logical sector size.
    pub fn open(path: &Path) -> CoreResult<Self> {
        Self::open_with_sector_size(path, DEFAULT_FILE_SECTOR_SIZE)
    }

    /// Opens `path` strictly in read-only mode with a custom logical `sector_size`.
    pub fn open_with_sector_size(path: &Path, sector_size: u32) -> CoreResult<Self> {
        if sector_size == 0 {
            return Err(ForensicError::InvalidParameter {
                reason: String::from("sector_size must be greater than zero"),
            });
        }

        let file = OpenOptions::new()
            .read(true)
            .write(false)
            .create(false)
            .open(path)?;

        let metadata = file.metadata()?;
        if metadata.is_dir() {
            return Err(ForensicError::InvalidParameter {
                reason: format!("expected image file, found directory: '{}'", path.display()),
            });
        }

        let size_bytes = metadata.len();
        let canonical_path = std::fs::canonicalize(path).ok();
        let device_id = canonical_path
            .as_ref()
            .unwrap_or(&path.to_path_buf())
            .display()
            .to_string();

        Ok(Self {
            file,
            #[cfg(not(any(windows, unix)))]
            fallback_lock: std::sync::Mutex::new(()),
            path: path.to_path_buf(),
            canonical_path,
            device_id,
            size_bytes,
            sector_size,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn canonical_path(&self) -> Option<&Path> {
        self.canonical_path.as_deref()
    }

    fn positional_read(&self, mut offset: u64, mut dst: &mut [u8]) -> std::io::Result<usize> {
        let mut total_read = 0usize;

        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            while !dst.is_empty() {
                match self.file.seek_read(dst, offset) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_read = total_read.saturating_add(n);
                        offset = offset.saturating_add(n as u64);
                        dst = &mut dst[n..];
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            while !dst.is_empty() {
                match self.file.read_at(dst, offset) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_read = total_read.saturating_add(n);
                        offset = offset.saturating_add(n as u64);
                        dst = &mut dst[n..];
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
        }

        #[cfg(not(any(windows, unix)))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let _guard = self
                .fallback_lock
                .lock()
                .map_err(|_| std::io::Error::other("FileBlockDevice mutex poisoned"))?;
            let mut handle = &self.file;
            handle.seek(SeekFrom::Start(offset))?;
            while !dst.is_empty() {
                match handle.read(dst) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_read = total_read.saturating_add(n);
                        let _ = offset.saturating_add(n as u64);
                        dst = &mut dst[n..];
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
        }

        Ok(total_read)
    }
}

impl BlockDevice for FileBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        if offset >= self.size_bytes {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let remaining = self.size_bytes - offset;
        let max_to_read = (buf.len() as u64).min(remaining) as usize;
        let bytes_read = self.positional_read(offset, &mut buf[..max_to_read])?;

        if bytes_read == 0 {
            Ok(ReadStatus::Eof)
        } else if bytes_read == buf.len() {
            Ok(ReadStatus::Full)
        } else {
            Ok(ReadStatus::Partial { bytes_read })
        }
    }
}

struct SplitSegment {
    logical_start: u64,
    len: u64,
    dev: FileBlockDevice,
}

/// Read-only [`BlockDevice`] concatenating split RAW image segments (`.001`, `.002`, `.003`... or `.000`, `.001`...).
pub struct MultiSegmentFileDevice {
    segments: Vec<SplitSegment>,
    device_id: String,
    total_size_bytes: u64,
    sector_size: u32,
}

impl MultiSegmentFileDevice {
    /// Checks whether `path` ends with `.001` or `.000` AND has at least one subsequent segment (`.002` or `.001`).
    pub fn is_split_raw_first_segment(path: &Path) -> bool {
        Self::discover_split_paths(path).len() > 1
    }

    /// Discovers contiguous numeric split segments (`.001`, `.002`, ... or `.000`, `.001`, ...) starting at `first_path`.
    pub fn discover_split_paths(first_path: &Path) -> Vec<PathBuf> {
        let Some(ext) = first_path.extension().and_then(|e| e.to_str()) else {
            return vec![first_path.to_path_buf()];
        };
        if ext.len() != 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
            return vec![first_path.to_path_buf()];
        }
        let Ok(start_idx) = ext.parse::<usize>() else {
            return vec![first_path.to_path_buf()];
        };
        if start_idx > 1 {
            return vec![first_path.to_path_buf()];
        }

        let base = first_path.with_extension("");
        let mut paths = vec![first_path.to_path_buf()];
        for idx in (start_idx + 1)..=9999 {
            let mut os = base.as_os_str().to_os_string();
            os.push(format!(".{idx:03}"));
            let candidate = PathBuf::from(os);
            if candidate.is_file() {
                paths.push(candidate);
            } else {
                break;
            }
        }
        paths
    }

    /// Opens all contiguous split segments starting at `first_path` strictly read-only.
    pub fn open(first_path: &Path) -> CoreResult<Self> {
        let paths = Self::discover_split_paths(first_path);
        let mut segments = Vec::with_capacity(paths.len());
        let mut logical_cursor = 0u64;

        for p in &paths {
            let dev = FileBlockDevice::open(p)?;
            let len = dev.size_bytes();
            segments.push(SplitSegment {
                logical_start: logical_cursor,
                len,
                dev,
            });
            logical_cursor = logical_cursor.saturating_add(len);
        }

        let device_id = segments
            .first()
            .map(|s| s.dev.device_id().to_string())
            .unwrap_or_else(|| first_path.display().to_string());

        Ok(Self {
            segments,
            device_id,
            total_size_bytes: logical_cursor,
            sector_size: DEFAULT_FILE_SECTOR_SIZE,
        })
    }
}

impl BlockDevice for MultiSegmentFileDevice {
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
            let Some(seg) = self.segments.iter().find(|s| {
                s.len > 0 && cur_off >= s.logical_start && cur_off < s.logical_start + s.len
            }) else {
                break;
            };

            let in_seg_off = cur_off - seg.logical_start;
            let can_take = ((seg.len - in_seg_off) as usize).min(max_avail - copied);
            match seg
                .dev
                .read_at(in_seg_off, &mut buf[copied..copied + can_take])?
            {
                ReadStatus::Full => {
                    copied += can_take;
                }
                ReadStatus::Partial { bytes_read } => {
                    copied += bytes_read;
                    if bytes_read < can_take {
                        break;
                    }
                }
                ReadStatus::Eof => break,
                ReadStatus::BadSector {
                    readable_bytes,
                    bad_ranges,
                } => {
                    let shifted = bad_ranges
                        .into_iter()
                        .map(|r| {
                            forensic_core::ByteRange::new(
                                seg.logical_start.saturating_add(r.offset),
                                r.len,
                            )
                        })
                        .collect();
                    return Ok(ReadStatus::BadSector {
                        readable_bytes: copied + readable_bytes,
                        bad_ranges: shifted,
                    });
                }
            }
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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn multi_segment_file_device_concatenates_001_002_003_seamlessly(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let p1 = tmp.path().join("case.dd.001");
        let p2 = tmp.path().join("case.dd.002");
        let p3 = tmp.path().join("case.dd.003");
        std::fs::write(&p1, vec![0x11u8; 1024])?;
        std::fs::write(&p2, vec![0x22u8; 1024])?;
        std::fs::write(&p3, vec![0x33u8; 512])?;

        assert!(MultiSegmentFileDevice::is_split_raw_first_segment(&p1));
        let dev = MultiSegmentFileDevice::open(&p1)?;
        assert_eq!(dev.size_bytes(), 2560);

        let mut cross = vec![0u8; 1200];
        assert_eq!(dev.read_at(900, &mut cross)?, ReadStatus::Full);
        assert!(cross[..124].iter().all(|&b| b == 0x11));
        assert!(cross[124..1148].iter().all(|&b| b == 0x22));
        assert!(cross[1148..1200].iter().all(|&b| b == 0x33));
        Ok(())
    }
}
