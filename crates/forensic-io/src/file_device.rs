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
