use std::fs::File;
use std::sync::Mutex;

use forensic_core::{BlockDevice, ByteRange, CoreResult, ForensicError, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::buffer::{AlignedBuffer, PAGE_ALIGNMENT};
use crate::cloner::TargetDeviceIdentity;
use crate::error::{IoError, IoResult};

/// Summary information discovered during OS physical disk enumeration.
///
/// Covers:
/// - Windows: `\\.\PhysicalDriveN`
/// - Linux: `/dev/sdX`, `/dev/mmcblkX`, `/dev/nvmeXnY`, `/dev/vdX`
/// - macOS: `/dev/rdiskN`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDiskInfo {
    pub device_path: String,
    pub model: String,
    pub serial: Option<String>,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub is_removable: bool,
}

impl RawDiskInfo {
    /// Converts enumerated disk metadata into a [`TargetDeviceIdentity`] for clone fingerprint generation.
    pub fn to_target_identity(&self) -> TargetDeviceIdentity {
        TargetDeviceIdentity {
            device_id: self.device_path.clone(),
            model: self.model.clone(),
            size_bytes: self.size_bytes,
            serial: self.serial.clone(),
        }
    }
}

/// Kernel-verified OS write-protection status probed independently from user checkboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsWriteProtectionStatus {
    /// OS kernel explicitly reported media/device is write-protected (`ERROR_WRITE_PROTECT` / `ro=1`).
    KernelVerifiedReadOnly,
    /// OS kernel explicitly reported media/device accepts writes (no active hardware/OS write block).
    WritableMedia,
    /// Source is a regular image file, or OS query was unavailable (e.g. non-physical path or access denied).
    NonPhysicalFileOrUnavailable,
}

impl OsWriteProtectionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelVerifiedReadOnly => "kernel_verified_readonly",
            Self::WritableMedia => "writable_media",
            Self::NonPhysicalFileOrUnavailable => "non_physical_or_unavailable",
        }
    }
}

/// Independently queries the OS kernel to verify whether `device_path` is physically/logically
/// write-protected (e.g. via a hardware forensic write blocker or OS read-only attribute).
///
/// - Windows: issues `IOCTL_DISK_IS_WRITABLE` on `\\.\PhysicalDriveN`; `ERROR_WRITE_PROTECT (19)` -> `KernelVerifiedReadOnly`.
/// - Linux: reads `/sys/block/<name>/ro` (`1` -> `KernelVerifiedReadOnly`, `0` -> `WritableMedia`).
/// - Regular image files or unsupported targets: returns `NonPhysicalFileOrUnavailable`.
pub fn probe_os_device_write_protection(device_path: &str) -> OsWriteProtectionStatus {
    #[cfg(windows)]
    {
        if !is_windows_physical_drive_path(device_path) {
            return OsWriteProtectionStatus::NonPhysicalFileOrUnavailable;
        }
        probe_windows_disk_write_protection(device_path)
    }

    #[cfg(target_os = "linux")]
    {
        let Some(name) = device_path.trim().strip_prefix("/dev/") else {
            return OsWriteProtectionStatus::NonPhysicalFileOrUnavailable;
        };
        if !is_linux_whole_disk_name(name) {
            return OsWriteProtectionStatus::NonPhysicalFileOrUnavailable;
        }
        let sys_ro = format!("/sys/block/{name}/ro");
        match std::fs::read_to_string(sys_ro) {
            Ok(v) if v.trim() == "1" => OsWriteProtectionStatus::KernelVerifiedReadOnly,
            Ok(v) if v.trim() == "0" => OsWriteProtectionStatus::WritableMedia,
            _ => OsWriteProtectionStatus::NonPhysicalFileOrUnavailable,
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = device_path;
        OsWriteProtectionStatus::NonPhysicalFileOrUnavailable
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn probe_windows_disk_write_protection(device_path: &str) -> OsWriteProtectionStatus {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_WRITE_PROTECT;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows_sys::Win32::System::Ioctl::IOCTL_DISK_IS_WRITABLE;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(device_path)
    else {
        return OsWriteProtectionStatus::NonPhysicalFileOrUnavailable;
    };

    let mut bytes_returned: u32 = 0;
    // SAFETY: `file` owns a valid read-only Win32 physical disk handle; `IOCTL_DISK_IS_WRITABLE`
    // takes null input/output buffers with 0 lengths and writes returned count to `bytes_returned`.
    let writable_ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            IOCTL_DISK_IS_WRITABLE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if writable_ok != 0 {
        OsWriteProtectionStatus::WritableMedia
    } else if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_WRITE_PROTECT as i32) {
        OsWriteProtectionStatus::KernelVerifiedReadOnly
    } else {
        OsWriteProtectionStatus::NonPhysicalFileOrUnavailable
    }
}

/// Checks if `path` matches a Windows raw physical disk device path (`\\.\PhysicalDriveN`).
pub fn is_windows_physical_drive_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    if let Some(num) = lower
        .strip_prefix(r"\\.\physicaldrive")
        .or_else(|| lower.strip_prefix(r"\\?\physicaldrive"))
    {
        !num.is_empty() && num.chars().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

/// Checks if a Linux `/sys/block/<name>` or `/dev/<name>` entry represents a whole raw block disk
/// (`sdX`, `mmcblkX`, `nvmeXnY`, `vdX`) rather than a partition or virtual loop/ram device.
pub fn is_linux_whole_disk_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("sd").or_else(|| name.strip_prefix("vd")) {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        if let Some((ctrl, ns)) = rest.split_once('n') {
            return !ctrl.is_empty()
                && ctrl.chars().all(|c| c.is_ascii_digit())
                && !ns.is_empty()
                && ns.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

/// Checks if a macOS `/dev/<name>` entry represents a whole raw character disk (`rdiskN`, not slice `rdiskNsM`).
pub fn is_macos_raw_whole_disk_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("rdisk") {
        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

/// Structured guidance & protocol for Windows target-disk raw write preparation
/// (`FSCTL_LOCK_VOLUME` -> `FSCTL_DISMOUNT_VOLUME` -> Raw Write & Read-back -> `FSCTL_UNLOCK_VOLUME`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsVolumeLockGuidance {
    pub target_physical_drive: String,
    pub mounted_volumes: Vec<String>,
    pub lock_ioctl_sequence: Vec<String>,
    pub operator_instructions: Vec<String>,
}

impl WindowsVolumeLockGuidance {
    pub fn build(disk_number: u32, mounted_volumes: &[String]) -> Self {
        let target_physical_drive = format!(r"\\.\PhysicalDrive{disk_number}");
        let lock_ioctl_sequence = vec![
            String::from("1. Open each target volume (\\\\.\\X: or \\\\?\\Volume{GUID}) with GENERIC_READ | GENERIC_WRITE"),
            String::from("2. DeviceIoControl(FSCTL_LOCK_VOLUME = 0x00090018) on all target volumes"),
            String::from("3. DeviceIoControl(FSCTL_DISMOUNT_VOLUME = 0x00090020) while keeping volume handles open"),
            String::from("4. Perform sector-aligned raw write to \\\\.\\PhysicalDriveN and mandatory 0..original_size Read-back hash verification"),
            String::from("5. DeviceIoControl(FSCTL_UNLOCK_VOLUME = 0x0009001C) and CloseHandle on exit"),
        ];
        let operator_instructions = vec![
            format!(
                "관리자 권한(Elevated Administrator) 프롬프트에서 실행해야 '{}' 원시 쓰기가 가능합니다.",
                target_physical_drive
            ),
            String::from(
                "대상 디스크의 마운트된 볼륨에 탐색기/백신 등 열린 핸들이 있으면 FSCTL_LOCK_VOLUME이 거부(ERROR_ACCESS_DENIED)될 수 있습니다.",
            ),
            format!(
                "잠금 충돌 시 `diskpart`에서 `select disk {disk_number}` -> `offline disk`로 오프라인 전환 후 재시도하십시오(원본 디스크 번호와 절대 혼동 금지).",
            ),
        ];

        Self {
            target_physical_drive,
            mounted_volumes: mounted_volumes.to_vec(),
            lock_ioctl_sequence,
            operator_instructions,
        }
    }
}

/// RAII Windows volume lock & dismount guard used only when writing to a confirmed target physical disk.
#[cfg(windows)]
pub struct WindowsVolumeLockGuard {
    locked_volumes: Vec<(String, File)>,
}

#[cfg(windows)]
impl WindowsVolumeLockGuard {
    /// Opens, locks (`FSCTL_LOCK_VOLUME`), and dismounts (`FSCTL_DISMOUNT_VOLUME`) each target volume handle.
    #[allow(unsafe_code)]
    pub fn lock_and_dismount(disk_number: u32, volume_device_paths: &[String]) -> IoResult<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        use windows_sys::Win32::System::Ioctl::{FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME};
        use windows_sys::Win32::System::IO::DeviceIoControl;

        let guidance = WindowsVolumeLockGuidance::build(disk_number, volume_device_paths);
        let mut locked = Vec::with_capacity(volume_device_paths.len());

        for vol_path in volume_device_paths {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(vol_path)
                .map_err(|err| IoError::RawDevice {
                    device: vol_path.clone(),
                    reason: format!("failed to open target volume for locking: {err}"),
                    remediation: Some(guidance.operator_instructions.join(" ")),
                })?;

            let handle = file.as_raw_handle();
            let mut bytes_returned: u32 = 0;

            // SAFETY: `handle` is a valid open Win32 volume handle owned by `file`.
            // `FSCTL_LOCK_VOLUME` takes no input or output buffers (null pointers, 0 lengths),
            // and `&mut bytes_returned` points to a valid stack `u32`.
            let lock_ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_LOCK_VOLUME,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
            if lock_ok == 0 {
                let err = std::io::Error::last_os_error();
                return Err(IoError::RawDevice {
                    device: vol_path.clone(),
                    reason: format!("FSCTL_LOCK_VOLUME failed: {err}"),
                    remediation: Some(guidance.operator_instructions.join(" ")),
                });
            }

            // SAFETY: `handle` is a valid locked Win32 volume handle; `FSCTL_DISMOUNT_VOLUME`
            // uses no input/output buffers and writes returned byte count to `bytes_returned`.
            let dismount_ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_DISMOUNT_VOLUME,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
            if dismount_ok == 0 {
                let err = std::io::Error::last_os_error();
                return Err(IoError::RawDevice {
                    device: vol_path.clone(),
                    reason: format!("FSCTL_DISMOUNT_VOLUME failed: {err}"),
                    remediation: Some(guidance.operator_instructions.join(" ")),
                });
            }

            locked.push((vol_path.clone(), file));
        }

        Ok(Self {
            locked_volumes: locked,
        })
    }
}

#[cfg(windows)]
impl Drop for WindowsVolumeLockGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Ioctl::FSCTL_UNLOCK_VOLUME;
        use windows_sys::Win32::System::IO::DeviceIoControl;

        for (_path, file) in &self.locked_volumes {
            let mut bytes_returned: u32 = 0;
            // SAFETY: `file` owns a valid open volume handle locked earlier by this guard;
            // `FSCTL_UNLOCK_VOLUME` takes null buffers with 0 sizes.
            let _ = unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    FSCTL_UNLOCK_VOLUME,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
        }
    }
}

/// Strictly read-only OS raw physical disk device (`GENERIC_READ` / `O_RDONLY`).
///
/// Automatically aligns unaligned caller reads via an internal 4096B [`AlignedBuffer`]
/// and translates hardware sector/CRC errors into [`ReadStatus::BadSector`] with `0x00` fill.
pub struct RawDiskDevice {
    file: File,
    device_path: String,
    size_bytes: u64,
    sector_size: u32,
    bounce_buffer: Mutex<AlignedBuffer>,
}

impl RawDiskDevice {
    /// Opens an OS physical disk strictly in read-only mode (`GENERIC_READ` / `O_RDONLY`).
    pub fn open_readonly(device_path: &str) -> IoResult<Self> {
        #[cfg(windows)]
        {
            Self::open_readonly_windows(device_path)
        }
        #[cfg(target_os = "linux")]
        {
            Self::open_readonly_linux(device_path)
        }
        #[cfg(target_os = "macos")]
        {
            Self::open_readonly_macos(device_path)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            Err(IoError::RawDevice {
                device: String::from(device_path),
                reason: String::from("OS raw disk access is unsupported on this target platform"),
                remediation: None,
            })
        }
    }

    #[cfg(windows)]
    fn open_readonly_windows(device_path: &str) -> IoResult<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        // Strictly read(true), write(false) -> Win32 GENERIC_READ only.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(false)
            .create(false)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(device_path)
            .map_err(|err| IoError::RawDevice {
                device: String::from(device_path),
                reason: format!("failed to open raw disk with GENERIC_READ: {err}"),
                remediation: Some(String::from(
                    "Administrator privileges are required to open \\\\.\\PhysicalDriveN on Windows.",
                )),
            })?;

        let (size_bytes, sector_size) = query_windows_disk_geometry(&file, device_path)?;
        let bounce_buffer = AlignedBuffer::new_1mb()?;

        Ok(Self {
            file,
            device_path: String::from(device_path),
            size_bytes,
            sector_size,
            bounce_buffer: Mutex::new(bounce_buffer),
        })
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn open_readonly_linux(device_path: &str) -> IoResult<Self> {
        use std::os::unix::io::AsRawFd;

        // Strictly O_RDONLY via read(true).write(false)
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(false)
            .create(false)
            .open(device_path)
            .map_err(|err| IoError::RawDevice {
                device: String::from(device_path),
                reason: format!("failed to open Linux block device O_RDONLY: {err}"),
                remediation: Some(String::from(
                    "Read permission on /dev/sdX or /dev/mmcblkX (root or disk group) is required.",
                )),
            })?;

        // Linux ioctl constants: BLKGETSIZE64 = 0x80081272 (64-bit), BLKSSZGET = 0x1268
        const BLKGETSIZE64_CODE: libc::c_ulong = 0x8008_1272;
        const BLKSSZGET_CODE: libc::c_ulong = 0x1268;

        let mut size_bytes: u64 = 0;
        let mut sector_size_c: libc::c_int = 512;

        // SAFETY: `file.as_raw_fd()` is a valid open block device descriptor; `BLKGETSIZE64` writes
        // a `u64` byte capacity into `&mut size_bytes`.
        let rc_size = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64_CODE, &mut size_bytes) };
        if rc_size < 0 {
            let err = std::io::Error::last_os_error();
            return Err(IoError::RawDevice {
                device: String::from(device_path),
                reason: format!("BLKGETSIZE64 ioctl failed: {err}"),
                remediation: None,
            });
        }

        // SAFETY: `BLKSSZGET` writes a `c_int` logical sector size into `&mut sector_size_c`.
        let rc_sec = unsafe { libc::ioctl(file.as_raw_fd(), BLKSSZGET_CODE, &mut sector_size_c) };
        let sector_size = if rc_sec == 0 && sector_size_c > 0 {
            sector_size_c as u32
        } else {
            512
        };

        let bounce_buffer = AlignedBuffer::new_1mb()?;
        Ok(Self {
            file,
            device_path: String::from(device_path),
            size_bytes,
            sector_size,
            bounce_buffer: Mutex::new(bounce_buffer),
        })
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn open_readonly_macos(device_path: &str) -> IoResult<Self> {
        use std::os::unix::io::AsRawFd;

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(false)
            .create(false)
            .open(device_path)
            .map_err(|err| IoError::RawDevice {
                device: String::from(device_path),
                reason: format!("failed to open macOS raw disk O_RDONLY: {err}"),
                remediation: Some(String::from(
                    "Root/operator privileges are required to open /dev/rdiskN on macOS.",
                )),
            })?;

        // macOS Darwin ioctls: DKIOCGETBLOCKSIZE = 0x40046418, DKIOCGETBLOCKCOUNT = 0x40086419
        const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
        const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

        let mut block_size: u32 = 0;
        let mut block_count: u64 = 0;

        // SAFETY: `file.as_raw_fd()` is a valid open Darwin disk descriptor; `DKIOCGETBLOCKSIZE`
        // writes a `u32` block size into `&mut block_size`.
        let rc_bs = unsafe { libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKSIZE, &mut block_size) };
        // SAFETY: `DKIOCGETBLOCKCOUNT` writes a `u64` block count into `&mut block_count`.
        let rc_bc = unsafe { libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKCOUNT, &mut block_count) };
        if rc_bs < 0 || rc_bc < 0 || block_size == 0 {
            let err = std::io::Error::last_os_error();
            return Err(IoError::RawDevice {
                device: String::from(device_path),
                reason: format!("DKIOCGETBLOCKSIZE/COUNT ioctl failed: {err}"),
                remediation: None,
            });
        }

        let size_bytes = block_count.saturating_mul(u64::from(block_size));
        let bounce_buffer = AlignedBuffer::new_1mb()?;
        Ok(Self {
            file,
            device_path: String::from(device_path),
            size_bytes,
            sector_size: block_size,
            bounce_buffer: Mutex::new(bounce_buffer),
        })
    }

    fn is_media_bad_sector_os_error(err: &std::io::Error) -> bool {
        match err.raw_os_error() {
            // Windows: ERROR_CRC (23), ERROR_SECTOR_NOT_FOUND (27), ERROR_GEN_FAILURE (31),
            // ERROR_SEM_TIMEOUT (121), ERROR_IO_DEVICE (1117)
            #[cfg(windows)]
            Some(23 | 27 | 31 | 121 | 1117) => true,
            // Unix: EIO (5)
            #[cfg(unix)]
            Some(5) => true,
            _ => false,
        }
    }

    fn aligned_os_read(
        &self,
        aligned_offset: u64,
        aligned_dst: &mut [u8],
    ) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            self.file.seek_read(aligned_dst, aligned_offset)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_at(aligned_dst, aligned_offset)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (aligned_offset, aligned_dst);
            Err(std::io::Error::other("unsupported OS"))
        }
    }

    /// Salvages healthy sectors one logical sector (`sec`) at a time when a multi-sector raw read
    /// encounters a media error, zero-filling and recording ONLY genuinely unreadable sectors.
    fn salvage_aligned_sectors(
        &self,
        aligned_start: u64,
        raw_read_len: usize,
        sec: usize,
        dst: &mut [u8],
    ) -> CoreResult<(usize, Vec<ByteRange>)> {
        let mut readable = 0usize;
        let mut bad_ranges: Vec<ByteRange> = Vec::new();
        let mut off = 0usize;

        while off < raw_read_len {
            let chunk = (raw_read_len - off).min(sec);
            let disk_off = aligned_start.saturating_add(off as u64);
            match self.aligned_os_read(disk_off, &mut dst[off..off + chunk]) {
                Ok(0) => {
                    dst[off..raw_read_len].fill(0x00);
                    break;
                }
                Ok(n) => {
                    readable += n;
                    if n < chunk {
                        dst[off + n..off + chunk].fill(0x00);
                        break;
                    }
                }
                Err(err) if Self::is_media_bad_sector_os_error(&err) => {
                    dst[off..off + chunk].fill(0x00);
                    let r = ByteRange::new(disk_off, chunk as u64);
                    if let Some(last) = bad_ranges.last_mut() {
                        if last.end_exclusive() == r.offset {
                            last.len = last.len.saturating_add(r.len);
                        } else {
                            bad_ranges.push(r);
                        }
                    } else {
                        bad_ranges.push(r);
                    }
                }
                Err(err) => return Err(ForensicError::Io(err)),
            }
            off += chunk;
        }

        Ok((readable, bad_ranges))
    }
}

impl BlockDevice for RawDiskDevice {
    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn device_id(&self) -> &str {
        &self.device_path
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        if offset >= self.size_bytes {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let sec = u64::from(self.sector_size.max(512));
        let sec_usize = sec as usize;
        let avail = (self.size_bytes - offset).min(buf.len() as u64) as usize;
        let ptr_aligned = (buf.as_ptr() as usize).is_multiple_of(PAGE_ALIGNMENT);
        let offset_aligned = offset.is_multiple_of(sec);
        let len_aligned = (avail as u64).is_multiple_of(sec);

        // Fast zero-copy path when caller already provides a 4096B AlignedBuffer and sector-aligned range
        if ptr_aligned && offset_aligned && len_aligned {
            match self.aligned_os_read(offset, &mut buf[..avail]) {
                Ok(0) => return Ok(ReadStatus::Eof),
                Ok(n) if n == buf.len() => return Ok(ReadStatus::Full),
                Ok(n) => return Ok(ReadStatus::Partial { bytes_read: n }),
                Err(err) if Self::is_media_bad_sector_os_error(&err) => {
                    if avail > sec_usize {
                        let (readable_bytes, bad_ranges) = self.salvage_aligned_sectors(
                            offset,
                            avail,
                            sec_usize,
                            &mut buf[..avail],
                        )?;
                        if bad_ranges.is_empty() {
                            return Ok(if avail == buf.len() {
                                ReadStatus::Full
                            } else {
                                ReadStatus::Partial { bytes_read: avail }
                            });
                        }
                        return Ok(ReadStatus::BadSector {
                            readable_bytes,
                            bad_ranges,
                        });
                    }
                    buf[..avail].fill(0x00);
                    return Ok(ReadStatus::BadSector {
                        readable_bytes: 0,
                        bad_ranges: vec![ByteRange::new(offset, avail as u64)],
                    });
                }
                Err(err) => return Err(ForensicError::Io(err)),
            }
        }

        // Bounce through internal 4096B AlignedBuffer for arbitrary unaligned offsets or lengths
        let mut guard = self.bounce_buffer.lock().map_err(|_| {
            ForensicError::Io(std::io::Error::other(
                "RawDiskDevice bounce buffer poisoned",
            ))
        })?;
        let bounce_cap = guard.capacity_aligned();
        if sec_usize > bounce_cap {
            return Err(ForensicError::Io(std::io::Error::other(format!(
                "unsupported logical sector size {sec_usize} exceeds bounce buffer capacity {bounce_cap}"
            ))));
        }
        let max_sector_aligned_cap = (bounce_cap / sec_usize) * sec_usize;
        let mut copied = 0usize;
        let mut bad_ranges = Vec::new();
        let mut readable_bytes = 0usize;

        while copied < avail {
            let cur_off = offset.saturating_add(copied as u64);
            let aligned_start = (cur_off / sec) * sec;
            let head_skip = (cur_off - aligned_start) as usize;
            let remain = avail - copied;

            // Guarantee `(cur_off + payload_len).div_ceil(sec) * sec - aligned_start <= max_sector_aligned_cap <= bounce_cap`
            // even for non-standard sector sizes > 4096B.
            let max_payload = max_sector_aligned_cap.saturating_sub(head_skip);
            if max_payload == 0 {
                break;
            }
            let mut payload_len = remain.min(max_payload);
            let mut raw_end = (cur_off + payload_len as u64).div_ceil(sec) * sec;
            while ((raw_end - aligned_start) as usize) > bounce_cap && payload_len > 1 {
                payload_len = payload_len.saturating_sub(sec_usize).max(1);
                raw_end = (cur_off + payload_len as u64).div_ceil(sec) * sec;
            }
            let clamped_raw_end = raw_end.min(self.size_bytes);
            let raw_read_len = ((clamped_raw_end - aligned_start) as usize).min(bounce_cap);

            if raw_read_len == 0 {
                break;
            }

            let bounce_slice = &mut guard.full_aligned_mut_slice()[..raw_read_len];
            match self.aligned_os_read(aligned_start, bounce_slice) {
                Ok(0) => break,
                Ok(n) => {
                    if n <= head_skip {
                        break;
                    }
                    let usable = (n - head_skip).min(payload_len);
                    buf[copied..copied + usable]
                        .copy_from_slice(&bounce_slice[head_skip..head_skip + usable]);
                    copied += usable;
                    readable_bytes += usable;
                    if n < raw_read_len {
                        break;
                    }
                }
                Err(err) if Self::is_media_bad_sector_os_error(&err) => {
                    if raw_read_len > sec_usize {
                        let (_, sec_bads) = self.salvage_aligned_sectors(
                            aligned_start,
                            raw_read_len,
                            sec_usize,
                            bounce_slice,
                        )?;
                        let usable = (raw_read_len.saturating_sub(head_skip)).min(payload_len);
                        buf[copied..copied + usable]
                            .copy_from_slice(&bounce_slice[head_skip..head_skip + usable]);

                        let slice_range = ByteRange::new(cur_off, usable as u64);
                        let mut bad_in_usable = 0usize;
                        for br in sec_bads {
                            if br.overlaps(&slice_range) {
                                let ov_start = br.offset.max(slice_range.offset);
                                let ov_end = br.end_exclusive().min(slice_range.end_exclusive());
                                let ov_len = ov_end.saturating_sub(ov_start);
                                if ov_len > 0 {
                                    bad_in_usable += ov_len as usize;
                                    bad_ranges.push(ByteRange::new(ov_start, ov_len));
                                }
                            }
                        }
                        readable_bytes += usable.saturating_sub(bad_in_usable);
                        copied += usable;
                    } else {
                        buf[copied..copied + payload_len].fill(0x00);
                        bad_ranges.push(ByteRange::new(cur_off, payload_len as u64));
                        copied += payload_len;
                    }
                }
                Err(err) => return Err(ForensicError::Io(err)),
            }
        }

        if copied == 0 {
            Ok(ReadStatus::Eof)
        } else if !bad_ranges.is_empty() {
            Ok(ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            })
        } else if copied == buf.len() {
            Ok(ReadStatus::Full)
        } else {
            Ok(ReadStatus::Partial { bytes_read: copied })
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_windows_disk_geometry(file: &File, device_path: &str) -> IoResult<(u64, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::{
        DISK_GEOMETRY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY,
        IOCTL_DISK_GET_LENGTH_INFO,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let handle = file.as_raw_handle();
    let mut len_info = GET_LENGTH_INFORMATION { Length: 0 };
    let mut returned: u32 = 0;

    // SAFETY: `handle` is a valid open Win32 disk handle; `len_info` is properly aligned and
    // sized (`size_of::<GET_LENGTH_INFORMATION>()` bytes) for `IOCTL_DISK_GET_LENGTH_INFO`.
    let ok_len = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            (&mut len_info as *mut GET_LENGTH_INFORMATION).cast(),
            std::mem::size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok_len == 0 || len_info.Length < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IoError::RawDevice {
            device: String::from(device_path),
            reason: format!("IOCTL_DISK_GET_LENGTH_INFO failed: {err}"),
            remediation: None,
        });
    }

    // SAFETY: `DISK_GEOMETRY` is a plain-old-data C struct for which all-zero initialization is valid.
    let mut geom: DISK_GEOMETRY = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is valid and `geom` has exact `size_of::<DISK_GEOMETRY>()` writable capacity.
    let ok_geom = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            std::ptr::null(),
            0,
            (&mut geom as *mut DISK_GEOMETRY).cast(),
            std::mem::size_of::<DISK_GEOMETRY>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };

    let sector_size = if ok_geom != 0 && geom.BytesPerSector > 0 {
        geom.BytesPerSector
    } else {
        512
    };

    Ok((len_info.Length as u64, sector_size))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_windows_storage_metadata(file: &File) -> (String, Option<String>, bool) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };

    let mut raw_buf = [0u8; 1024];
    let mut returned: u32 = 0;

    // SAFETY: `file.as_raw_handle()` is valid; `query` is a valid input buffer of `size_of::<STORAGE_PROPERTY_QUERY>()`,
    // and `raw_buf` provides 1024 writable bytes for `STORAGE_DEVICE_DESCRIPTOR` variable-length strings.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            raw_buf.as_mut_ptr().cast(),
            raw_buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };

    if ok == 0 || (returned as usize) < 28 {
        return (String::from("Unknown Disk"), None, false);
    }

    let valid_len = (returned as usize).min(raw_buf.len());
    let slice = &raw_buf[..valid_len];
    let removable = slice[11] != 0;
    let vendor_off = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]) as usize;
    let product_off = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]) as usize;
    let serial_off = u32::from_le_bytes([slice[20], slice[21], slice[22], slice[23]]) as usize;

    let extract_cstr = |off: usize| -> Option<String> {
        if off == 0 || off >= slice.len() {
            return None;
        }
        let tail = &slice[off..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let text = String::from_utf8_lossy(&tail[..end]).trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    };

    let vendor = extract_cstr(vendor_off);
    let product = extract_cstr(product_off);
    let model = match (vendor, product) {
        (Some(v), Some(p)) => format!("{v} {p}"),
        (None, Some(p)) => p,
        (Some(v), None) => v,
        (None, None) => String::from("Unknown Disk"),
    };
    let serial = extract_cstr(serial_off);
    (model, serial, removable)
}

/// Queries which Windows physical disk numbers (`PhysicalDriveN`) back a mounted volume drive letter (e.g. `'E'`).
///
/// Uses `access_mode(0)` so it succeeds even without Administrator elevation, and handles
/// multi-extent / spanned volumes via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` with
/// `IOCTL_STORAGE_GET_DEVICE_NUMBER` fallback.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn query_windows_volume_disk_numbers(drive_letter: char) -> Vec<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // Win32 CTL_CODE(IOCTL_VOLUME_BASE = 0x56, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS_CODE: u32 = 0x0056_0000;

    if !drive_letter.is_ascii_alphabetic() {
        return Vec::new();
    }
    let vol_path = format!(r"\\.\{}:", drive_letter.to_ascii_uppercase());
    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&vol_path)
    else {
        return Vec::new();
    };

    let handle = file.as_raw_handle();

    // 1. Try IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS (`VOLUME_DISK_EXTENTS` layout:
    //    offset 0..4 = NumberOfDiskExtents (u32), 4..8 = padding, then 24-byte `DISK_EXTENT` entries
    //    whose first 4 bytes are `DiskNumber: u32`).
    #[repr(C, align(8))]
    struct AlignedExtentsBuf([u8; 512]);
    let mut ext_buf = AlignedExtentsBuf([0u8; 512]);
    let mut returned: u32 = 0;

    // SAFETY: `handle` is a valid open Win32 volume handle; `ext_buf` is 8-byte aligned and 512 bytes long.
    let ok_ext = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS_CODE,
            std::ptr::null(),
            0,
            ext_buf.0.as_mut_ptr().cast(),
            ext_buf.0.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok_ext != 0 && (returned as usize) >= 32 {
        let valid = (returned as usize).min(ext_buf.0.len());
        let count =
            u32::from_le_bytes([ext_buf.0[0], ext_buf.0[1], ext_buf.0[2], ext_buf.0[3]]) as usize;
        let mut disks = Vec::new();
        for idx in 0..count {
            let entry_off = 8 + idx * 24;
            if entry_off + 4 > valid {
                break;
            }
            let dnum = u32::from_le_bytes([
                ext_buf.0[entry_off],
                ext_buf.0[entry_off + 1],
                ext_buf.0[entry_off + 2],
                ext_buf.0[entry_off + 3],
            ]);
            if !disks.contains(&dnum) {
                disks.push(dnum);
            }
        }
        if !disks.is_empty() {
            return disks;
        }
    }

    // 2. Fallback: IOCTL_STORAGE_GET_DEVICE_NUMBER
    // SAFETY: `STORAGE_DEVICE_NUMBER` is a plain-old-data C struct valid when zero-initialized.
    let mut dev_num: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is valid and `dev_num` provides `size_of::<STORAGE_DEVICE_NUMBER>()` writable bytes.
    let ok_dev = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            std::ptr::null(),
            0,
            (&mut dev_num as *mut STORAGE_DEVICE_NUMBER).cast(),
            std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok_dev != 0 && dev_num.DeviceNumber != u32::MAX {
        return vec![dev_num.DeviceNumber];
    }

    Vec::new()
}

/// Enumerates physical raw disks visible on the host OS without opening any write handles.
///
/// NOTE: Do NOT call this inside automated unit/integration tests (`AGENTS.md` Section 6).
pub fn enumerate_raw_disks() -> IoResult<Vec<RawDiskInfo>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let mut disks = Vec::new();
        for idx in 0..32u32 {
            let dev_path = format!(r"\\.\PhysicalDrive{idx}");
            // `access_mode(0)` queries metadata via DeviceIoControl without requesting write or even data-read rights.
            let opened = std::fs::OpenOptions::new()
                .access_mode(0)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(&dev_path);
            let Ok(file) = opened else {
                continue;
            };
            if let Ok((size_bytes, sector_size)) = query_windows_disk_geometry(&file, &dev_path) {
                let (model, serial, is_removable) = query_windows_storage_metadata(&file);
                disks.push(RawDiskInfo {
                    device_path: dev_path,
                    model,
                    serial,
                    size_bytes,
                    sector_size,
                    is_removable,
                });
            }
        }
        Ok(disks)
    }

    #[cfg(target_os = "linux")]
    {
        let mut disks = Vec::new();
        let sys_block = std::path::Path::new("/sys/block");
        if !sys_block.exists() {
            return Ok(disks);
        }
        for entry in std::fs::read_dir(sys_block)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_linux_whole_disk_name(&name) {
                continue;
            }
            let dir = entry.path();
            let sectors_512 = std::fs::read_to_string(dir.join("size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let sector_size = std::fs::read_to_string(dir.join("queue/logical_block_size"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(512);
            let is_removable = std::fs::read_to_string(dir.join("removable"))
                .ok()
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            let model = std::fs::read_to_string(dir.join("device/model"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| String::from("Unknown Disk"));
            let serial = std::fs::read_to_string(dir.join("device/serial"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            disks.push(RawDiskInfo {
                device_path: format!("/dev/{name}"),
                model,
                serial,
                size_bytes: sectors_512.saturating_mul(512),
                sector_size,
                is_removable,
            });
        }
        disks.sort_by(|a, b| a.device_path.cmp(&b.device_path));
        Ok(disks)
    }

    #[cfg(target_os = "macos")]
    {
        let mut disks = Vec::new();
        let dev_dir = std::path::Path::new("/dev");
        if !dev_dir.exists() {
            return Ok(disks);
        }
        for entry in std::fs::read_dir(dev_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_macos_raw_whole_disk_name(&name) {
                continue;
            }
            let dev_path = format!("/dev/{name}");
            if let Ok(raw) = RawDiskDevice::open_readonly(&dev_path) {
                disks.push(RawDiskInfo {
                    device_path: dev_path,
                    model: String::from("Apple/Darwin Raw Disk"),
                    serial: None,
                    size_bytes: raw.size_bytes(),
                    sector_size: raw.sector_size(),
                    is_removable: false,
                });
            }
        }
        disks.sort_by(|a, b| a.device_path.cmp(&b.device_path));
        Ok(disks)
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Ok(Vec::new())
    }
}
