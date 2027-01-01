#![deny(unsafe_code)]

//! Phase 2: Read-only block I/O, 4096B `AlignedBuffer`, `FileBlockDevice`, `FaultInjectBlockDevice`,
//! auto-coalescing `Mapfile`, Multi-Pass Acquire Imager with authoritative Final Verification Read Pass,
//! Disk-to-Disk Clone Engine with target fingerprint confirmation & mandatory Read-back verification,
//! and cross-platform OS Raw Disk I/O (`Windows`, `Linux`, `macOS`).

pub mod buffer;
pub mod cert;
pub mod cloner;
pub mod error;
pub mod ewf;
pub mod fault_device;
pub mod file_device;
pub mod hashing;
pub mod imager;
pub mod mapfile;
pub mod os_raw;
pub mod safety;

pub use buffer::{
    AlignedBuffer, DEFAULT_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE, MIN_STREAM_BUFFER_SIZE,
    PAGE_ALIGNMENT,
};
pub use cert::{export_imaging_certificate_html, ImagingCertificateMeta};
pub use cloner::{
    clone_disk_to_disk, compute_target_fingerprint_token, CloneConfig, CloneReport,
    CloneTargetDevice, FileCloneTarget, TailHandlingPolicy, TailStatus, TargetDeviceIdentity,
};
pub use error::{IoError, IoResult};
pub use ewf::{PureRustEwfDevice, EVF_V1_SIGNATURE};
pub use fault_device::{FaultInjectBlockDevice, FaultMode, FaultTelemetry, MemoryBlockDevice};
pub use file_device::{FileBlockDevice, MultiSegmentFileDevice, DEFAULT_FILE_SECTOR_SIZE};
pub use forensic_core::{BlockDevice, ByteRange, ForensicError, ReadStatus};
pub use hashing::{
    hash_image_files_end_to_end, Blake3Hasher, Md5Hasher, MultiHashDigests, MultiHasher,
};
pub use imager::{acquire_image, AcquireConfig, AcquireReport, HashDeterminationMethod};
pub use mapfile::{MapExtent, Mapfile, SectorState, MAPFILE_FORMAT_VERSION};
#[cfg(windows)]
pub use os_raw::WindowsVolumeLockGuard;
pub use os_raw::{
    enumerate_raw_disks, is_linux_whole_disk_name, is_macos_raw_whole_disk_name,
    is_windows_physical_drive_path, probe_os_device_write_protection, OsWriteProtectionStatus,
    RawDiskDevice, RawDiskInfo, WindowsVolumeLockGuidance,
};
pub use safety::{
    is_same_or_child_raw_device, normalize_device_identifier, resolve_prospective_path,
    validate_output_isolation,
};

/// Opens a forensic evidence file strictly read-only, automatically detecting:
/// 1. Pure-Rust Expert Witness Format v1 (`.E01`, `.E02`, ...),
/// 2. Multi-segment split RAW images (`.001`, `.002`, ...), or
/// 3. Single RAW disk/volume images (`.dd`, `.img`, `.raw`).
pub fn open_forensic_image_or_file(
    path: &std::path::Path,
) -> forensic_core::CoreResult<Box<dyn BlockDevice>> {
    if PureRustEwfDevice::is_ewf_file(path)? {
        let ewf = PureRustEwfDevice::open(path)?;
        return Ok(Box::new(ewf));
    }
    if MultiSegmentFileDevice::is_split_raw_first_segment(path) {
        let split = MultiSegmentFileDevice::open(path)?;
        return Ok(Box::new(split));
    }
    let single = FileBlockDevice::open(path)?;
    Ok(Box::new(single))
}
