#![forbid(unsafe_code)]

//! Phase 3B & Phase 5: Pure-Rust read-only file-system adapters (`FAT32`, `exFAT`, `NTFS $MFT`, `ext4`),
//! Mapfile-integrated streaming SHA-256 recovery reader enforcing strict 7-state [`RecoveryStatus`] precedence,
//! and license-isolated optional FFI extension slots (`ewf`, `tsk`).

pub mod common;
pub mod error;
pub mod exfat;
pub mod ext4;
pub mod fat32;
pub mod ffi_ext;
pub mod ntfs;
pub mod recovery;

pub use common::{
    decode_exfat_timestamp, decode_fat_local_date_only, decode_fat_local_timestamp,
    decode_ntfs_filetime_utc, decode_unix_epoch_utc, merge_sorted_byte_ranges,
    push_coalesced_extent, stream_entry_with_mapfile, HashingWriter, ATTR_ERROR_CODE,
    ATTR_FORENSIC_NOTES, ATTR_RESIDENT_RESTORED_HEX, ATTR_UNRECOVERABLE_RUN,
};
pub use error::{FsError, FsResult};
pub use exfat::ExFatAdapter;
pub use ext4::Ext4Adapter;
pub use fat32::{fat_lfn_short_checksum, Fat32Adapter};
pub use ffi_ext::{
    active_optional_ffi_features, is_ewf_feature_enabled, is_tsk_feature_enabled,
    EwfContainerProvider, TskFilesystemProvider,
};
pub use forensic_core::{BlockDevice, FileSystemAdapter, ForensicError};
pub use ntfs::{
    apply_mft_fixup_in_place, decode_ntfs_data_runs, NtfsAdapter, NTFS_FIXUP_SECTOR_STRIDE,
};
pub use recovery::{MapfileRecoveryReader, StructuralVerifierFn};

use forensic_io::Mapfile;
use std::sync::Arc;

/// Probes `device` against all 4 built-in pure-Rust file-system adapters (`FAT32`, `exFAT`, `NTFS`, `ext4`).
pub fn detect_adapter(
    device: &dyn BlockDevice,
) -> Result<Option<Box<dyn FileSystemAdapter>>, ForensicError> {
    detect_adapter_with_mapfile(device, None, 0)
}

/// Probes `device` against all 4 built-in pure-Rust file-system adapters (`FAT32`, `exFAT`, `NTFS`, `ext4`),
/// binding `mapfile` and `partition_base_offset` to the matched adapter so `read_file()` consults `Mapfile` first.
pub fn detect_adapter_with_mapfile(
    device: &dyn BlockDevice,
    mapfile: Option<Arc<Mapfile>>,
    partition_base_offset: u64,
) -> Result<Option<Box<dyn FileSystemAdapter>>, ForensicError> {
    let fat32 = match &mapfile {
        Some(mf) => Fat32Adapter::with_mapfile(Arc::clone(mf), partition_base_offset),
        None => Fat32Adapter::new(),
    };
    if fat32.probe(device)? {
        return Ok(Some(Box::new(fat32)));
    }

    let exfat = match &mapfile {
        Some(mf) => ExFatAdapter::with_mapfile(Arc::clone(mf), partition_base_offset),
        None => ExFatAdapter::new(),
    };
    if exfat.probe(device)? {
        return Ok(Some(Box::new(exfat)));
    }

    let ntfs = match &mapfile {
        Some(mf) => NtfsAdapter::with_mapfile(Arc::clone(mf), partition_base_offset),
        None => NtfsAdapter::new(),
    };
    if ntfs.probe(device)? {
        return Ok(Some(Box::new(ntfs)));
    }

    let ext4 = match &mapfile {
        Some(mf) => Ext4Adapter::with_mapfile(Arc::clone(mf), partition_base_offset),
        None => Ext4Adapter::new(),
    };
    if ext4.probe(device)? {
        return Ok(Some(Box::new(ext4)));
    }

    Ok(None)
}
