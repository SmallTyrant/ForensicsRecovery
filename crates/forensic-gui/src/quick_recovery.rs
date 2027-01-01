use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use forensic_audit::compute_file_sha256;
use forensic_core::{
    sanitize_output_filename, ArtifactRecord, BlockDevice, ForensicError, ReadStatus,
    RecoveryStatus, ScannedEntry, StructuralCheckState,
};
use forensic_fs::{decode_ntfs_filetime_utc, detect_adapter, MapfileRecoveryReader};
use forensic_io::{
    enumerate_raw_disks, is_linux_whole_disk_name, is_macos_raw_whole_disk_name,
    is_windows_physical_drive_path, resolve_prospective_path, validate_output_isolation,
    FileBlockDevice, RawDiskDevice,
};
use forensic_partition::{analyze_disk_partitions, HuntMode};
use sha2::{Digest, Sha256};

const MAX_RECYCLE_BIN_I_META_BYTES: u64 = 64 * 1024;
const LARGE_SCAN_NOTICE_THRESHOLD: usize = 1_900_000;

/// Read-only slice adapter over a partition region of an underlying [`BlockDevice`].
struct PartitionSliceDevice {
    inner: Arc<dyn BlockDevice>,
    offset: u64,
    len: u64,
}

impl PartitionSliceDevice {
    fn new(inner: Arc<dyn BlockDevice>, offset: u64, len: u64) -> Self {
        Self { inner, offset, len }
    }
}

impl BlockDevice for PartitionSliceDevice {
    fn device_id(&self) -> &str {
        self.inner.device_id()
    }

    fn size_bytes(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> forensic_core::CoreResult<ReadStatus> {
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }
        if offset >= self.len {
            return Ok(ReadStatus::Partial { bytes_read: 0 });
        }
        let max_len = ((self.len - offset) as usize).min(buf.len());
        self.inner
            .read_at(self.offset.saturating_add(offset), &mut buf[..max_len])
    }
}

/// Source target selectable in Quick (Standard) Recovery mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickSourceKind {
    LogicalDrive {
        drive_root: PathBuf,
        volume_path: String,
    },
    PhysicalDisk {
        device_path: String,
    },
    ImageFile {
        path: PathBuf,
    },
}

impl QuickSourceKind {
    pub fn display_key(&self) -> String {
        match self {
            Self::LogicalDrive { drive_root, .. } => drive_root.display().to_string(),
            Self::PhysicalDisk { device_path } => device_path.clone(),
            Self::ImageFile { path } => path.display().to_string(),
        }
    }
}

/// Clickable disk / drive card presented in Quick Recovery mode.
#[derive(Debug, Clone)]
pub struct QuickDiskChoice {
    pub id: String,
    pub display_name: String,
    pub detail: String,
    pub source: QuickSourceKind,
}

/// Internal backing locator used to recover a single checked deleted item.
#[derive(Debug, Clone)]
pub enum QuickItemBacking {
    FilesystemEntry {
        source: QuickSourceKind,
        partition_offset: u64,
        partition_len: u64,
        entry: Box<ScannedEntry>,
    },
    RecycleBinFile {
        data_file_path: PathBuf,
    },
}

/// A file row displayed with a checkbox in Standard / Full-Image Selective Recovery mode.
#[derive(Debug, Clone)]
pub struct QuickDeletedItem {
    pub selected: bool,
    pub item_key: String,
    pub file_name: String,
    pub original_path: String,
    pub size_bytes: u64,
    pub is_deleted: bool,
    pub deleted_or_modified_time: String,
    pub source_label: String,
    pub backing: QuickItemBacking,
}

/// Post-recovery hash & integrity verification state for color-coded UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickVerifyStatus {
    /// Green: recovered completely and Read-back SHA-256 matches source stream SHA-256.
    HashMatched,
    /// Amber/Yellow: recovered with hash mismatch or partial bad-sector/truncation degradation.
    HashMismatchOrDegraded { reason: String },
    /// Red: recovery failed or target file is completely empty/TRIM-zeroed.
    Failed { reason: String },
}

/// Per-item post-recovery verification outcome keyed by `QuickDeletedItem::item_key`.
#[derive(Debug, Clone)]
pub struct QuickItemRecoveryResult {
    pub status: QuickVerifyStatus,
    pub source_sha256: Option<String>,
    pub recovered_sha256: Option<String>,
    pub recovered_bytes: u64,
}

/// Result returned from scanning a selected disk/drive/image for files.
#[derive(Debug, Clone)]
pub struct QuickScanResult {
    pub items: Vec<QuickDeletedItem>,
    pub note: Option<String>,
}

/// Result returned after recovering and Read-back SHA-256 verifying the user's checked files.
#[derive(Debug, Clone)]
pub struct QuickRecoverSummary {
    pub matched_count: usize,
    pub mismatch_or_degraded_count: usize,
    pub failed_count: usize,
    pub total_recovered_bytes: u64,
    pub output_dir: PathBuf,
    pub detail_log: String,
    pub artifacts: Vec<ArtifactRecord>,
    pub item_results: BTreeMap<String, QuickItemRecoveryResult>,
}

/// Enumerates mounted drive letters (Windows) and accessible physical disks for Quick Recovery.
pub fn enumerate_quick_disks() -> Vec<QuickDiskChoice> {
    let mut choices = Vec::new();

    #[cfg(target_os = "windows")]
    {
        for letter in 'A'..='Z' {
            let root = format!("{letter}:\\");
            let root_path = PathBuf::from(&root);
            if root_path.exists() {
                let vol_path = format!(r"\\.\{letter}:");
                choices.push(QuickDiskChoice {
                    id: root.clone(),
                    display_name: format!("{letter}: 드라이브 ({root})"),
                    detail: String::from("Mounted Volume / Recycle Bin"),
                    source: QuickSourceKind::LogicalDrive {
                        drive_root: root_path,
                        volume_path: vol_path,
                    },
                });
            }
        }
    }

    if let Ok(raw_disks) = enumerate_raw_disks() {
        for disk in raw_disks {
            let gb = disk.size_bytes / (1024 * 1024 * 1024);
            let detail = format!("{} · {} GB", disk.model, gb);
            choices.push(QuickDiskChoice {
                id: disk.device_path.clone(),
                display_name: disk.device_path.clone(),
                detail,
                source: QuickSourceKind::PhysicalDisk {
                    device_path: disk.device_path,
                },
            });
        }
    }

    choices
}

fn open_source_readonly(source: &QuickSourceKind) -> Result<Arc<dyn BlockDevice>, String> {
    match source {
        QuickSourceKind::LogicalDrive { volume_path, .. } => {
            let dev = RawDiskDevice::open_readonly(volume_path).map_err(|e| e.to_string())?;
            Ok(Arc::new(dev))
        }
        QuickSourceKind::PhysicalDisk { device_path } => {
            let dev = RawDiskDevice::open_readonly(device_path).map_err(|e| e.to_string())?;
            Ok(Arc::new(dev))
        }
        QuickSourceKind::ImageFile { path } => {
            let path_str = path.display().to_string();
            let looks_raw = is_windows_physical_drive_path(&path_str)
                || path_str.strip_prefix("/dev/").is_some_and(|n| {
                    is_linux_whole_disk_name(n) || is_macos_raw_whole_disk_name(n)
                });
            if looks_raw {
                let dev = RawDiskDevice::open_readonly(&path_str).map_err(|e| e.to_string())?;
                Ok(Arc::new(dev))
            } else {
                let dev = FileBlockDevice::open(path).map_err(|e| e.to_string())?;
                Ok(Arc::new(dev))
            }
        }
    }
}

fn best_timestamp_for_entry(entry: &ScannedEntry) -> String {
    for key in ["deleted", "modified", "changed", "created", "accessed"] {
        if let Some(ts) = entry.timestamps_utc.get(key) {
            return ts.value.clone();
        }
    }
    entry
        .timestamps_utc
        .values()
        .next()
        .map(|ts| ts.value.clone())
        .unwrap_or_default()
}

/// Parses a Windows `$Recycle.Bin` `$I*` metadata file (Vista/Win7 v1 and Win10/11 v2)
/// returning `(original_size_bytes, deleted_utc_iso8601, original_path)`.
pub fn parse_windows_recycle_bin_i_file(bytes: &[u8]) -> Option<(u64, String, String)> {
    if bytes.len() < 28 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let file_size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let deleted_filetime = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
    let deleted_iso = decode_ntfs_filetime_utc(deleted_filetime)
        .map(|t| t.value)
        .unwrap_or_default();

    let utf16_slice = match version {
        1 => {
            // Header v1: path starts at offset 24 (null-terminated UTF-16LE)
            &bytes[24..]
        }
        2 => {
            // Header v2: offset 24..28 is u32 char count, path starts at offset 28
            let char_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
            let byte_len = char_len.saturating_mul(2);
            let end = 28usize.saturating_add(byte_len).min(bytes.len());
            &bytes[28..end]
        }
        _ => return None,
    };

    let mut code_units = Vec::with_capacity(utf16_slice.len() / 2);
    for &[lo, hi] in utf16_slice.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes([lo, hi]);
        if cu == 0 {
            break;
        }
        code_units.push(cu);
    }
    let orig_path = String::from_utf16_lossy(&code_units);
    if orig_path.trim().is_empty() {
        return None;
    }
    Some((file_size, deleted_iso, orig_path))
}

fn scan_windows_recycle_bin(
    drive_root: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> Vec<QuickDeletedItem> {
    let mut items = Vec::new();
    let rb_root = drive_root.join("$Recycle.Bin");
    let Ok(sid_dirs) = fs::read_dir(&rb_root) else {
        return items;
    };

    for sid_entry in sid_dirs.flatten() {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            break;
        }
        let sid_path = sid_entry.path();
        if !sid_path.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&sid_path) else {
            continue;
        };
        for file_entry in entries.flatten() {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return items;
            }
            let p = file_entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(suffix) = name.strip_prefix("$I") else {
                continue;
            };
            // Guard against oversized/corrupt `$I*` files before reading into RAM
            let Ok(i_meta_stat) = fs::metadata(&p) else {
                continue;
            };
            if i_meta_stat.len() < 28 || i_meta_stat.len() > MAX_RECYCLE_BIN_I_META_BYTES {
                continue;
            }
            let data_path = sid_path.join(format!("$R{suffix}"));
            if !data_path.is_file() {
                continue;
            }
            let Ok(meta_bytes) = fs::read(&p) else {
                continue;
            };
            let Some((orig_size, deleted_time, orig_path)) =
                parse_windows_recycle_bin_i_file(&meta_bytes)
            else {
                continue;
            };

            let mut file_name = Path::new(&orig_path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(String::from)
                .unwrap_or_else(|| format!("deleted_{suffix}"));
            // If `$I` metadata path omitted an extension that `$R` carries, preserve `$R`'s extension.
            if Path::new(&file_name).extension().is_none() {
                if let Some(r_ext) = data_path.extension().and_then(|e| e.to_str()) {
                    if !r_ext.is_empty() {
                        file_name.push('.');
                        file_name.push_str(r_ext);
                    }
                }
            }
            let actual_size = fs::metadata(&data_path)
                .map(|m| m.len())
                .unwrap_or(orig_size);

            items.push(QuickDeletedItem {
                selected: false,
                item_key: format!("rb:{}", data_path.display()),
                file_name,
                original_path: orig_path,
                size_bytes: actual_size,
                is_deleted: true,
                deleted_or_modified_time: deleted_time,
                source_label: String::from("RecycleBin"),
                backing: QuickItemBacking::RecycleBinFile {
                    data_file_path: data_path,
                },
            });
        }
    }

    items
}

fn scan_raw_filesystem_entries(
    source: &QuickSourceKind,
    dev: Arc<dyn BlockDevice>,
    include_active_files: bool,
    cancel_flag: Option<&AtomicBool>,
) -> Result<(Vec<QuickDeletedItem>, bool), String> {
    let mut regions: Vec<(u64, u64)> = Vec::new();
    if let Ok(analysis) = analyze_disk_partitions(dev.as_ref(), HuntMode::FastAligned1MiB, false) {
        for part in analysis.partitions {
            if part.size_bytes > 0 {
                regions.push((part.start_offset_bytes, part.size_bytes));
            }
        }
    }
    if regions.is_empty() && dev.size_bytes() > 0 {
        regions.push((0, dev.size_bytes()));
    }

    let mut items = Vec::new();
    let mut hit_large_cap = false;
    for (offset, len) in regions {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(String::from("Scan cancelled by user."));
        }
        let slice = PartitionSliceDevice::new(Arc::clone(&dev), offset, len);
        let adapter = match detect_adapter(&slice) {
            Ok(Some(a)) => a,
            _ => continue,
        };
        let entries = match adapter.scan_entries(&slice) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entries.len() >= LARGE_SCAN_NOTICE_THRESHOLD {
            hit_large_cap = true;
        }
        for entry in entries {
            if !include_active_files && !entry.is_deleted {
                continue;
            }
            let ts = best_timestamp_for_entry(&entry);
            let key = format!("fs:{offset}:{}", entry.entry_id);
            items.push(QuickDeletedItem {
                selected: false,
                item_key: key,
                file_name: entry.file_name.clone(),
                original_path: entry.original_path.clone(),
                size_bytes: entry.size_bytes,
                is_deleted: entry.is_deleted,
                deleted_or_modified_time: ts,
                source_label: entry.discovery_method.clone(),
                backing: QuickItemBacking::FilesystemEntry {
                    source: source.clone(),
                    partition_offset: offset,
                    partition_len: len,
                    entry: Box::new(entry),
                },
            });
        }
    }

    Ok((items, hit_large_cap))
}

/// Scans `source` read-only and returns recently deleted files sorted by most recent timestamp first.
#[cfg(test)]
pub fn scan_recently_deleted(source: &QuickSourceKind) -> Result<QuickScanResult, String> {
    scan_recently_deleted_with_cancel(source, false, None)
}

/// Scans `source` read-only with optional inclusion of active (non-deleted) files and cooperative cancellation.
pub fn scan_recently_deleted_with_cancel(
    source: &QuickSourceKind,
    include_active_files: bool,
    cancel_flag: Option<&AtomicBool>,
) -> Result<QuickScanResult, String> {
    let mut items = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    match source {
        QuickSourceKind::LogicalDrive { drive_root, .. } => {
            // 1. Always collect Windows Recycle Bin entries if present (works without Admin!)
            let rb_items = scan_windows_recycle_bin(drive_root, cancel_flag);
            let rb_count = rb_items.len();
            items.extend(rb_items);

            if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err(String::from("Scan cancelled by user."));
            }

            // 2. Also attempt raw read-only volume scan (succeeds when elevated as Administrator)
            match open_source_readonly(source) {
                Ok(dev) => {
                    if let Ok((fs_items, hit_cap)) =
                        scan_raw_filesystem_entries(source, dev, include_active_files, cancel_flag)
                    {
                        items.extend(fs_items);
                        if hit_cap {
                            notes.push(String::from(
                                "Note: Very large file count (2,000,000+ records) reached safety scan limit; use Forensic Recovery mode for full deep-disk cataloging.",
                            ));
                        }
                    }
                }
                Err(err) => {
                    notes.push(format!(
                        "Raw volume access requires Administrator privileges ({err}); showing {rb_count} Recycle Bin item(s)."
                    ));
                }
            }
        }
        QuickSourceKind::PhysicalDisk { .. } | QuickSourceKind::ImageFile { .. } => {
            let dev = open_source_readonly(source)?;
            let (fs_items, hit_cap) =
                scan_raw_filesystem_entries(source, dev, include_active_files, cancel_flag)?;
            items.extend(fs_items);
            if hit_cap {
                notes.push(String::from(
                    "Note: Very large file count (2,000,000+ records) reached safety scan limit; use Forensic Recovery mode for full deep-disk cataloging.",
                ));
            }
        }
    }

    // Deduplicate by item_key and sort most-recently deleted/modified first
    let mut seen = HashSet::new();
    items.retain(|it| seen.insert(it.item_key.clone()));
    items.sort_by(|a, b| {
        b.deleted_or_modified_time
            .cmp(&a.deleted_or_modified_time)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    let note = if notes.is_empty() {
        None
    } else {
        Some(notes.join(" | "))
    };
    Ok(QuickScanResult { items, note })
}

fn windows_drive_prefix_lower(path: &Path) -> Option<String> {
    let resolved = resolve_prospective_path(path);
    for comp in resolved.components() {
        if let Component::Prefix(p) = comp {
            let s = p.as_os_str().to_string_lossy().to_ascii_lowercase();
            let clean = s.trim_start_matches(r"\\?\").trim_start_matches(r"\\.\");
            if clean.len() == 2 && clean.ends_with(':') {
                return Some(String::from(clean));
            }
        }
    }
    None
}

/// Checks whether `output_dir` conflicts with `source` (same drive letter, same physical disk,
/// or inside the source path). Returns `Some(drive_or_reason)` when blocked, `None` when safe.
pub fn check_quick_output_dir_conflict(
    source: &QuickSourceKind,
    output_dir: &Path,
) -> Option<String> {
    if output_dir.as_os_str().is_empty() {
        return None;
    }
    match source {
        QuickSourceKind::LogicalDrive {
            drive_root,
            volume_path,
        } => {
            if let (Some(src_drv), Some(out_drv)) = (
                windows_drive_prefix_lower(drive_root),
                windows_drive_prefix_lower(output_dir),
            ) {
                if src_drv == out_drv {
                    return Some(src_drv.to_ascii_uppercase());
                }
            }
            if validate_output_isolation(volume_path, Some(drive_root), output_dir).is_err() {
                return Some(drive_root.display().to_string());
            }
            None
        }
        QuickSourceKind::PhysicalDisk { device_path } => {
            if validate_output_isolation(device_path, None, output_dir).is_err() {
                return Some(device_path.clone());
            }
            None
        }
        QuickSourceKind::ImageFile { path } => {
            if validate_output_isolation(&path.display().to_string(), Some(path), output_dir)
                .is_err()
            {
                return Some(path.display().to_string());
            }
            None
        }
    }
}

fn validate_quick_item_output_safety(
    backing: &QuickItemBacking,
    output_dir: &Path,
) -> Result<(), String> {
    match backing {
        QuickItemBacking::FilesystemEntry { source, .. } => {
            if let Some(conflict) = check_quick_output_dir_conflict(source, output_dir) {
                return Err(format!(
                    "Safety block: output folder '{}' cannot be on the same source drive/device ({conflict}). Please choose a different drive.",
                    output_dir.display()
                ));
            }
            Ok(())
        }
        QuickItemBacking::RecycleBinFile { data_file_path } => {
            validate_output_isolation(
                &data_file_path.display().to_string(),
                Some(data_file_path),
                output_dir,
            )
            .map_err(|e| format!("Safety block: {e}"))?;

            // Strictly block saving onto the same Windows volume drive as `$Recycle.Bin`
            if let (Some(src_drv), Some(out_drv)) = (
                windows_drive_prefix_lower(data_file_path),
                windows_drive_prefix_lower(output_dir),
            ) {
                if src_drv == out_drv {
                    return Err(format!(
                        "Safety block: output folder '{}' is on the same drive ({}) as the source volume. Please choose a folder on a different drive (e.g. external USB or another partition) to avoid overwriting deleted data.",
                        output_dir.display(),
                        src_drv.to_ascii_uppercase()
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Recovers ONLY the checked (`selected == true`) items into `output_dir` using sanitized filenames.
#[cfg(test)]
pub fn recover_selected_items(
    items: &[QuickDeletedItem],
    output_dir: &Path,
) -> Result<QuickRecoverSummary, String> {
    recover_selected_items_with_cancel(items, output_dir, None)
}

/// Recovers ONLY the checked (`selected == true`) items into `output_dir` with cooperative cancellation.
pub fn recover_selected_items_with_cancel(
    items: &[QuickDeletedItem],
    output_dir: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> Result<QuickRecoverSummary, String> {
    let selected: Vec<&QuickDeletedItem> = items.iter().filter(|i| i.selected).collect();
    if selected.is_empty() {
        return Err(String::from("No files selected for recovery."));
    }

    // Validate output isolation BEFORE creating `output_dir` so zero directories are ever created on a source drive!
    for item in &selected {
        validate_quick_item_output_safety(&item.backing, output_dir)?;
    }

    fs::create_dir_all(output_dir).map_err(|e| format!("Failed to create output folder: {e}"))?;

    let mut matched_count = 0usize;
    let mut mismatch_or_degraded_count = 0usize;
    let mut failed_count = 0usize;
    let mut total_recovered_bytes = 0u64;
    let mut artifacts = Vec::new();
    let mut item_results: BTreeMap<String, QuickItemRecoveryResult> = BTreeMap::new();
    let mut log_lines = Vec::new();
    let mut cached_dev: Option<(String, Arc<dyn BlockDevice>)> = None;

    for (idx, item) in selected.iter().enumerate() {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            log_lines.push(String::from("[CANCELLED] Stopped by user request."));
            break;
        }
        let art_id = format!("QREC-{:06}", idx + 1);
        match &item.backing {
            QuickItemBacking::RecycleBinFile { data_file_path } => {
                // Sanitize safely while keeping a clean user-facing original filename + extension.
                let prefixed = sanitize_output_filename(&art_id, &item.file_name);
                let clean_name = prefixed
                    .split_once("__")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&prefixed);
                let dest = unique_destination_path(output_dir, clean_name);
                match copy_readonly_file_with_sha256(data_file_path, &dest) {
                    Ok((bytes, src_sha)) => {
                        total_recovered_bytes = total_recovered_bytes.saturating_add(bytes);
                        match compute_file_sha256(&dest) {
                            Ok(rb_sha) if rb_sha == src_sha => {
                                matched_count += 1;
                                log_lines.push(format!(
                                    "[HASH_OK] {} -> {} ({} bytes, SHA256={})",
                                    item.file_name,
                                    dest.display(),
                                    bytes,
                                    rb_sha
                                ));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMatched,
                                        source_sha256: Some(src_sha),
                                        recovered_sha256: Some(rb_sha),
                                        recovered_bytes: bytes,
                                    },
                                );
                            }
                            Ok(rb_sha) => {
                                mismatch_or_degraded_count += 1;
                                let reason = format!(
                                    "SHA-256 mismatch after write (source={src_sha}, saved={rb_sha})"
                                );
                                log_lines
                                    .push(format!("[HASH_MISMATCH] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMismatchOrDegraded {
                                            reason,
                                        },
                                        source_sha256: Some(src_sha),
                                        recovered_sha256: Some(rb_sha),
                                        recovered_bytes: bytes,
                                    },
                                );
                            }
                            Err(err) => {
                                mismatch_or_degraded_count += 1;
                                let reason = format!("Read-back hash verification failed: {err}");
                                log_lines.push(format!(
                                    "[HASH_VERIFY_ERR] {}: {reason}",
                                    item.file_name
                                ));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMismatchOrDegraded {
                                            reason,
                                        },
                                        source_sha256: Some(src_sha),
                                        recovered_sha256: None,
                                        recovered_bytes: bytes,
                                    },
                                );
                            }
                        }
                    }
                    Err(err) => {
                        failed_count += 1;
                        let reason = err.to_string();
                        log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                        item_results.insert(
                            item.item_key.clone(),
                            QuickItemRecoveryResult {
                                status: QuickVerifyStatus::Failed { reason },
                                source_sha256: None,
                                recovered_sha256: None,
                                recovered_bytes: 0,
                            },
                        );
                    }
                }
            }
            QuickItemBacking::FilesystemEntry {
                source,
                partition_offset,
                partition_len,
                entry,
            } => {
                let src_key = source.display_key();
                let dev = match &cached_dev {
                    Some((k, d)) if k == &src_key => Arc::clone(d),
                    _ => match open_source_readonly(source) {
                        Ok(d) => {
                            cached_dev = Some((src_key, Arc::clone(&d)));
                            d
                        }
                        Err(err) => {
                            failed_count += 1;
                            log_lines.push(format!("[FAIL] {}: {}", item.file_name, err));
                            item_results.insert(
                                item.item_key.clone(),
                                QuickItemRecoveryResult {
                                    status: QuickVerifyStatus::Failed { reason: err },
                                    source_sha256: None,
                                    recovered_sha256: None,
                                    recovered_bytes: 0,
                                },
                            );
                            continue;
                        }
                    },
                };

                let slice = PartitionSliceDevice::new(dev, *partition_offset, *partition_len);
                let adapter = match detect_adapter(&slice) {
                    Ok(Some(a)) => a,
                    Ok(None) => {
                        failed_count += 1;
                        let reason = String::from("filesystem adapter not detected");
                        log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                        item_results.insert(
                            item.item_key.clone(),
                            QuickItemRecoveryResult {
                                status: QuickVerifyStatus::Failed { reason },
                                source_sha256: None,
                                recovered_sha256: None,
                                recovered_bytes: 0,
                            },
                        );
                        continue;
                    }
                    Err(ForensicError::Io(e)) => {
                        failed_count += 1;
                        let reason = e.to_string();
                        log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                        item_results.insert(
                            item.item_key.clone(),
                            QuickItemRecoveryResult {
                                status: QuickVerifyStatus::Failed { reason },
                                source_sha256: None,
                                recovered_sha256: None,
                                recovered_bytes: 0,
                            },
                        );
                        continue;
                    }
                    Err(err) => {
                        failed_count += 1;
                        let reason = err.to_string();
                        log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                        item_results.insert(
                            item.item_key.clone(),
                            QuickItemRecoveryResult {
                                status: QuickVerifyStatus::Failed { reason },
                                source_sha256: None,
                                recovered_sha256: None,
                                recovered_bytes: 0,
                            },
                        );
                        continue;
                    }
                };

                let reader =
                    MapfileRecoveryReader::new(&slice, adapter.as_ref(), None, *partition_offset);
                match reader.recover_entry_to_dir(
                    &art_id,
                    entry,
                    output_dir,
                    StructuralCheckState::NotApplicable,
                ) {
                    Ok(rec) => {
                        // Move `<output_dir>/files/QREC-XXXXXX__name` into clean `<output_dir>/name`
                        // so beginners immediately receive the clean original filename.
                        let mut final_saved_path =
                            rec.recovered_local_path.as_ref().map(PathBuf::from);
                        if let Some(ref orig_saved) = final_saved_path {
                            if orig_saved.exists() {
                                let prefixed = sanitize_output_filename(&art_id, &item.file_name);
                                let clean_name = prefixed
                                    .split_once("__")
                                    .map(|(_, rest)| rest)
                                    .unwrap_or(&prefixed);
                                let friendly_dest = unique_destination_path(output_dir, clean_name);
                                if fs::rename(orig_saved, &friendly_dest).is_ok() {
                                    final_saved_path = Some(friendly_dest);
                                }
                            }
                        }

                        // Re-read saved file from disk and compare Read-back SHA-256 against source stream SHA-256!
                        let source_sha = rec.sha256_recovered.clone();
                        let readback_sha = final_saved_path
                            .as_ref()
                            .filter(|p| p.exists())
                            .and_then(|p| compute_file_sha256(p).ok());

                        match &rec.status {
                            RecoveryStatus::Failed { reason } => {
                                failed_count += 1;
                                log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::Failed {
                                            reason: reason.clone(),
                                        },
                                        source_sha256: source_sha,
                                        recovered_sha256: readback_sha,
                                        recovered_bytes: rec.recovered_bytes,
                                    },
                                );
                            }
                            RecoveryStatus::ZeroedOrTrimmed => {
                                failed_count += 1;
                                let reason = String::from(
                                    "All bytes are 0x00 (SSD TRIM or wiped clusters — original content gone)",
                                );
                                log_lines.push(format!("[FAIL_TRIM] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::Failed { reason },
                                        source_sha256: source_sha,
                                        recovered_sha256: readback_sha,
                                        recovered_bytes: rec.recovered_bytes,
                                    },
                                );
                            }
                            RecoveryStatus::PartialBadSector {
                                readable_bytes,
                                total_bytes,
                                ..
                            } => {
                                mismatch_or_degraded_count += 1;
                                total_recovered_bytes =
                                    total_recovered_bytes.saturating_add(rec.recovered_bytes);
                                let reason = format!(
                                    "Partial bad sectors ({readable_bytes}/{total_bytes} bytes readable; hash differs from intact original)"
                                );
                                log_lines
                                    .push(format!("[PARTIAL_BAD] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMismatchOrDegraded {
                                            reason,
                                        },
                                        source_sha256: source_sha,
                                        recovered_sha256: readback_sha,
                                        recovered_bytes: rec.recovered_bytes,
                                    },
                                );
                            }
                            RecoveryStatus::PartialTruncated {
                                recovered_bytes,
                                expected_bytes,
                            } => {
                                mismatch_or_degraded_count += 1;
                                total_recovered_bytes =
                                    total_recovered_bytes.saturating_add(rec.recovered_bytes);
                                let reason = format!(
                                    "Truncated ({recovered_bytes}/{expected_bytes} bytes; hash differs from intact original)"
                                );
                                log_lines.push(format!("[TRUNCATED] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMismatchOrDegraded {
                                            reason,
                                        },
                                        source_sha256: source_sha,
                                        recovered_sha256: readback_sha,
                                        recovered_bytes: rec.recovered_bytes,
                                    },
                                );
                            }
                            RecoveryStatus::RecoveredCarvedConflict { reason } => {
                                mismatch_or_degraded_count += 1;
                                total_recovered_bytes =
                                    total_recovered_bytes.saturating_add(rec.recovered_bytes);
                                log_lines.push(format!("[CONFLICT] {}: {reason}", item.file_name));
                                item_results.insert(
                                    item.item_key.clone(),
                                    QuickItemRecoveryResult {
                                        status: QuickVerifyStatus::HashMismatchOrDegraded {
                                            reason: reason.clone(),
                                        },
                                        source_sha256: source_sha,
                                        recovered_sha256: readback_sha,
                                        recovered_bytes: rec.recovered_bytes,
                                    },
                                );
                            }
                            RecoveryStatus::VerifiedFull | RecoveryStatus::CompleteUnverified => {
                                total_recovered_bytes =
                                    total_recovered_bytes.saturating_add(rec.recovered_bytes);
                                let hashes_match = match (&source_sha, &readback_sha) {
                                    (Some(a), Some(b)) => a == b,
                                    _ => false,
                                };
                                if hashes_match {
                                    matched_count += 1;
                                    log_lines.push(format!(
                                        "[HASH_OK] {} ({} bytes, SHA256={})",
                                        rec.file_name,
                                        rec.recovered_bytes,
                                        readback_sha.as_deref().unwrap_or("-")
                                    ));
                                    item_results.insert(
                                        item.item_key.clone(),
                                        QuickItemRecoveryResult {
                                            status: QuickVerifyStatus::HashMatched,
                                            source_sha256: source_sha,
                                            recovered_sha256: readback_sha,
                                            recovered_bytes: rec.recovered_bytes,
                                        },
                                    );
                                } else {
                                    mismatch_or_degraded_count += 1;
                                    let reason = format!(
                                        "Read-back SHA-256 mismatch (source={}, saved={})",
                                        source_sha.as_deref().unwrap_or("none"),
                                        readback_sha.as_deref().unwrap_or("none")
                                    );
                                    log_lines.push(format!(
                                        "[HASH_MISMATCH] {}: {reason}",
                                        rec.file_name
                                    ));
                                    item_results.insert(
                                        item.item_key.clone(),
                                        QuickItemRecoveryResult {
                                            status: QuickVerifyStatus::HashMismatchOrDegraded {
                                                reason,
                                            },
                                            source_sha256: source_sha,
                                            recovered_sha256: readback_sha,
                                            recovered_bytes: rec.recovered_bytes,
                                        },
                                    );
                                }
                            }
                        }
                        artifacts.push(rec);
                    }
                    Err(err) => {
                        failed_count += 1;
                        let reason = err.to_string();
                        log_lines.push(format!("[FAIL] {}: {reason}", item.file_name));
                        item_results.insert(
                            item.item_key.clone(),
                            QuickItemRecoveryResult {
                                status: QuickVerifyStatus::Failed { reason },
                                source_sha256: None,
                                recovered_sha256: None,
                                recovered_bytes: 0,
                            },
                        );
                    }
                }
            }
        }
    }

    // Remove empty intermediate `files/` directory when all recovered files moved cleanly into `output_dir`
    let files_subdir = output_dir.join("files");
    if files_subdir.is_dir() {
        let _ = fs::remove_dir(&files_subdir);
    }

    Ok(QuickRecoverSummary {
        matched_count,
        mismatch_or_degraded_count,
        failed_count,
        total_recovered_bytes,
        output_dir: output_dir.to_path_buf(),
        detail_log: log_lines.join("\n"),
        artifacts,
        item_results,
    })
}

fn unique_destination_path(output_dir: &Path, clean_name: &str) -> PathBuf {
    let first = output_dir.join(clean_name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match clean_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (clean_name, None),
    };
    let mut dup = 1u32;
    loop {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({dup}).{e}"),
            None => format!("{stem} ({dup})"),
        };
        let candidate = output_dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
        dup += 1;
    }
}

fn copy_readonly_file_with_sha256(src: &Path, dst: &Path) -> io::Result<(u64, String)> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
    }
    writer.flush()?;
    Ok((total, hex::encode(hasher.finalize())))
}
