use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use forensic_audit::{
    compute_file_sha256, current_binary_sha256, current_utc_iso8601, ToolEnvironment,
};
use forensic_cli::exporters::{export_court_certificate_html, CourtCertificateMeta};
use forensic_core::{
    is_windows_reserved_stem, sanitize_output_filename, ArtifactRecord, ArtifactRecordInit,
    BlockDevice, ForensicError, PhysicalExtent, ReadStatus, RecoveryStatus, ScannedEntry,
    StructuralCheckState,
};
use forensic_fs::{decode_ntfs_filetime_utc, detect_adapter, MapfileRecoveryReader};
use forensic_io::{
    enumerate_raw_disks, is_linux_whole_disk_name, is_macos_raw_whole_disk_name,
    is_windows_physical_drive_path, open_forensic_image_or_file, resolve_prospective_path,
    validate_output_isolation, RawDiskDevice,
};
use forensic_partition::{analyze_disk_partitions, HuntMode};
use sha2::{Digest, Sha256};

const MAX_RECYCLE_BIN_I_META_BYTES: u64 = 64 * 1024;
const LARGE_SCAN_NOTICE_THRESHOLD: usize = 1_900_000;
const MAX_DELETED_SURVIVAL_PROBES_PER_VOLUME: usize = 4_096;
const MAX_PREVIEW_IMAGE_READ_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREVIEW_RAW_READ_BYTES: usize = 64 * 1024;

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
            return Ok(ReadStatus::Eof);
        }
        let max_len = ((self.len - offset).min(buf.len() as u64)) as usize;
        let status = self
            .inner
            .read_at(self.offset.saturating_add(offset), &mut buf[..max_len])?;
        match status {
            ReadStatus::Full if max_len < buf.len() => Ok(ReadStatus::Partial {
                bytes_read: max_len,
            }),
            other => Ok(other),
        }
    }
}

/// Source target selectable in Quick (Standard) Recovery mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickSourceKind {
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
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

/// Pre-recovery survival traffic-light prediction estimated read-only during scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickSurvivalHint {
    /// Green: Extents present, non-zero header, and format signature matches extension (or generic format).
    High,
    /// Amber: Extents present and non-zero, but magic header disagrees with file extension (likely overwritten).
    SuspectOverwrite,
    /// Red: Extent pointers wiped on deletion or initial clusters are 100% 0x00 (SSD TRIM / zeroed).
    ZeroedOrLost,
}

/// Options controlling Standard / Full-Image Selective Recovery output layout and legal reporting.
#[derive(Debug, Clone)]
pub struct QuickRecoverOptions {
    pub preserve_folder_structure: bool,
    pub export_court_certificate: bool,
    pub case_id: String,
    pub operator: String,
}

impl Default for QuickRecoverOptions {
    fn default() -> Self {
        Self {
            preserve_folder_structure: false,
            export_court_certificate: false,
            case_id: String::from("CASE-001"),
            operator: String::from("examiner"),
        }
    }
}

/// Read-only in-memory preview snapshot for a single [`QuickDeletedItem`] before recovery.
#[derive(Debug, Clone)]
pub struct QuickPreviewData {
    pub file_name: String,
    pub original_path: String,
    pub total_size_bytes: u64,
    pub sampled_bytes: usize,
    pub survival_hint: QuickSurvivalHint,
    pub magic_summary: String,
    pub hex_dump: String,
    pub text_preview: Option<String>,
    /// Optional decoded RGBA8 thumbnail `(width, height, rgba_bytes)` for PNG/JPEG/BMP images.
    pub decoded_rgba_thumb: Option<(u32, u32, Vec<u8>)>,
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
    pub survival_hint: QuickSurvivalHint,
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
                    display_name: format!("Volume {letter}: ({root})"),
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
                let dev = open_forensic_image_or_file(path).map_err(|e| e.to_string())?;
                Ok(Arc::from(dev))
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
            let survival_hint = if items.len() < MAX_DELETED_SURVIVAL_PROBES_PER_VOLUME {
                probe_local_file_survival(&data_path, &file_name, actual_size)
            } else {
                QuickSurvivalHint::High
            };

            items.push(QuickDeletedItem {
                selected: false,
                item_key: format!("rb:{}", data_path.display()),
                file_name,
                original_path: orig_path,
                size_bytes: actual_size,
                is_deleted: true,
                survival_hint,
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
) -> Result<(Vec<QuickDeletedItem>, bool, Vec<String>), String> {
    let mut regions: Vec<(u64, u64)> = Vec::new();
    let mut encrypted_notices: Vec<String> = Vec::new();
    if let Ok(analysis) = analyze_disk_partitions(dev.as_ref(), HuntMode::FastAligned1MiB, false) {
        for enc in &analysis.encrypted_volumes {
            encrypted_notices.push(format!(
                "Encrypted volume detected at offset {}: {} — {}",
                enc.offset_bytes,
                enc.scheme.display_name(),
                enc.guidance
            ));
        }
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
        let mut deleted_probes = 0usize;
        for entry in entries {
            if !include_active_files && !entry.is_deleted {
                continue;
            }
            let survival_hint = if !entry.is_deleted {
                QuickSurvivalHint::High
            } else if entry.size_bytes > 0 && entry.physical_extents.is_empty() {
                QuickSurvivalHint::ZeroedOrLost
            } else if deleted_probes < MAX_DELETED_SURVIVAL_PROBES_PER_VOLUME {
                deleted_probes += 1;
                probe_device_entry_survival(&slice, &entry)
            } else {
                QuickSurvivalHint::High
            };
            let ts = best_timestamp_for_entry(&entry);
            let key = format!("fs:{offset}:{}", entry.entry_id);
            items.push(QuickDeletedItem {
                selected: false,
                item_key: key,
                file_name: entry.file_name.clone(),
                original_path: entry.original_path.clone(),
                size_bytes: entry.size_bytes,
                is_deleted: entry.is_deleted,
                survival_hint,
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

    Ok((items, hit_large_cap, encrypted_notices))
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
    forensic_core::report_progress_bps(500);

    match source {
        QuickSourceKind::LogicalDrive { drive_root, .. } => {
            // 1. Always collect Windows Recycle Bin entries if present (works without Admin!)
            let rb_items = scan_windows_recycle_bin(drive_root, cancel_flag);
            let rb_count = rb_items.len();
            items.extend(rb_items);
            forensic_core::report_progress_bps(3000);

            if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err(String::from("Scan cancelled by user."));
            }

            // 2. Also attempt raw read-only volume scan (succeeds when elevated as Administrator)
            match open_source_readonly(source) {
                Ok(dev) => {
                    forensic_core::report_progress_bps(4500);
                    if let Ok((fs_items, hit_cap, enc_notes)) =
                        scan_raw_filesystem_entries(source, dev, include_active_files, cancel_flag)
                    {
                        items.extend(fs_items);
                        notes.extend(enc_notes);
                        if hit_cap {
                            notes.push(String::from(
                                "Note: Very large file count (2,000,000+ records) reached safety scan limit; use Forensic Recovery mode for full deep-disk cataloging.",
                            ));
                        }
                    }
                    forensic_core::report_progress_bps(9200);
                }
                Err(err) => {
                    notes.push(format!(
                        "Raw volume access requires Administrator privileges ({err}); showing {rb_count} Recycle Bin item(s)."
                    ));
                    forensic_core::report_progress_bps(9200);
                }
            }
        }
        QuickSourceKind::PhysicalDisk { .. } | QuickSourceKind::ImageFile { .. } => {
            let dev = open_source_readonly(source)?;
            forensic_core::report_progress_bps(2500);
            let (fs_items, hit_cap, enc_notes) =
                scan_raw_filesystem_entries(source, dev, include_active_files, cancel_flag)?;
            items.extend(fs_items);
            notes.extend(enc_notes);
            forensic_core::report_progress_bps(9200);
            if hit_cap {
                notes.push(String::from(
                    "Note: Very large file count (2,000,000+ records) reached safety scan limit; use Forensic Recovery mode for full deep-disk cataloging.",
                ));
            }
        }
    }

    // Deduplicate by item_key and sort most-recently deleted/modified first
    // (normalizing trailing 'Z' so FAT local timestamps and NTFS/RecycleBin UTC timestamps sort uniformly)
    let mut seen = HashSet::new();
    items.retain(|it| seen.insert(it.item_key.clone()));
    items.sort_by(|a, b| {
        let kb = b.deleted_or_modified_time.trim_end_matches('Z');
        let ka = a.deleted_or_modified_time.trim_end_matches('Z');
        kb.cmp(ka).then_with(|| a.file_name.cmp(&b.file_name))
    });
    forensic_core::report_progress_bps(10_000);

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
    recover_selected_items_with_options(items, output_dir, &QuickRecoverOptions::default(), None)
}

/// Recovers ONLY the checked (`selected == true`) items into `output_dir` with cooperative cancellation.
#[allow(dead_code)]
pub fn recover_selected_items_with_cancel(
    items: &[QuickDeletedItem],
    output_dir: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> Result<QuickRecoverSummary, String> {
    recover_selected_items_with_options(
        items,
        output_dir,
        &QuickRecoverOptions::default(),
        cancel_flag,
    )
}

/// Recovers ONLY the checked (`selected == true`) items into `output_dir` with optional folder-tree
/// preservation, post-recovery format magic-header verification, and Court HTML Certificate export.
pub fn recover_selected_items_with_options(
    items: &[QuickDeletedItem],
    output_dir: &Path,
    options: &QuickRecoverOptions,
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

    let total_target_weight: u64 = selected
        .iter()
        .map(|it| it.size_bytes.max(1))
        .fold(0u64, |acc, v| acc.saturating_add(v))
        .max(1);
    let mut completed_weight: u64 = 0;
    forensic_core::report_progress_bps(0);

    for (idx, item) in selected.iter().enumerate() {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            log_lines.push(String::from("[CANCELLED] Stopped by user request."));
            break;
        }
        let item_weight = item.size_bytes.max(1);
        let art_id = format!("QREC-{:06}", idx + 1);
        let dest_dir = if options.preserve_folder_structure {
            let sub = resolve_preserved_output_dir(output_dir, &item.original_path);
            fs::create_dir_all(&sub)
                .map_err(|e| format!("Failed to create restored subfolder: {e}"))?;
            sub
        } else {
            output_dir.to_path_buf()
        };

        match &item.backing {
            QuickItemBacking::RecycleBinFile { data_file_path } => {
                // Sanitize safely while keeping a clean user-facing original filename + extension.
                let prefixed = sanitize_output_filename(&art_id, &item.file_name);
                let clean_name = prefixed
                    .split_once("__")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&prefixed);
                let dest = unique_destination_path(&dest_dir, clean_name);
                match copy_readonly_file_with_sha256(
                    data_file_path,
                    &dest,
                    completed_weight,
                    total_target_weight,
                    cancel_flag,
                ) {
                    Ok((bytes, src_sha)) => {
                        total_recovered_bytes = total_recovered_bytes.saturating_add(bytes);
                        let magic_issue = check_recovered_file_magic(&dest, &item.file_name, bytes);
                        match compute_file_sha256(&dest) {
                            Ok(rb_sha) if rb_sha == src_sha => {
                                let (rec_status, structural_state) =
                                    if let Some(reason) = magic_issue {
                                        mismatch_or_degraded_count += 1;
                                        log_lines.push(format!(
                                            "[HEADER_WARN] {} -> {} ({reason})",
                                            item.file_name,
                                            dest.display()
                                        ));
                                        item_results.insert(
                                            item.item_key.clone(),
                                            QuickItemRecoveryResult {
                                                status: QuickVerifyStatus::HashMismatchOrDegraded {
                                                    reason: reason.clone(),
                                                },
                                                source_sha256: Some(src_sha),
                                                recovered_sha256: Some(rb_sha.clone()),
                                                recovered_bytes: bytes,
                                            },
                                        );
                                        (
                                            RecoveryStatus::RecoveredCarvedConflict {
                                                reason: reason.clone(),
                                            },
                                            StructuralCheckState::Failed { reason },
                                        )
                                    } else {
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
                                                recovered_sha256: Some(rb_sha.clone()),
                                                recovered_bytes: bytes,
                                            },
                                        );
                                        (
                                            RecoveryStatus::CompleteUnverified,
                                            StructuralCheckState::Passed,
                                        )
                                    };
                                artifacts.push(ArtifactRecord::new(ArtifactRecordInit {
                                    artifact_id: art_id,
                                    status: rec_status,
                                    readable_bytes: bytes,
                                    discovery_method: String::from("RecycleBin"),
                                    original_path: item.original_path.clone(),
                                    recovered_local_path: Some(dest.display().to_string()),
                                    file_name: item.file_name.clone(),
                                    size_bytes: bytes,
                                    recovered_bytes: bytes,
                                    physical_extents: vec![PhysicalExtent::new(0, bytes)],
                                    timestamps_utc: BTreeMap::new(),
                                    bad_sector_count: 0,
                                    bad_substituted_bytes: 0,
                                    sha256_recovered: Some(rb_sha),
                                    structural_check: structural_state,
                                    notes: None,
                                    error_code: None,
                                    extra_metadata: BTreeMap::new(),
                                }));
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
                    Ok(mut rec) => {
                        // Move `<output_dir>/files/QREC-XXXXXX__name` into `<dest_dir>/name`
                        // (either flat or preserving original folder hierarchy!).
                        let mut final_saved_path =
                            rec.recovered_local_path.as_ref().map(PathBuf::from);
                        if let Some(ref orig_saved) = final_saved_path {
                            if orig_saved.exists() {
                                let prefixed = sanitize_output_filename(&art_id, &item.file_name);
                                let clean_name = prefixed
                                    .split_once("__")
                                    .map(|(_, rest)| rest)
                                    .unwrap_or(&prefixed);
                                let friendly_dest = unique_destination_path(&dest_dir, clean_name);
                                if fs::rename(orig_saved, &friendly_dest).is_ok() {
                                    rec.recovered_local_path =
                                        Some(friendly_dest.display().to_string());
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
                                let magic_issue = final_saved_path.as_ref().and_then(|p| {
                                    check_recovered_file_magic(
                                        p,
                                        &item.file_name,
                                        rec.recovered_bytes,
                                    )
                                });

                                if hashes_match && magic_issue.is_none() {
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
                                } else if let Some(reason) = magic_issue {
                                    mismatch_or_degraded_count += 1;
                                    log_lines.push(format!(
                                        "[HEADER_OVERWRITE_SUSPECT] {}: {reason}",
                                        rec.file_name
                                    ));
                                    rec.structural_check = StructuralCheckState::Failed {
                                        reason: reason.clone(),
                                    };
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
        completed_weight = completed_weight.saturating_add(item_weight);
        forensic_core::report_progress_stage(0, 9600, completed_weight, total_target_weight);
    }

    // Remove empty intermediate `files/` directory when all recovered files moved cleanly into `output_dir`
    let files_subdir = output_dir.join("files");
    if files_subdir.is_dir() {
        let _ = fs::remove_dir(&files_subdir);
    }

    if options.export_court_certificate && !artifacts.is_empty() {
        let cert_path = output_dir.join("evidence_certificate.html");
        let bin_sha =
            current_binary_sha256().unwrap_or_else(|_| String::from("unknown_binary_sha256"));
        let env_info = ToolEnvironment::capture("forensic-gui", bin_sha);
        let src_desc = selected
            .first()
            .map(|it| match &it.backing {
                QuickItemBacking::FilesystemEntry { source, .. } => source.display_key(),
                QuickItemBacking::RecycleBinFile { data_file_path } => {
                    data_file_path.display().to_string()
                }
            })
            .unwrap_or_else(|| String::from("selective-recovery"));
        let source_sha256 = selected.first().and_then(|it| match &it.backing {
            QuickItemBacking::FilesystemEntry {
                source: QuickSourceKind::ImageFile { path },
                ..
            } if path.is_file() => forensic_audit::compute_file_sha256(path).ok(),
            _ => None,
        });
        let cert_utc = current_utc_iso8601();
        match export_court_certificate_html(
            &cert_path,
            &CourtCertificateMeta {
                case_id: &options.case_id,
                evidence_id: "EVID-SELECTIVE-001",
                operator: &options.operator,
                source_description: &src_desc,
                source_sha256: source_sha256.as_deref(),
                manifest_pubkey_hex: None,
                key_mode_label: None,
                audit_chain_head_seq: None,
                audit_chain_head_hash: None,
                generated_at_utc: &cert_utc,
                env_info: &env_info,
            },
            &artifacts,
        ) {
            Ok(()) => log_lines.push(format!(
                "[CERTIFICATE] Court-ready HTML hash certificate saved: {}",
                cert_path.display()
            )),
            Err(err) => log_lines.push(format!(
                "[CERTIFICATE_WARN] Failed to write HTML certificate: {err}"
            )),
        }
    }

    forensic_core::report_progress_bps(10_000);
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

/// Sanitizes parent directories from `original_path` and resolves a path-traversal-proof subdirectory under `base_output_dir`.
pub fn resolve_preserved_output_dir(base_output_dir: &Path, original_path: &str) -> PathBuf {
    let segments: Vec<&str> = original_path
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    if segments.len() <= 1 {
        return base_output_dir.to_path_buf();
    }

    let parent_segments = &segments[..segments.len() - 1];
    let mut out = base_output_dir.to_path_buf();
    let mut depth = 0usize;

    for raw_seg in parent_segments {
        if depth >= 16 {
            break;
        }
        let trimmed = raw_seg.trim();
        // Skip `.`, `..`, and Windows drive prefixes like `C:`
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || (trimmed.len() == 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':')
        {
            continue;
        }

        let mut clean: String = trimmed
            .chars()
            .take(80)
            .map(|c| {
                if c.is_control()
                    || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        while clean.ends_with(['.', ' ']) {
            clean.pop();
        }
        if clean.is_empty() {
            continue;
        }
        let stem_check = clean.split('.').next().unwrap_or(&clean);
        if is_windows_reserved_stem(stem_check) {
            clean.insert(0, '_');
        }
        out.push(clean);
        depth += 1;
    }

    out
}

/// Verifies whether `head` matches the expected magic-byte signature for known file extensions.
///
/// Returns `Ok(signature_label)` when valid or when the extension has no fixed magic signature (e.g. `.txt`),
/// and `Err(mismatch_reason)` when `head` contradicts the extension's required container header.
pub fn verify_magic_header_for_extension(
    file_name: &str,
    head: &[u8],
) -> Result<&'static str, String> {
    if head.is_empty() {
        return Ok("Empty (0 bytes)");
    }
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let fail = |expected: &str| -> Result<&'static str, String> {
        Err(format!(
            "Header signature mismatch for '.{ext}' (expected {expected}; clusters may have been overwritten after deletion)"
        ))
    };

    match ext.as_str() {
        "jpg" | "jpeg" => {
            if head.len() >= 3 && head[0..3] == [0xFF, 0xD8, 0xFF] {
                Ok("JPEG Image (FF D8 FF)")
            } else {
                fail("JPEG SOI FF D8 FF")
            }
        }
        "png" => {
            if head.len() >= 8 && &head[0..8] == b"\x89PNG\r\n\x1A\n" {
                Ok("PNG Image (89 50 4E 47)")
            } else {
                fail("PNG 8-byte signature")
            }
        }
        "gif" => {
            if head.len() >= 6 && (&head[0..6] == b"GIF87a" || &head[0..6] == b"GIF89a") {
                Ok("GIF Image")
            } else {
                fail("GIF87a/GIF89a header")
            }
        }
        "bmp" => {
            if head.len() >= 2 && &head[0..2] == b"BM" {
                Ok("BMP Bitmap")
            } else {
                fail("BMP 'BM' header")
            }
        }
        "webp" => {
            if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
                Ok("WebP Image (RIFF/WEBP)")
            } else {
                fail("RIFF..WEBP header")
            }
        }
        "pdf" => {
            if head.len() >= 5 && &head[0..5] == b"%PDF-" {
                Ok("PDF Document (%PDF-)")
            } else {
                fail("%PDF- header")
            }
        }
        "zip" | "docx" | "xlsx" | "pptx" | "hwpx" | "jar" | "apk" => {
            if head.len() >= 4 && (&head[0..4] == b"PK\x03\x04" || &head[0..4] == b"PK\x05\x06") {
                Ok("ZIP / OOXML / HWPX Container (PK)")
            } else {
                fail("ZIP/OOXML/HWPX PK header")
            }
        }
        "hwp" => {
            if (head.len() >= 8 && head[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
                || head.starts_with(b"HWP Document File")
            {
                Ok("Hancom HWP Document (OLE2 / HWP)")
            } else {
                fail("Hancom HWP OLE2 header")
            }
        }
        "doc" | "xls" | "ppt" => {
            if head.len() >= 8 && head[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
                Ok("MS Office OLE2 Compound Document")
            } else {
                fail("OLE2 Compound Document header")
            }
        }
        "7z" => {
            if head.len() >= 6 && head[0..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
                Ok("7-Zip Archive")
            } else {
                fail("7z signature header")
            }
        }
        "rar" => {
            if head.len() >= 6 && &head[0..6] == b"Rar!\x1A\x07" {
                Ok("RAR Archive")
            } else {
                fail("RAR signature header")
            }
        }
        "gz" | "tgz" => {
            if head.len() >= 2 && head[0..2] == [0x1F, 0x8B] {
                Ok("GZIP Compressed Stream")
            } else {
                fail("GZIP 1F 8B header")
            }
        }
        "mp4" | "mov" | "m4a" | "heic" | "heif" => {
            if head.len() >= 8
                && matches!(
                    &head[4..8],
                    b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"styp"
                )
            {
                Ok("ISO-BMFF Media / HEIC / MP4 (ftyp)")
            } else {
                fail("ISO-BMFF ftyp/moov atom header")
            }
        }
        "sqlite" | "sqlite3" => {
            if head.len() >= 16 && &head[0..16] == b"SQLite format 3\0" {
                Ok("SQLite 3 Database")
            } else {
                fail("SQLite 3 header")
            }
        }
        "exe" | "dll" => {
            if head.len() >= 2 && &head[0..2] == b"MZ" {
                Ok("PE Executable (MZ)")
            } else {
                fail("PE 'MZ' header")
            }
        }
        _ => Ok("Unstructured / Text / Raw Data"),
    }
}

fn check_recovered_file_magic(path: &Path, file_name: &str, total_bytes: u64) -> Option<String> {
    if total_bytes == 0 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut head = [0u8; 64];
    let n = f.read(&mut head).ok()?;
    if n == 0 {
        return None;
    }
    verify_magic_header_for_extension(file_name, &head[..n]).err()
}

fn probe_local_file_survival(path: &Path, file_name: &str, size_bytes: u64) -> QuickSurvivalHint {
    if size_bytes == 0 {
        return QuickSurvivalHint::High;
    }
    let Ok(mut f) = File::open(path) else {
        return QuickSurvivalHint::ZeroedOrLost;
    };
    let mut head = [0u8; 64];
    let Ok(n) = f.read(&mut head) else {
        return QuickSurvivalHint::ZeroedOrLost;
    };
    if n == 0 || (n >= 16 && head[..n].iter().all(|&b| b == 0)) {
        return QuickSurvivalHint::ZeroedOrLost;
    }
    if verify_magic_header_for_extension(file_name, &head[..n]).is_err() {
        QuickSurvivalHint::SuspectOverwrite
    } else {
        QuickSurvivalHint::High
    }
}

fn probe_device_entry_survival(slice: &dyn BlockDevice, entry: &ScannedEntry) -> QuickSurvivalHint {
    if entry.size_bytes == 0 {
        return QuickSurvivalHint::High;
    }
    let Some(first_ext) = entry.physical_extents.first() else {
        return QuickSurvivalHint::ZeroedOrLost;
    };
    if first_ext.length_bytes == 0 {
        return QuickSurvivalHint::ZeroedOrLost;
    }
    let peek_len = (entry.size_bytes.min(first_ext.length_bytes).min(64)) as usize;
    if peek_len == 0 {
        return QuickSurvivalHint::ZeroedOrLost;
    }
    let mut head = [0u8; 64];
    let got = match slice.read_at(first_ext.physical_offset, &mut head[..peek_len]) {
        Ok(ReadStatus::Full) => peek_len,
        Ok(ReadStatus::Partial { bytes_read }) => bytes_read,
        _ => return QuickSurvivalHint::SuspectOverwrite,
    };
    if got == 0 || (got >= 16 && head[..got].iter().all(|&b| b == 0)) {
        return QuickSurvivalHint::ZeroedOrLost;
    }
    if verify_magic_header_for_extension(&entry.file_name, &head[..got]).is_err() {
        QuickSurvivalHint::SuspectOverwrite
    } else {
        QuickSurvivalHint::High
    }
}

fn is_previewable_image_ext(file_name: &str) -> bool {
    Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "png" | "jpg" | "jpeg" | "bmp"
            )
        })
}

fn format_hex_ascii_dump(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    if slice.is_empty() {
        return String::from("(0 bytes)");
    }
    let mut out = String::new();
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let off = row_idx * 16;
        out.push_str(&format!("{off:04X}: "));
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                out.push_str(&format!("{b:02X} "));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str("| ");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('\n');
    }
    out
}

fn extract_readable_text_preview(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let sample = &bytes[..bytes.len().min(8 * 1024)];

    // 1. UTF-16LE BOM (`FF FE`) or alternating ASCII-zero UTF-16LE heuristic
    let looks_utf16le = sample.starts_with(&[0xFF, 0xFE])
        || (sample.len() >= 16
            && sample
                .as_chunks::<2>()
                .0
                .iter()
                .take(16)
                .filter(|pair| {
                    pair[1] == 0 && (pair[0].is_ascii_graphic() || pair[0].is_ascii_whitespace())
                })
                .count()
                >= 12);
    if looks_utf16le {
        let body = sample.strip_prefix(&[0xFF, 0xFE]).unwrap_or(sample);
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .take(2_000)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        if !units.is_empty() {
            let decoded = String::from_utf16_lossy(&units);
            if !decoded.trim().is_empty() {
                return Some(decoded);
            }
        }
    }

    // 2. UTF-8 text check (allow truncation right inside a trailing multi-byte UTF-8 sequence)
    let utf8_str = match std::str::from_utf8(sample) {
        Ok(s) => Some(s),
        Err(e) if e.valid_up_to() >= 16 && e.error_len().is_none() => {
            std::str::from_utf8(&sample[..e.valid_up_to()]).ok()
        }
        _ => None,
    }?;

    let total_chars = utf8_str.chars().take(1_024).count();
    if total_chars == 0 {
        return None;
    }
    let ctrl_chars = utf8_str
        .chars()
        .take(1_024)
        .filter(|&c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    if ctrl_chars * 20 > total_chars {
        return None;
    }

    let snippet: String = utf8_str.chars().take(1_600).collect();
    if snippet.trim().is_empty() {
        None
    } else {
        Some(snippet)
    }
}

/// Reads a bounded initial window of `item` strictly Read-Only to build an instant
/// image thumbnail, text snippet, and 256-byte Hex+ASCII header preview before recovery.
pub fn read_quick_item_preview(item: &QuickDeletedItem) -> Result<QuickPreviewData, String> {
    let want_image = is_previewable_image_ext(&item.file_name)
        || Path::new(&item.file_name)
            .extension()
            .and_then(|e| e.to_str())
            .is_none();
    let max_read = if want_image {
        MAX_PREVIEW_IMAGE_READ_BYTES
    } else {
        MAX_PREVIEW_RAW_READ_BYTES
    };
    let cap = (item.size_bytes.min(max_read as u64)) as usize;

    let mut raw_bytes: Vec<u8> = Vec::with_capacity(cap.min(64 * 1024));
    match &item.backing {
        QuickItemBacking::RecycleBinFile { data_file_path } => {
            let f = File::open(data_file_path).map_err(|e| e.to_string())?;
            f.take(cap as u64)
                .read_to_end(&mut raw_bytes)
                .map_err(|e| e.to_string())?;
        }
        QuickItemBacking::FilesystemEntry {
            source,
            partition_offset,
            partition_len,
            entry,
        } => {
            let dev = open_source_readonly(source)?;
            let slice = PartitionSliceDevice::new(dev, *partition_offset, *partition_len);
            let mut rem = cap;
            for ext in &entry.physical_extents {
                if rem == 0 {
                    break;
                }
                let take = (ext.length_bytes.min(rem as u64)) as usize;
                if take == 0 {
                    continue;
                }
                let prev_len = raw_bytes.len();
                raw_bytes.resize(prev_len + take, 0);
                let got = match slice.read_at(ext.physical_offset, &mut raw_bytes[prev_len..]) {
                    Ok(ReadStatus::Full) => take,
                    Ok(ReadStatus::Partial { bytes_read }) => bytes_read,
                    Ok(ReadStatus::BadSector {
                        readable_bytes,
                        bad_ranges,
                    }) => {
                        let bsum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                        readable_bytes.saturating_add(bsum).min(take)
                    }
                    Ok(ReadStatus::Eof) => 0,
                    Err(e) => return Err(e.to_string()),
                };
                raw_bytes.truncate(prev_len + got);
                rem = rem.saturating_sub(got);
                if got < take {
                    break;
                }
            }
        }
    }

    let head = &raw_bytes[..raw_bytes.len().min(64)];
    let all_zero = !raw_bytes.is_empty() && raw_bytes.iter().all(|&b| b == 0);
    let (survival_hint, magic_summary) =
        if item.size_bytes > 0 && (raw_bytes.is_empty() || all_zero) {
            (
                QuickSurvivalHint::ZeroedOrLost,
                String::from("All 0x00 / Unallocated (SSD TRIM or wiped clusters)"),
            )
        } else {
            match verify_magic_header_for_extension(&item.file_name, head) {
                Ok(label) => (QuickSurvivalHint::High, String::from(label)),
                Err(reason) => (QuickSurvivalHint::SuspectOverwrite, reason),
            }
        };

    let decoded_rgba_thumb = if !raw_bytes.is_empty() && !all_zero {
        image::load_from_memory(&raw_bytes).ok().map(|img| {
            let thumb = img.thumbnail(360, 220).to_rgba8();
            let (w, h) = thumb.dimensions();
            (w, h, thumb.into_raw())
        })
    } else {
        None
    };

    let text_preview = if decoded_rgba_thumb.is_none() && !all_zero {
        extract_readable_text_preview(&raw_bytes)
    } else {
        None
    };

    let hex_dump = format_hex_ascii_dump(&raw_bytes, 256);

    Ok(QuickPreviewData {
        file_name: item.file_name.clone(),
        original_path: item.original_path.clone(),
        total_size_bytes: item.size_bytes,
        sampled_bytes: raw_bytes.len(),
        survival_hint,
        magic_summary,
        hex_dump,
        text_preview,
        decoded_rgba_thumb,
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

fn copy_readonly_file_with_sha256(
    src: &Path,
    dst: &Path,
    base_weight: u64,
    total_weight: u64,
    cancel_flag: Option<&AtomicBool>,
) -> io::Result<(u64, String)> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled by user",
            ));
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
        forensic_core::report_progress_stage(
            0,
            9600,
            base_weight.saturating_add(total),
            total_weight,
        );
    }
    writer.flush()?;
    Ok((total, hex::encode(hasher.finalize())))
}
