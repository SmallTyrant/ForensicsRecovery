use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::cancel::is_thread_cancelled;
use crate::error::{CoreResult, ForensicError};
use crate::path_safety::is_windows_reserved_stem;
use crate::progress::report_progress_units;

const COPY_BUF_SIZE: usize = 256 * 1024;
const MAX_SEGMENT_BYTES: usize = 180;
const CARVED_FOLDER_NAME: &str = "_Carved_Unallocated";

/// Configuration options for [`restore_original_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreTreeOptions {
    /// Whether to include partially recovered files (`PartialBadSector`, `PartialTruncated`).
    /// Defaults to `true`. `Failed` and `ZeroedOrTrimmed` are always excluded.
    pub include_partial: bool,
}

impl Default for RestoreTreeOptions {
    fn default() -> Self {
        Self {
            include_partial: true,
        }
    }
}

/// Summary returned after copying recovered forensic artifacts into their original folder structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreTreeSummary {
    /// Total number of files successfully copied to `restore_dir` (including `partial_count`).
    pub copied_count: usize,
    /// Number of copied files whose recovery status was `PartialBadSector` or `PartialTruncated`.
    pub partial_count: usize,
    /// Number of rows excluded by status filter (`Failed`, `ZeroedOrTrimmed`, or partial when disabled).
    pub skipped_count: usize,
    /// Number of eligible rows that could not be copied (e.g., missing source file or I/O error).
    pub failed_count: usize,
    /// Destination root directory where the reconstructed folder tree was written.
    pub restore_dir: PathBuf,
}

/// Parsed subset of a single row from `artifacts.csv`.
#[derive(Debug, Clone)]
struct CsvArtifactRow {
    artifact_id: String,
    status: String,
    original_path: String,
    recovered_local_path: String,
    file_name: String,
}

fn is_cancelled(cancel_flag: Option<&AtomicBool>) -> bool {
    cancel_flag.is_some_and(|flag| flag.load(Ordering::Relaxed)) || is_thread_cancelled()
}

fn check_cancelled(cancel_flag: Option<&AtomicBool>) -> CoreResult<()> {
    if is_cancelled(cancel_flag) {
        Err(ForensicError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "restore tree operation cancelled by user",
        )))
    } else {
        Ok(())
    }
}

/// Lexically normalizes a path by resolving `.` and `..` components without requiring
/// the full path to exist on disk.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Strips the Windows `\\?\` verbatim prefix (converting `\\?\UNC\` back to `\\`)
/// so two paths can be compared consistently.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Resolves a path (which may not yet exist) to a canonicalized absolute path for containment checks.
fn resolve_for_comparison(path: &Path) -> CoreResult<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let lex = normalize_lexical(&abs);

    // Walk up until we find the deepest existing ancestor, canonicalize it, then re-append the tail.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = lex.as_path();
    let canonical_base = loop {
        if cursor.exists() {
            match fs::canonicalize(cursor) {
                Ok(c) => break strip_verbatim_prefix(&c),
                Err(_) => break strip_verbatim_prefix(cursor),
            }
        }
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                cursor = parent;
            }
            _ => break strip_verbatim_prefix(cursor),
        }
    };

    let mut resolved = canonical_base;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(normalize_lexical(&resolved))
}

/// Returns `true` if `candidate` is equal to `base` or strictly inside `base`.
/// Uses case-insensitive comparison on Windows and exact comparison on Unix.
pub fn is_same_or_subpath(base: &Path, candidate: &Path) -> CoreResult<bool> {
    let norm_base = resolve_for_comparison(base)?;
    let norm_cand = resolve_for_comparison(candidate)?;

    #[cfg(windows)]
    {
        let base_comps: Vec<String> = norm_base
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        let cand_comps: Vec<String> = norm_cand
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        Ok(
            cand_comps.len() >= base_comps.len()
                && cand_comps[..base_comps.len()] == base_comps[..],
        )
    }

    #[cfg(not(windows))]
    {
        Ok(norm_cand == norm_base || norm_cand.starts_with(&norm_base))
    }
}

/// Converts a path into a Windows extended-length (`\\?\`) path when running on Windows
/// so paths exceeding the 260-character MAX_PATH limit succeed reliably.
#[cfg(windows)]
pub fn to_long_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }
    let abs = if path.is_absolute() {
        normalize_lexical(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        normalize_lexical(&cwd.join(path))
    } else {
        return path.to_path_buf();
    };
    let abs_str = abs.to_string_lossy();
    if let Some(unc_rest) = abs_str.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc_rest}"))
    } else {
        PathBuf::from(format!(r"\\?\{abs_str}"))
    }
}

#[cfg(not(windows))]
pub fn to_long_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn is_forbidden_char(ch: char) -> bool {
    matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

fn is_drive_letter_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn truncate_utf8_boundary(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn truncate_segment_preserving_ext(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return String::from(input);
    }
    if let Some((stem, ext)) = input.rsplit_once('.') {
        let ext_valid = !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 16
            && ext
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let suffix_len = ext.len() + 1;
        if ext_valid && max_bytes > suffix_len + 1 {
            let stem_budget = max_bytes - suffix_len;
            let cut_stem = truncate_utf8_boundary(stem, stem_budget).trim_end_matches([' ', '.']);
            if !cut_stem.is_empty() {
                return format!("{cut_stem}.{ext}");
            }
        }
    }
    String::from(truncate_utf8_boundary(input, max_bytes))
}

/// Sanitizes a single path component (directory or filename) for safe cross-platform restoration:
/// - Strips control characters and replaces Windows forbidden characters (`:*?"<>|/\`) with `_`.
/// - Trims trailing spaces and periods (Win32 path hazard).
/// - Prefixes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, etc.)
///   with `_` (e.g., `CON.txt` -> `_CON.txt`, `nul` -> `_nul`).
/// - Returns `None` if the segment is empty, `.`, `..`, or a Windows drive prefix (`C:`).
pub fn sanitize_restore_segment(raw: &str) -> Option<String> {
    let trimmed_raw = raw.trim();
    if trimmed_raw.is_empty()
        || trimmed_raw == "."
        || trimmed_raw == ".."
        || is_drive_letter_segment(trimmed_raw)
    {
        return None;
    }

    let mut cleaned = String::with_capacity(trimmed_raw.len());
    for ch in trimmed_raw.chars() {
        if ch.is_control() {
            continue;
        }
        if is_forbidden_char(ch) {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    let trimmed = cleaned.trim_end_matches([' ', '.']).trim_start_matches(' ');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }

    let stem_for_reserved = trimmed.split('.').next().unwrap_or(trimmed);
    let reserved_safe = if is_windows_reserved_stem(stem_for_reserved) {
        format!("_{trimmed}")
    } else {
        String::from(trimmed)
    };

    let bounded = truncate_segment_preserving_ext(&reserved_safe, MAX_SEGMENT_BYTES);
    let final_trimmed = bounded.trim_end_matches([' ', '.']).trim_start_matches(' ');
    if final_trimmed.is_empty() || final_trimmed == "." || final_trimmed == ".." {
        None
    } else {
        Some(String::from(final_trimmed))
    }
}

/// Computes the sanitized relative destination path inside `restore_dir` for an artifact record.
///
/// - Carved files (`original_path` is empty or `"[Unallocated]"`) are placed under
///   `_Carved_Unallocated/<safe_name>`.
/// - Path traversal segments (`.`, `..`), drive letters (`C:`), Windows forbidden characters,
///   trailing spaces/dots, and Windows reserved names are neutralized.
pub fn build_restored_relative_path(
    original_path: &str,
    file_name: &str,
    artifact_id: &str,
) -> PathBuf {
    let fallback_name = sanitize_restore_segment(file_name)
        .or_else(|| sanitize_restore_segment(artifact_id))
        .unwrap_or_else(|| String::from("unnamed"));

    let trimmed_orig = original_path.trim();
    let lower_orig = trimmed_orig.to_ascii_lowercase();
    if trimmed_orig.is_empty()
        || lower_orig == "[unallocated]"
        || lower_orig.starts_with("[unallocated]/")
        || lower_orig.starts_with("[unallocated]\\")
    {
        return PathBuf::from(CARVED_FOLDER_NAME).join(fallback_name);
    }

    let ends_with_sep = trimmed_orig.ends_with('/') || trimmed_orig.ends_with('\\');
    let mut safe_segments: Vec<String> = Vec::new();
    for raw_seg in trimmed_orig.split(['/', '\\']) {
        if let Some(safe) = sanitize_restore_segment(raw_seg) {
            safe_segments.push(safe);
        }
    }

    if safe_segments.is_empty() {
        return PathBuf::from(fallback_name);
    }

    if ends_with_sep {
        safe_segments.push(fallback_name);
    }

    let mut rel = PathBuf::new();
    for seg in safe_segments {
        rel.push(seg);
    }
    rel
}

/// Resolves a unique non-colliding destination file path. If `desired` already exists
/// (either previously written in this session or already on disk), renames to
/// `<stem> (<artifact_id>).<ext>` (or `<name> (<artifact_id>)` when extensionless).
fn allocate_unique_dest_path(
    desired: PathBuf,
    artifact_id: &str,
    used_keys: &mut HashSet<String>,
) -> PathBuf {
    let key_for = |p: &Path| -> String {
        #[cfg(windows)]
        {
            p.to_string_lossy().to_lowercase()
        }
        #[cfg(not(windows))]
        {
            p.to_string_lossy().into_owned()
        }
    };

    let desired_key = key_for(&desired);
    if !used_keys.contains(&desired_key) && !to_long_path(&desired).exists() {
        used_keys.insert(desired_key);
        return desired;
    }

    let parent = desired.parent().map(Path::to_path_buf).unwrap_or_default();
    let orig_name = desired
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("unnamed"));
    let safe_id = sanitize_restore_segment(artifact_id).unwrap_or_else(|| String::from("dup"));

    let (stem, ext_opt) = match orig_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (orig_name.as_str(), None),
    };

    let mut attempt = 0usize;
    loop {
        let candidate_name = match (ext_opt, attempt) {
            (Some(ext), 0) => format!("{stem} ({safe_id}).{ext}"),
            (None, 0) => format!("{stem} ({safe_id})"),
            (Some(ext), n) => format!("{stem} ({safe_id}_{n}).{ext}"),
            (None, n) => format!("{stem} ({safe_id}_{n})"),
        };
        let candidate_safe = sanitize_restore_segment(&candidate_name).unwrap_or(candidate_name);
        let candidate = parent.join(candidate_safe);
        let cand_key = key_for(&candidate);
        if !used_keys.contains(&cand_key) && !to_long_path(&candidate).exists() {
            used_keys.insert(cand_key);
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Resolves the actual readable source file path for an artifact row.
///
/// Portability fallback: if the recorded `recovered_local_path` does not exist on the
/// current machine (e.g., the `recovered/` folder was moved to another PC/drive),
/// automatically falls back to paths relative to `base_dir` (the folder containing `artifacts.csv`).
fn resolve_source_file(base_dir: &Path, recovered_local_path: &str) -> Option<PathBuf> {
    let trimmed = recovered_local_path.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Direct path as recorded in CSV
    let direct = PathBuf::from(trimmed);
    if to_long_path(&direct).is_file() {
        return Some(direct);
    }

    // 2. Direct join against `base_dir` (when CSV stores a relative path)
    let joined_direct = base_dir.join(trimmed);
    if to_long_path(&joined_direct).is_file() {
        return Some(joined_direct);
    }

    // 3. Relative suffix after `files/` or `files\` (standard forensic-cli layout)
    let parts: Vec<&str> = trimmed
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(pos) = parts.iter().rposition(|p| p.eq_ignore_ascii_case("files")) {
        if pos + 1 < parts.len() {
            let mut candidate = base_dir.join("files");
            for seg in &parts[pos + 1..] {
                candidate.push(seg);
            }
            if to_long_path(&candidate).is_file() {
                return Some(candidate);
            }
        }
    }

    // 4. Final filename under `<base_dir>/files/<basename>` or `<base_dir>/<basename>`
    if let Some(last) = parts.last() {
        let in_files = base_dir.join("files").join(last);
        if to_long_path(&in_files).is_file() {
            return Some(in_files);
        }
        let in_base = base_dir.join(last);
        if to_long_path(&in_base).is_file() {
            return Some(in_base);
        }
    }

    None
}

/// Parses an RFC 4180 CSV document into rows of fields (handles quoted fields, escaped `""`,
/// embedded commas/newlines, CRLF/LF, and leading UTF-8 BOM).
fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let text = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(ch);
            }
        } else {
            match ch {
                '"' if current_field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    if !(current_row.len() == 1 && current_row[0].is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    if !(current_row.len() == 1 && current_row[0].is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                other => current_field.push(other),
            }
        }
    }

    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        if !(current_row.len() == 1 && current_row[0].is_empty()) {
            rows.push(current_row);
        }
    }

    rows
}

fn load_artifacts_csv(csv_path: &Path) -> CoreResult<Vec<CsvArtifactRow>> {
    let content = fs::read_to_string(to_long_path(csv_path))?;
    let rows = parse_rfc4180_csv(&content);
    let Some(header) = rows.first() else {
        return Err(ForensicError::InvalidParameter {
            reason: String::from("artifacts.csv is empty or missing header row"),
        });
    };

    let mut col_map: HashMap<String, usize> = HashMap::new();
    for (idx, col) in header.iter().enumerate() {
        col_map.insert(col.trim().to_ascii_lowercase(), idx);
    }

    let req_col = |name: &str| -> CoreResult<usize> {
        col_map
            .get(name)
            .copied()
            .ok_or_else(|| ForensicError::InvalidParameter {
                reason: format!("artifacts.csv missing required column `{name}`"),
            })
    };

    let idx_id = req_col("artifact_id")?;
    let idx_status = req_col("status")?;
    let idx_orig_path = req_col("original_path")?;
    let idx_local_path = req_col("recovered_local_path")?;
    let idx_file_name = col_map.get("file_name").copied();

    let mut parsed = Vec::with_capacity(rows.len().saturating_sub(1));
    for row in rows.iter().skip(1) {
        let get = |idx: usize| -> String { row.get(idx).cloned().unwrap_or_default() };
        let artifact_id = get(idx_id);
        let status = get(idx_status);
        let original_path = get(idx_orig_path);
        let recovered_local_path = get(idx_local_path);
        let file_name = idx_file_name.map(get).unwrap_or_default();

        if artifact_id.trim().is_empty() && status.trim().is_empty() {
            continue;
        }
        parsed.push(CsvArtifactRow {
            artifact_id,
            status,
            original_path,
            recovered_local_path,
            file_name,
        });
    }

    Ok(parsed)
}

/// Copies a single file read-only from `src` to `dst` in streaming chunks with cooperative cancellation.
/// Removes any partial destination file if cancelled or if an I/O error occurs.
fn copy_file_streaming_cancellable(
    src: &Path,
    dst: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> CoreResult<()> {
    let src_long = to_long_path(src);
    let dst_long = to_long_path(dst);

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(to_long_path(parent))?;
    }

    let in_file = File::open(&src_long)?;
    let out_file = File::create(&dst_long)?;
    let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, in_file);
    let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, out_file);
    let mut buf = vec![0u8; COPY_BUF_SIZE];

    let copy_res: CoreResult<()> = loop {
        if let Err(err) = check_cancelled(cancel_flag) {
            break Err(err);
        }
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) => break Err(ForensicError::Io(e)),
        };
        if n == 0 {
            if let Err(e) = writer.flush() {
                break Err(ForensicError::Io(e));
            }
            break Ok(());
        }
        if let Err(e) = writer.write_all(&buf[..n]) {
            break Err(ForensicError::Io(e));
        }
    };

    if copy_res.is_err() {
        drop(writer);
        let _ = fs::remove_file(&dst_long);
    }
    copy_res
}

/// Copies recovered forensic artifacts listed in `artifacts_csv` into a separate `restore_dir`
/// following their original folder/filename structure while keeping the sealed `recovered/`
/// evidence directory 100% immutable.
///
/// Safety guarantees:
/// - Never modifies, moves, or deletes any file in `artifacts_csv`'s directory (`recovered/`).
/// - Immediately blocks execution if `restore_dir` is equal to or inside `artifacts_csv`'s directory.
/// - Neutralizes path traversal (`..`), drive prefixes (`C:`), Windows forbidden characters,
///   trailing spaces/dots, and Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`).
/// - Preserves filename collisions without overwriting via `<stem> (<artifact_id>).<ext>`.
/// - Supports Windows extended-length (`\\?\`) paths exceeding 260 characters.
pub fn restore_original_tree<F>(
    artifacts_csv: &Path,
    restore_dir: &Path,
    options: &RestoreTreeOptions,
    cancel_flag: Option<&AtomicBool>,
    mut progress_cb: F,
) -> CoreResult<RestoreTreeSummary>
where
    F: FnMut(u64, u64),
{
    check_cancelled(cancel_flag)?;

    if !to_long_path(artifacts_csv).is_file() {
        return Err(ForensicError::InvalidParameter {
            reason: format!(
                "artifacts.csv does not exist or is not a file: {}",
                artifacts_csv.display()
            ),
        });
    }

    let source_base_dir = artifacts_csv
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Block writing into the sealed `recovered/` directory or any of its subdirectories.
    if is_same_or_subpath(source_base_dir, restore_dir)? {
        return Err(ForensicError::WriteProtectionViolation {
            reason: format!(
                "restore_dir ({}) must not be equal to or inside the sealed recovered directory ({})",
                restore_dir.display(),
                source_base_dir.display()
            ),
        });
    }

    let rows = load_artifacts_csv(artifacts_csv)?;
    fs::create_dir_all(to_long_path(restore_dir))?;

    let total = rows.len() as u64;
    report_progress_units(0, total.max(1));
    progress_cb(0, total);

    let mut copied_count = 0usize;
    let mut partial_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut used_dest_keys: HashSet<String> = HashSet::new();

    for (idx, row) in rows.iter().enumerate() {
        check_cancelled(cancel_flag)?;

        let status_trimmed = row.status.trim();
        let is_excluded_by_default = matches!(status_trimmed, "Failed" | "ZeroedOrTrimmed");
        let is_partial = matches!(status_trimmed, "PartialBadSector" | "PartialTruncated");

        if is_excluded_by_default || (is_partial && !options.include_partial) {
            skipped_count = skipped_count.saturating_add(1);
        } else {
            match resolve_source_file(source_base_dir, &row.recovered_local_path) {
                Some(src_file) => {
                    let rel = build_restored_relative_path(
                        &row.original_path,
                        &row.file_name,
                        &row.artifact_id,
                    );
                    let desired = restore_dir.join(rel);
                    let unique_dst =
                        allocate_unique_dest_path(desired, &row.artifact_id, &mut used_dest_keys);

                    match copy_file_streaming_cancellable(&src_file, &unique_dst, cancel_flag) {
                        Ok(()) => {
                            copied_count = copied_count.saturating_add(1);
                            if is_partial {
                                partial_count = partial_count.saturating_add(1);
                            }
                        }
                        Err(ForensicError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted => {
                            return Err(ForensicError::Io(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "restore tree operation cancelled by user",
                            )));
                        }
                        Err(_) => {
                            failed_count = failed_count.saturating_add(1);
                        }
                    }
                }
                None => {
                    failed_count = failed_count.saturating_add(1);
                }
            }
        }

        let done = (idx as u64).saturating_add(1);
        report_progress_units(done, total.max(1));
        progress_cb(done, total);
    }

    report_progress_units(total.max(1), total.max(1));

    Ok(RestoreTreeSummary {
        copied_count,
        partial_count,
        skipped_count,
        failed_count,
        restore_dir: restore_dir.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> CoreResult<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "forensic_restore_tree_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn write_test_csv(csv_path: &Path, rows: &[(&str, &str, &str, &str, &str)]) -> CoreResult<()> {
        let mut out =
            String::from("artifact_id,status,original_path,recovered_local_path,file_name\n");
        for (id, status, orig, local, name) in rows {
            let esc = |s: &str| {
                if s.contains([',', '"', '\n', '\r']) {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    String::from(s)
                }
            };
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                esc(id),
                esc(status),
                esc(orig),
                esc(local),
                esc(name)
            ));
        }
        fs::write(csv_path, out)?;
        Ok(())
    }

    #[test]
    fn sanitize_and_build_path_blocks_traversal_reserved_names_and_classifies_carved() {
        // Path traversal neutralized
        let p1 = build_restored_relative_path("../../evil.txt", "evil.txt", "ART-000001");
        assert_eq!(p1, PathBuf::from("evil.txt"));

        let p2 = build_restored_relative_path(
            r"C:\..\..\Users\alice\CON\nul.txt",
            "nul.txt",
            "ART-000002",
        );
        assert_eq!(
            p2,
            PathBuf::from("Users")
                .join("alice")
                .join("_CON")
                .join("_nul.txt")
        );

        // Windows reserved device names get leading `_`
        for (raw, expected) in [
            ("CON", "_CON"),
            ("CON.txt", "_CON.txt"),
            ("nul", "_nul"),
            ("PRN.log", "_PRN.log"),
            ("AUX", "_AUX"),
            ("COM1", "_COM1"),
            ("com9.dat", "_com9.dat"),
            ("LPT1", "_LPT1"),
            ("lpt9.bin", "_lpt9.bin"),
        ] {
            assert_eq!(sanitize_restore_segment(raw).as_deref(), Some(expected));
        }

        // Forbidden characters and trailing spaces/dots stripped
        assert_eq!(
            sanitize_restore_segment("bad:name*with?\"<>|chars. . ").as_deref(),
            Some("bad_name_with_____chars")
        );

        // Carved files -> `_Carved_Unallocated/<safe_name>`
        assert_eq!(
            build_restored_relative_path("[Unallocated]", "carved_0001.jpg", "ART-000010"),
            PathBuf::from("_Carved_Unallocated").join("carved_0001.jpg")
        );
        assert_eq!(
            build_restored_relative_path("", "carved_0002.pdf", "ART-000011"),
            PathBuf::from("_Carved_Unallocated").join("carved_0002.pdf")
        );
    }

    #[test]
    fn restore_blocks_same_or_subpath_of_recovered_dir() -> CoreResult<()> {
        let root = make_temp_dir("block_subpath")?;
        let recovered = root.join("recovered");
        fs::create_dir_all(recovered.join("files"))?;
        let csv_path = recovered.join("artifacts.csv");
        write_test_csv(&csv_path, &[])?;

        // Same directory -> blocked
        let err_same = restore_original_tree(
            &csv_path,
            &recovered,
            &RestoreTreeOptions::default(),
            None,
            |_, _| {},
        );
        assert!(matches!(
            err_same,
            Err(ForensicError::WriteProtectionViolation { .. })
        ));

        // Subdirectory inside recovered/ -> blocked
        let sub = recovered.join("nested_restore");
        let err_sub = restore_original_tree(
            &csv_path,
            &sub,
            &RestoreTreeOptions::default(),
            None,
            |_, _| {},
        );
        assert!(matches!(
            err_sub,
            Err(ForensicError::WriteProtectionViolation { .. })
        ));
        assert!(!sub.exists(), "blocked target dir must not be created");

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn restore_handles_collisions_status_filters_relocation_and_long_paths() -> CoreResult<()> {
        let root = make_temp_dir("full_cases")?;
        let original_rec = root.join("old_location").join("recovered");
        let files_dir = original_rec.join("files");
        fs::create_dir_all(&files_dir)?;

        let f1 = files_dir.join("ART-000001__report.pdf");
        let f2 = files_dir.join("ART-000002__report.pdf");
        let f3 = files_dir.join("ART-000003__CON.txt");
        let f4 = files_dir.join("ART-000004__partial.jpg");
        let f5 = files_dir.join("ART-000005__zeroed.bin");
        let f6 = files_dir.join("ART-000006__carved.png");
        let f7 = files_dir.join("ART-000007__deep.txt");

        fs::write(&f1, b"REPORT_V1")?;
        fs::write(&f2, b"REPORT_V2")?;
        fs::write(&f3, b"RESERVED_CONTENT")?;
        fs::write(&f4, b"PARTIAL_BAD_SECTOR_DATA")?;
        fs::write(&f5, b"\0\0\0\0")?;
        fs::write(&f6, b"CARVED_PNG_BYTES")?;
        fs::write(&f7, b"DEEP_LONG_PATH_OK")?;

        let long_orig_path = format!(
            "/{}/{}/{}/{}/{}/deep.txt",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(60)
        );

        let csv_old = original_rec.join("artifacts.csv");
        write_test_csv(
            &csv_old,
            &[
                (
                    "ART-000001",
                    "VerifiedFull",
                    "/Docs/2026/report.pdf",
                    &f1.to_string_lossy(),
                    "report.pdf",
                ),
                (
                    "ART-000002",
                    "CompleteUnverified",
                    "/Docs/2026/report.pdf",
                    &f2.to_string_lossy(),
                    "report.pdf",
                ),
                (
                    "ART-000003",
                    "VerifiedFull",
                    "../../CON.txt",
                    &f3.to_string_lossy(),
                    "CON.txt",
                ),
                (
                    "ART-000004",
                    "PartialBadSector",
                    "/Photos/partial.jpg",
                    &f4.to_string_lossy(),
                    "partial.jpg",
                ),
                (
                    "ART-000005",
                    "ZeroedOrTrimmed",
                    "/Trimmed/zeroed.bin",
                    &f5.to_string_lossy(),
                    "zeroed.bin",
                ),
                (
                    "ART-000006",
                    "VerifiedFull",
                    "[Unallocated]",
                    &f6.to_string_lossy(),
                    "carved.png",
                ),
                (
                    "ART-000007",
                    "VerifiedFull",
                    &long_orig_path,
                    &f7.to_string_lossy(),
                    "deep.txt",
                ),
                ("ART-000008", "Failed", "/Broken/lost.docx", "", "lost.docx"),
            ],
        )?;

        // Simulate moving the entire `recovered/` folder to a new location so absolute paths in CSV are stale!
        let relocated_rec = root.join("moved_case").join("recovered");
        if let Some(parent) = relocated_rec.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&original_rec, &relocated_rec)?;
        assert!(!f1.exists(), "old absolute path must no longer exist");

        let moved_csv = relocated_rec.join("artifacts.csv");
        let restore_dir = root.join("restored_tree");

        let mut progress_events = Vec::new();
        let summary = restore_original_tree(
            &moved_csv,
            &restore_dir,
            &RestoreTreeOptions {
                include_partial: true,
            },
            None,
            |done, total| progress_events.push((done, total)),
        )?;

        assert_eq!(summary.copied_count, 6);
        assert_eq!(summary.partial_count, 1);
        assert_eq!(summary.skipped_count, 2); // ZeroedOrTrimmed + Failed
        assert_eq!(summary.failed_count, 0);
        assert_eq!(summary.restore_dir, restore_dir);
        assert_eq!(progress_events.last().copied(), Some((8, 8)));

        // Duplicate collision preserved without overwriting
        assert_eq!(
            fs::read(restore_dir.join("Docs").join("2026").join("report.pdf"))?,
            b"REPORT_V1"
        );
        assert_eq!(
            fs::read(
                restore_dir
                    .join("Docs")
                    .join("2026")
                    .join("report (ART-000002).pdf")
            )?,
            b"REPORT_V2"
        );

        // Traversal + reserved name neutralized
        assert_eq!(fs::read(restore_dir.join("_CON.txt"))?, b"RESERVED_CONTENT");

        // Partial file included
        assert_eq!(
            fs::read(restore_dir.join("Photos").join("partial.jpg"))?,
            b"PARTIAL_BAD_SECTOR_DATA"
        );

        // Carved file placed under _Carved_Unallocated
        assert_eq!(
            fs::read(restore_dir.join("_Carved_Unallocated").join("carved.png"))?,
            b"CARVED_PNG_BYTES"
        );

        // Long path (> 260 chars) copied successfully
        let deep_dst = restore_dir
            .join("a".repeat(60))
            .join("b".repeat(60))
            .join("c".repeat(60))
            .join("d".repeat(60))
            .join("e".repeat(60))
            .join("deep.txt");
        assert!(deep_dst.to_string_lossy().len() > 260);
        assert_eq!(fs::read(to_long_path(&deep_dst))?, b"DEEP_LONG_PATH_OK");

        // Now test with `include_partial: false`
        let restore_dir_no_partial = root.join("restored_no_partial");
        let summary2 = restore_original_tree(
            &moved_csv,
            &restore_dir_no_partial,
            &RestoreTreeOptions {
                include_partial: false,
            },
            None,
            |_, _| {},
        )?;
        assert_eq!(summary2.copied_count, 5);
        assert_eq!(summary2.partial_count, 0);
        assert_eq!(summary2.skipped_count, 3);
        assert!(!restore_dir_no_partial
            .join("Photos")
            .join("partial.jpg")
            .exists());

        // Test cooperative cancellation
        let cancel = AtomicBool::new(true);
        let cancelled = restore_original_tree(
            &moved_csv,
            &root.join("restored_cancelled"),
            &RestoreTreeOptions::default(),
            Some(&cancel),
            |_, _| {},
        );
        assert!(matches!(
            cancelled,
            Err(ForensicError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted
        ));

        let _ = fs::remove_dir_all(to_long_path(&root));
        Ok(())
    }
}
