use std::path::{Path, PathBuf};

const MAX_ID_BYTES: usize = 64;
const MAX_NAME_BYTES: usize = 180;

/// Checks whether a filename stem (without extension) matches a Windows reserved device name.
pub fn is_windows_reserved_stem(stem: &str) -> bool {
    let trimmed = stem.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }

    let upper = trimmed.to_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

fn is_forbidden_filename_char(ch: char) -> bool {
    matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

fn truncate_utf8_at_boundary(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Truncates `input` to at most `max_bytes` UTF-8 bytes while preserving the original
/// file extension (e.g. `.mp4`, `.docx`, `.png`) so long CJK filenames never lose their file type.
fn truncate_preserving_extension(input: &str, max_bytes: usize) -> String {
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
        let suffix_len = ext.len() + 1; // '.' + ext
        if ext_valid && max_bytes > suffix_len + 1 {
            let stem_budget = max_bytes - suffix_len;
            let cut_stem =
                truncate_utf8_at_boundary(stem, stem_budget).trim_end_matches([' ', '.']);
            if !cut_stem.is_empty() {
                return format!("{cut_stem}.{ext}");
            }
        }
    }

    String::from(truncate_utf8_at_boundary(input, max_bytes))
}

fn sanitize_single_token(raw: &str, max_bytes: usize, fallback: &str) -> String {
    // 1. Strip control characters and replace path separators & forbidden OS characters.
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if is_forbidden_filename_char(ch) {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    // 2. Eliminate all `..` traversal sequences repeatedly so `..` can never remain.
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }

    // 3. Trim leading spaces/dots and trailing spaces/dots (Windows Win32 path normalization hazard).
    let trimmed = cleaned
        .trim_start_matches([' ', '.'])
        .trim_end_matches([' ', '.']);

    if trimmed.is_empty() {
        return String::from(fallback);
    }

    // 4. Neutralize Windows reserved device stems (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`, etc.),
    //    even when followed by extensions such as `CON.txt` or `NUL.tar.gz`.
    let neutralized = match trimmed.split_once('.') {
        Some((stem, ext)) if is_windows_reserved_stem(stem) => {
            let clean_ext = ext.trim_matches([' ', '.']);
            if clean_ext.is_empty() {
                String::from("reserved")
            } else {
                format!("reserved.{clean_ext}")
            }
        }
        None if is_windows_reserved_stem(trimmed) => String::from("reserved"),
        _ => String::from(trimmed),
    };

    // 5. Enforce UTF-8-safe byte length bound while preserving file extension,
    //    then re-trim any exposed trailing spaces/dots or `..`.
    let mut bounded = truncate_preserving_extension(&neutralized, max_bytes);
    while bounded.contains("..") {
        bounded = bounded.replace("..", "_");
    }
    let final_trimmed = bounded
        .trim_start_matches([' ', '.'])
        .trim_end_matches([' ', '.']);

    if final_trimmed.is_empty() || is_windows_reserved_stem(final_trimmed) {
        String::from(fallback)
    } else {
        String::from(final_trimmed)
    }
}

/// Produces a path-traversal-proof filename formatted as `<artifact_id>__<sanitized_name>`.
///
/// Guarantees:
/// - Never contains `/`, `\`, `..`, control characters, or Windows forbidden characters (`:*?"<>|`).
/// - Removes Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM0..9`, `LPT0..9`, `CONIN$`, `CONOUT$`),
///   including extension-suffixed variants such as `CON.txt` or `nul.tar.gz`.
/// - Strips trailing spaces and dots that could confuse Win32 path resolution.
pub fn sanitize_output_filename(artifact_id: &str, raw_name: &str) -> String {
    // Extract the final non-empty, non-dot path segment if `raw_name` contains directory components,
    // while still running full character and `..` sanitization afterward.
    let candidate_name = raw_name
        .split(['/', '\\'])
        .rev()
        .find(|segment| {
            let s = segment.trim_matches(|c: char| c.is_control() || c == ' ');
            !s.is_empty() && s != "." && s != ".."
        })
        .unwrap_or("");

    let safe_id = sanitize_single_token(artifact_id, MAX_ID_BYTES, "ART-UNKNOWN");
    let safe_name = sanitize_single_token(candidate_name, MAX_NAME_BYTES, "unnamed");

    format!("{safe_id}__{safe_name}")
}

/// Builds the safe local recovery destination `<output_dir>/files/<artifact_id>__<sanitized_name>`.
pub fn build_safe_recovery_path(output_dir: &Path, artifact_id: &str, raw_name: &str) -> PathBuf {
    output_dir
        .join("files")
        .join(sanitize_output_filename(artifact_id, raw_name))
}
