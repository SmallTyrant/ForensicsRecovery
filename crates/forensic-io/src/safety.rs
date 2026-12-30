#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};

use crate::error::{IoError, IoResult};

/// Normalizes a filesystem or raw device identifier string for safety comparison.
pub fn normalize_device_identifier(raw: &str) -> String {
    let trimmed = raw.trim();

    // Normalize Windows raw physical drives (`\\.\PhysicalDrive0`, `\\?\physicaldrive0` -> `\\.\physicaldrive0`)
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix(r"\\.\physicaldrive")
        .or_else(|| lower.strip_prefix(r"\\?\physicaldrive"))
    {
        return format!(r"\\.\physicaldrive{rest}");
    }

    // Normalize Windows raw volume handles (`\\.\e:`, `\\?\E:` or `\\.\E:\` -> `\\.\e:`),
    // while NOT matching extended-length regular file paths like `\\?\C:\cases\source.dd`.
    if let Some(rest) = lower
        .strip_prefix(r"\\.\")
        .or_else(|| lower.strip_prefix(r"\\?\"))
    {
        let clean_vol = rest.trim_end_matches('\\');
        if clean_vol.len() == 2
            && clean_vol.as_bytes()[1] == b':'
            && (clean_vol.as_bytes()[0] as char).is_ascii_alphabetic()
        {
            return format!(r"\\.\{clean_vol}");
        }
    }

    // Normalize macOS `/dev/rdiskN` and `/dev/diskN` to canonical `/dev/diskN` base when checking identity
    if let Some(rest) = trimmed.strip_prefix("/dev/rdisk") {
        return format!("/dev/disk{rest}");
    }

    if cfg!(windows) {
        lower
    } else {
        String::from(trimmed)
    }
}

/// Checks whether `candidate_dev` is the exact same physical disk or a partition on `source_dev`.
///
/// Examples caught:
/// - `/dev/sda` vs `/dev/sda` or `/dev/sda1`
/// - `/dev/nvme0n1` vs `/dev/nvme0n1p1`
/// - `/dev/mmcblk0` vs `/dev/mmcblk0p2`
/// - `/dev/rdisk2` vs `/dev/disk2` or `/dev/disk2s1`
/// - `\\.\PhysicalDrive1` vs `\\.\physicaldrive1`
pub fn is_same_or_child_raw_device(source_dev: &str, candidate_dev: &str) -> bool {
    let src = normalize_device_identifier(source_dev);
    let dst = normalize_device_identifier(candidate_dev);
    if src.is_empty() || dst.is_empty() {
        return false;
    }
    if src == dst {
        return true;
    }

    // Linux /dev/sdX -> /dev/sdXN, /dev/vdX -> /dev/vdXN
    if (src.starts_with("/dev/sd") || src.starts_with("/dev/vd")) && dst.starts_with(&src) {
        let suffix = &dst[src.len()..];
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }

    // Linux /dev/nvme0n1 -> /dev/nvme0n1pM, /dev/mmcblk0 -> /dev/mmcblk0pM
    if (src.starts_with("/dev/nvme") || src.starts_with("/dev/mmcblk")) && dst.starts_with(&src) {
        let suffix = &dst[src.len()..];
        if let Some(part_num) = suffix.strip_prefix('p') {
            if !part_num.is_empty() && part_num.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }

    // macOS /dev/disk2 (or /dev/rdisk2) -> /dev/disk2s1
    if src.starts_with("/dev/disk") && dst.starts_with(&src) {
        let suffix = &dst[src.len()..];
        if let Some(slice_num) = suffix.strip_prefix('s') {
            if !slice_num.is_empty() && slice_num.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }

    false
}

/// Resolves a potentially not-yet-created output path by canonicalizing its deepest existing ancestor
/// and appending the remaining relative components lexically cleaned of `.` and `..`.
pub fn resolve_prospective_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    // Walk upward until an existing directory is found so symlinks/junctions on parent dirs are resolved.
    let mut existing = abs.as_path();
    let mut tail_components = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail_components.push(name.to_os_string());
        }
        match existing.parent() {
            Some(parent) if parent != existing => existing = parent,
            _ => break,
        }
    }

    let mut base = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for comp in tail_components.into_iter().rev() {
        base.push(comp);
    }

    // Lexically normalize any remaining `.` or `..`
    let mut cleaned = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned
}

fn extract_windows_drive_letter(path_str: &str) -> Option<char> {
    let s = path_str
        .strip_prefix(r"\\?\")
        .or_else(|| path_str.strip_prefix(r"\\.\"))
        .unwrap_or(path_str);
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && (bytes[0] as char).is_ascii_alphabetic() {
        Some((bytes[0] as char).to_ascii_lowercase())
    } else {
        None
    }
}

/// Strictly validates that `output_path` is NEVER identical to the source file/device and
/// NEVER located inside a source directory, partition, or volume (`AGENTS.md` Section 1.1).
pub fn validate_output_isolation(
    source_device_id: &str,
    source_path: Option<&Path>,
    output_path: &Path,
) -> IoResult<()> {
    let out_str = output_path.display().to_string();

    // 1. Raw device identity / child-partition check
    if is_same_or_child_raw_device(source_device_id, &out_str) {
        return Err(IoError::OutputSafetyViolation {
            source_desc: String::from(source_device_id),
            output_desc: out_str,
            reason: String::from(
                "output target matches source device or a partition on source device",
            ),
        });
    }

    // 2. Windows volume drive-letter containment check (e.g., source is `\\.\E:` or `E:\` or `E:`, output is `E:\out\img.dd`)
    let norm_src_id = normalize_device_identifier(source_device_id);
    let is_vol_id = (norm_src_id.starts_with(r"\\.\") && norm_src_id.ends_with(':'))
        || (norm_src_id.len() <= 3 && norm_src_id.trim_end_matches(['\\', '/']).len() == 2);
    let src_vol_letter = if is_vol_id {
        extract_windows_drive_letter(&norm_src_id)
    } else {
        None
    };
    if let Some(src_letter) = src_vol_letter {
        let resolved_out = resolve_prospective_path(output_path);
        let resolved_out_str = resolved_out.display().to_string();
        if extract_windows_drive_letter(&resolved_out_str) == Some(src_letter) {
            return Err(IoError::OutputSafetyViolation {
                source_desc: String::from(source_device_id),
                output_desc: out_str,
                reason: format!(
                    "output path resides inside source volume '{}:'",
                    src_letter.to_ascii_uppercase()
                ),
            });
        }
    }

    // 2b. Windows PhysicalDriveN -> mounted drive-letter extent check (e.g., source is `\\.\PhysicalDrive1`, output is `E:\out`)
    #[cfg(windows)]
    if let Some(num_str) = norm_src_id.strip_prefix(r"\\.\physicaldrive") {
        if let Ok(src_disk_num) = num_str.parse::<u32>() {
            let resolved_out = resolve_prospective_path(output_path);
            let resolved_out_str = resolved_out.display().to_string();
            if let Some(out_letter) = extract_windows_drive_letter(&resolved_out_str) {
                let backing_disks = crate::os_raw::query_windows_volume_disk_numbers(out_letter);
                if backing_disks.contains(&src_disk_num) {
                    return Err(IoError::OutputSafetyViolation {
                        source_desc: String::from(source_device_id),
                        output_desc: out_str,
                        reason: format!(
                            "output volume '{}:' resides on source physical disk 'PhysicalDrive{src_disk_num}'",
                            out_letter.to_ascii_uppercase()
                        ),
                    });
                }
            }
        }
    }

    // 3. Resolved filesystem path equality & containment check
    let resolved_output = resolve_prospective_path(output_path);
    let candidate_sources: Vec<PathBuf> = match source_path {
        Some(p) => vec![resolve_prospective_path(p)],
        None => {
            let p = Path::new(source_device_id);
            if p.exists() {
                vec![resolve_prospective_path(p)]
            } else {
                Vec::new()
            }
        }
    };

    for resolved_src in candidate_sources {
        let same = if cfg!(windows) {
            resolved_output
                .display()
                .to_string()
                .eq_ignore_ascii_case(&resolved_src.display().to_string())
        } else {
            resolved_output == resolved_src
        };

        if same {
            return Err(IoError::OutputSafetyViolation {
                source_desc: resolved_src.display().to_string(),
                output_desc: resolved_output.display().to_string(),
                reason: String::from(
                    "output path resolves to the exact same file/device as source",
                ),
            });
        }

        // Block writing inside source path if source is a directory/mountpoint, or using source file as parent prefix
        let inside = if cfg!(windows) {
            let src_lower = resolved_src.display().to_string().to_ascii_lowercase();
            let out_lower = resolved_output.display().to_string().to_ascii_lowercase();
            let prefix = if src_lower.ends_with('\\') || src_lower.ends_with('/') {
                src_lower
            } else {
                format!("{src_lower}\\")
            };
            out_lower.starts_with(&prefix)
        } else {
            resolved_output.starts_with(&resolved_src)
        };

        if inside {
            return Err(IoError::OutputSafetyViolation {
                source_desc: resolved_src.display().to_string(),
                output_desc: resolved_output.display().to_string(),
                reason: String::from(
                    "output path is located inside the source volume/directory hierarchy",
                ),
            });
        }
    }

    // 4. Linux `/proc/mounts` check: if `source_device_id` is `/dev/sdX`, block output on any mountpoint backed by `/dev/sdX*`.
    #[cfg(target_os = "linux")]
    if source_device_id.starts_with("/dev/") {
        if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
            let mut deepest_mount_len = 0usize;
            let mut backing_dev: Option<String> = None;

            for line in mounts.lines() {
                let mut parts = line.split_whitespace();
                let (Some(dev), Some(mnt)) = (parts.next(), parts.next()) else {
                    continue;
                };
                let mnt_path = Path::new(mnt);
                if resolved_output.starts_with(mnt_path) && mnt.len() >= deepest_mount_len {
                    deepest_mount_len = mnt.len();
                    backing_dev = Some(String::from(dev));
                }
            }

            if let Some(dev) = backing_dev {
                if is_same_or_child_raw_device(source_device_id, &dev) {
                    return Err(IoError::OutputSafetyViolation {
                        source_desc: String::from(source_device_id),
                        output_desc: resolved_output.display().to_string(),
                        reason: format!(
                            "output directory resides on mounted partition '{dev}' belonging to source disk '{source_device_id}'"
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}
