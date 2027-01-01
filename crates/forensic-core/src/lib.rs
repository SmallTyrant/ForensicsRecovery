#![forbid(unsafe_code)]

//! Core read-only storage traits, 7-state recovery classification, deterministic artifact schema,
//! and path-traversal-proof output filename sanitization for the Forensic Data Recovery Suite.

pub mod artifact;
pub mod cancel;
pub mod device;
pub mod error;
pub mod fs;
pub mod path_safety;
pub mod progress;
pub mod restore_tree;
pub mod status;

pub use artifact::{ArtifactRecord, ArtifactRecordInit};
pub use cancel::{
    check_io_interrupted, current_cancel_flag, install_thread_cancel_flag, is_thread_cancelled,
    ThreadCancelGuard,
};
pub use device::{BlockDevice, ByteRange, PhysicalExtent, ReadStatus};
pub use error::{CoreResult, ForensicError};
pub use fs::{
    FileReadOutcome, FileSystemAdapter, ScannedEntry, TimestampEntry, TimestampQualification,
};
pub use path_safety::{
    build_safe_recovery_path, is_windows_reserved_stem, sanitize_output_filename,
};
pub use progress::{
    current_progress_tracker, install_thread_progress_tracker, report_progress_bps,
    report_progress_stage, report_progress_units, ProgressTracker, ThreadProgressGuard,
};
pub use restore_tree::{
    build_restored_relative_path, is_same_or_subpath, restore_original_tree,
    sanitize_restore_segment, to_long_path, RestoreTreeOptions, RestoreTreeSummary,
};
pub use status::{
    compute_coverage_bps, evaluate_recovery_status, format_coverage_percent, RecoveryStatus,
    StatusEvaluationInput, StructuralCheckState,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::Path;

    use super::*;

    struct MemoryReadOnlyDevice {
        id: String,
        sector_size: u32,
        data: Vec<u8>,
        bad_range: Option<ByteRange>,
    }

    impl BlockDevice for MemoryReadOnlyDevice {
        fn size_bytes(&self) -> u64 {
            self.data.len() as u64
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn device_id(&self) -> &str {
            &self.id
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
            let total = self.size_bytes();
            if offset >= total {
                return Ok(ReadStatus::Eof);
            }
            if buf.is_empty() {
                return Ok(ReadStatus::Full);
            }

            let available = (total - offset) as usize;
            let to_copy = available.min(buf.len());
            let req_range = ByteRange::new(offset, to_copy as u64);

            if let Some(bad) = self.bad_range {
                if req_range.overlaps(&bad) {
                    buf[..to_copy].fill(0x00);
                    let overlap_start = req_range.offset.max(bad.offset);
                    let overlap_end = req_range.end_exclusive().min(bad.end_exclusive());
                    let bad_len = overlap_end.saturating_sub(overlap_start);
                    let readable = to_copy.saturating_sub(bad_len as usize);
                    return Ok(ReadStatus::BadSector {
                        readable_bytes: readable,
                        bad_ranges: vec![ByteRange::new(overlap_start, bad_len)],
                    });
                }
            }

            let start = offset as usize;
            buf[..to_copy].copy_from_slice(&self.data[start..start + to_copy]);
            if to_copy == buf.len() {
                Ok(ReadStatus::Full)
            } else {
                Ok(ReadStatus::Partial {
                    bytes_read: to_copy,
                })
            }
        }
    }

    struct DummyFsAdapter;

    impl FileSystemAdapter for DummyFsAdapter {
        fn name(&self) -> &'static str {
            "DUMMY_FS"
        }

        fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool> {
            let mut magic = [0u8; 4];
            let status = device.read_at(0, &mut magic)?;
            Ok(status.is_full() && &magic == b"DMFS")
        }

        fn scan_entries(&self, _device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>> {
            Ok(vec![ScannedEntry {
                entry_id: String::from("1"),
                discovery_method: String::from("DUMMY_Deleted"),
                original_path: String::from("/docs/secret.txt"),
                file_name: String::from("secret.txt"),
                size_bytes: 4,
                is_deleted: true,
                physical_extents: vec![PhysicalExtent::new(4, 4)],
                timestamps_utc: BTreeMap::new(),
                extra_attributes: BTreeMap::new(),
            }])
        }

        fn read_file(
            &self,
            device: &dyn BlockDevice,
            entry: &ScannedEntry,
            writer: &mut dyn Write,
        ) -> CoreResult<FileReadOutcome> {
            let mut buf = vec![0u8; entry.size_bytes as usize];
            let status = device.read_at(4, &mut buf)?;
            writer.write_all(&buf)?;
            let substituted = status.substituted_bad_bytes();
            let readable = status.readable_bytes(buf.len()) as u64;
            let (bad_count, bad_ranges) = match status {
                ReadStatus::BadSector { bad_ranges, .. } => (bad_ranges.len() as u64, bad_ranges),
                _ => (0, Vec::new()),
            };
            Ok(FileReadOutcome {
                recovered_bytes: buf.len() as u64,
                readable_bytes: readable,
                bad_sector_count: bad_count,
                bad_substituted_bytes: substituted,
                bad_ranges,
                all_bytes_zero: buf.iter().all(|&b| b == 0),
            })
        }
    }

    #[test]
    fn block_device_and_fs_adapter_work_as_readonly_trait_objects() -> CoreResult<()> {
        let dev: Box<dyn BlockDevice> = Box::new(MemoryReadOnlyDevice {
            id: String::from("mem-0"),
            sector_size: 512,
            data: b"DMFStest".to_vec(),
            bad_range: None,
        });
        let adapter: Box<dyn FileSystemAdapter> = Box::new(DummyFsAdapter);
        assert_eq!(adapter.name(), "DUMMY_FS");
        assert!(adapter.probe(dev.as_ref())?);

        let entries = adapter.scan_entries(dev.as_ref())?;
        assert_eq!(entries.len(), 1);
        let mut out = Vec::new();
        let outcome = adapter.read_file(dev.as_ref(), &entries[0], &mut out)?;
        assert_eq!(out, b"test");
        assert_eq!(outcome.readable_bytes, 4);
        assert_eq!(outcome.bad_sector_count, 0);

        let mut eof_buf = [0u8; 8];
        assert_eq!(dev.read_at(100, &mut eof_buf)?, ReadStatus::Eof);
        assert_eq!(
            dev.read_at(6, &mut eof_buf)?,
            ReadStatus::Partial { bytes_read: 2 }
        );
        Ok(())
    }

    #[test]
    fn recovery_status_strict_precedence_bad_sector_beats_zeroed_or_trimmed() {
        // Critical AGENTS.md Section 4 rule: when bad sectors cause 0x00 substitution,
        // PartialBadSector MUST strictly outrank ZeroedOrTrimmed even if all_bytes_zero == true.
        let status = evaluate_recovery_status(&StatusEvaluationInput {
            fatal_error: None,
            expected_bytes: 4096,
            recovered_bytes: 4096,
            readable_bytes: 0,
            bad_ranges: vec![ByteRange::new(0, 4096)],
            all_bytes_zero: true,
            carve_conflict_reason: Some(String::from("checksum mismatch")),
            structural_check: StructuralCheckState::Failed {
                reason: String::from("header bad"),
            },
        });

        assert!(matches!(status, RecoveryStatus::PartialBadSector { .. }));
        assert_eq!(status.precedence_rank(), 2);

        // When bad_ranges is empty and all bytes are 0x00, ZeroedOrTrimmed applies.
        let trimmed = evaluate_recovery_status(&StatusEvaluationInput {
            fatal_error: None,
            expected_bytes: 4096,
            recovered_bytes: 4096,
            readable_bytes: 4096,
            bad_ranges: Vec::new(),
            all_bytes_zero: true,
            carve_conflict_reason: None,
            structural_check: StructuralCheckState::Unverified,
        });
        assert_eq!(trimmed, RecoveryStatus::ZeroedOrTrimmed);
        assert_eq!(trimmed.precedence_rank(), 3);

        // Rank order check across all 7 variants:
        let s1 = RecoveryStatus::Failed {
            reason: String::from("err"),
        };
        let s2 = RecoveryStatus::PartialBadSector {
            readable_bytes: 512,
            total_bytes: 1024,
            bad_ranges: vec![ByteRange::new(512, 512)],
        };
        let s3 = RecoveryStatus::ZeroedOrTrimmed;
        let s4 = RecoveryStatus::PartialTruncated {
            recovered_bytes: 500,
            expected_bytes: 1000,
        };
        let s5 = RecoveryStatus::RecoveredCarvedConflict {
            reason: String::from("crc"),
        };
        let s6 = RecoveryStatus::VerifiedFull;
        let s7 = RecoveryStatus::CompleteUnverified;

        assert!(s1.precedence_rank() < s2.precedence_rank());
        assert!(s2.precedence_rank() < s3.precedence_rank());
        assert!(s3.precedence_rank() < s4.precedence_rank());
        assert!(s4.precedence_rank() < s5.precedence_rank());
        assert!(s5.precedence_rank() < s6.precedence_rank());
        assert!(s6.precedence_rank() < s7.precedence_rank());
        assert_eq!(s6.clone().higher_precedence(s2.clone()), s2);
    }

    #[test]
    fn artifact_record_uses_integer_bps_and_btreemap_deterministically() {
        let mut ts = BTreeMap::new();
        ts.insert(
            String::from("modified"),
            TimestampEntry::local_unqualified("2026-05-01T12:00:00"),
        );
        let record = ArtifactRecord::new(ArtifactRecordInit {
            artifact_id: String::from("ART-000001"),
            status: RecoveryStatus::PartialBadSector {
                readable_bytes: 7500,
                total_bytes: 10_000,
                bad_ranges: vec![ByteRange::new(7500, 2500)],
            },
            readable_bytes: 7500,
            discovery_method: String::from("FAT32_Deleted"),
            original_path: String::from("/DCIM/100CANON/IMG_0001.JPG"),
            recovered_local_path: Some(String::from("out/files/ART-000001__IMG_0001.JPG")),
            file_name: String::from("IMG_0001.JPG"),
            size_bytes: 10_000,
            recovered_bytes: 10_000,
            physical_extents: vec![PhysicalExtent::new(1_048_576, 10_000)],
            timestamps_utc: ts,
            bad_sector_count: 5,
            bad_substituted_bytes: 2500,
            sha256_recovered: Some("ab".repeat(32)),
            structural_check: StructuralCheckState::Unverified,
            notes: Some(String::from("5 bad sectors zero-filled")),
            error_code: Some(String::from("E_BAD_SECTOR_OVERLAP")),
            extra_metadata: BTreeMap::new(),
        });

        assert_eq!(record.coverage_bps, 7500);
        assert_eq!(record.coverage_percent, "75.00%");
    }

    #[test]
    fn sanitize_output_filename_blocks_path_traversal_reserved_words_and_forbidden_chars() {
        // 1. Path traversal attempts (`..`, `/`, `\`, leading dots)
        let traversal = sanitize_output_filename("ART-000001", "../../Windows/System32/cmd.exe");
        assert_eq!(traversal, "ART-000001__cmd.exe");
        assert!(!traversal.contains(".."));
        assert!(!traversal.contains('/'));
        assert!(!traversal.contains('\\'));

        let pure_dots = sanitize_output_filename("../ART..02", "../../..");
        assert!(!pure_dots.contains(".."));
        assert!(!pure_dots.contains('/'));
        assert!(!pure_dots.contains('\\'));
        assert!(pure_dots.ends_with("__unnamed"));

        let inline_double_dots = sanitize_output_filename("ART-000003", "evil....payload..exe...");
        assert!(!inline_double_dots.contains(".."));
        assert!(!inline_double_dots.ends_with('.'));

        // 2. Windows reserved device names (case-insensitive, with or without extensions)
        for reserved in [
            "CON",
            "con",
            "NUL",
            "PRN",
            "AUX",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "CONIN$",
            "CONOUT$",
            "CON.txt",
            "nul.tar.gz",
            "prn.jpg",
            "COM1.log",
        ] {
            let safe = sanitize_output_filename("ART-000010", reserved);
            let suffix = safe.split_once("__").map_or("", |(_, s)| s);
            let suffix_stem = suffix.split('.').next().unwrap_or("");
            assert!(
                !is_windows_reserved_stem(suffix_stem),
                "reserved name leaked for input {reserved}: got {safe}"
            );
            assert!(!safe.contains('/'));
            assert!(!safe.contains('\\'));
        }

        // 3. Forbidden characters (`:*?"<>|`) and control characters (`\0`, `\n`, `\x1f`)
        let forbidden =
            sanitize_output_filename("ART-000020", "re:port*2026?\"<bad>|file\0\n.pdf ");
        assert_eq!(forbidden, "ART-000020__re_port_2026___bad__file.pdf");
        for bad_ch in [':', '*', '?', '"', '<', '>', '|', '/', '\\', '\0', '\n'] {
            assert!(!forbidden.contains(bad_ch));
        }

        // 4. Safe local recovery path helper places file strictly under `<output_dir>/files/`
        let out_path =
            build_safe_recovery_path(Path::new("/case_out"), "ART-000099", "..\\..\\NUL.docx");
        assert_eq!(
            out_path,
            Path::new("/case_out")
                .join("files")
                .join("ART-000099__reserved.docx")
        );
    }
}
