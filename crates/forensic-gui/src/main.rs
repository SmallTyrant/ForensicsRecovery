#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Clean card-based Windows/Desktop GUI executable (`forensic-gui.exe`)
//! for the Forensic Data Recovery Suite, featuring right-end `[?]` contextual help
//! on every button and multi-language (`한국어` / `English` / `日本語`) Settings & execution.

mod app;
mod i18n;
mod quick_recovery;
mod theme;
mod worker;

use std::sync::Arc;

use eframe::egui;

const APP_ICON_RGBA_64: &[u8] = include_bytes!("../assets/app_icon_64.rgba");

fn build_window_icon() -> Arc<egui::IconData> {
    Arc::new(egui::IconData {
        rgba: APP_ICON_RGBA_64.to_vec(),
        width: 64,
        height: 64,
    })
}

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Forensic Data Recovery Suite")
            .with_icon(build_window_icon())
            .with_inner_size([1380.0, 820.0])
            .with_min_inner_size([1280.0, 740.0]),
        ..eframe::NativeOptions::default()
    };

    eframe::run_native(
        "Forensic Data Recovery Suite",
        native_options,
        Box::new(|cc| Ok(Box::new(app::ForensicGuiApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use forensic_core::RecoveryStatus;
    use tempfile::TempDir;

    use crate::i18n::{ui_text, GuiSettings, HelpId, UiLanguage};
    use crate::theme::{format_human_bytes, status_badge};
    use crate::worker::{execute_gui_job, GuiJobRequest};

    fn build_synthetic_fat32_with_pdf() -> Vec<u8> {
        let mut img = vec![0u8; 128 * 1024]; // 256 sectors
        img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[3..11].copy_from_slice(b"MSDOS5.0");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 2; // 1024B cluster
        img[14..16].copy_from_slice(&32u16.to_le_bytes());
        img[16] = 2;
        img[21] = 0xF8;
        img[32..36].copy_from_slice(&256u32.to_le_bytes());
        img[36..40].copy_from_slice(&4u32.to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes());
        img[50..52].copy_from_slice(&6u16.to_le_bytes());
        img[82..90].copy_from_slice(b"FAT32   ");
        img[510..512].copy_from_slice(&[0x55, 0xAA]);
        let vbr_copy = img[0..512].to_vec();
        img[6 * 512..7 * 512].copy_from_slice(&vbr_copy);

        for fat_base in [32 * 512usize, 36 * 512usize] {
            img[fat_base..fat_base + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            img[fat_base + 4..fat_base + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            img[fat_base + 8..fat_base + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            img[fat_base + 12..fat_base + 16].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }
        let data_start = 40 * 512usize;
        img[data_start..data_start + 11].copy_from_slice(b"HELLO   TXT");
        img[data_start + 11] = 0x20;
        img[data_start + 26..data_start + 28].copy_from_slice(&3u16.to_le_bytes());
        img[data_start + 28..data_start + 32].copy_from_slice(&12u32.to_le_bytes());
        img[data_start + 1024..data_start + 1036].copy_from_slice(b"GUI Test OK!");

        let pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\nstartxref\n10\n%%EOF\n";
        img[80 * 1024..80 * 1024 + pdf.len()].copy_from_slice(pdf);
        img
    }

    #[test]
    fn gui_worker_executes_all_jobs_across_korean_english_and_japanese(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let src_path = tmp.path().join("src_usb.img");
        fs::write(&src_path, build_synthetic_fat32_with_pdf())?;

        // 1. Korean execution: Acquire
        let acq_out = tmp.path().join("acq").join("case.dd");
        let acq_ko = execute_gui_job(
            GuiJobRequest::Acquire {
                source: src_path,
                output: acq_out.clone(),
                split_mb: None,
                verify_after_write: true,
                write_blocker_used: true,
                case_id: String::from("CASE-GUI-01"),
                operator: String::from("user_kim"),
                signing_key_file: None,
            },
            UiLanguage::Korean,
        );
        assert!(acq_ko.success, "acquire failed: {}", acq_ko.detail_log);
        assert!(acq_ko.headline.contains("완료"));

        // 2. English execution: Scan & Recover
        let scan_en = execute_gui_job(
            GuiJobRequest::Scan {
                input: acq_out.clone(),
                deep_sector_scan: false,
            },
            UiLanguage::English,
        );
        assert!(scan_en.success, "scan failed: {}", scan_en.detail_log);
        assert!(scan_en.headline.contains("completed"));

        let rec_dir = tmp.path().join("gui_recovered");
        let rec_en = execute_gui_job(
            GuiJobRequest::Recover {
                input: acq_out,
                mapfile: None,
                output_dir: rec_dir.clone(),
                carve: true,
                carve_full_disk: false,
                export_reports: true,
                case_id: String::from("CASE-GUI-01"),
                operator: String::from("user_kim"),
                signing_key_file: None,
            },
            UiLanguage::English,
        );
        assert!(rec_en.success, "recover failed: {}", rec_en.detail_log);
        assert_eq!(rec_en.recovered_artifacts.len(), 2);
        assert!(rec_en.headline.contains("Recovered 2"));

        // 2-b. Korean execution: RestoreTree copy into a separate directory (original recovered/ must stay intact)
        let restored_dir = tmp.path().join("gui_restored_tree");
        let restore_ko = execute_gui_job(
            GuiJobRequest::RestoreTree {
                artifacts_csv: rec_dir.join("artifacts.csv"),
                restore_dir: restored_dir.clone(),
                include_partial: true,
            },
            UiLanguage::Korean,
        );
        assert!(
            restore_ko.success,
            "restore tree failed: {}",
            restore_ko.detail_log
        );
        assert!(restore_ko.openable_folder.is_some());
        assert!(restored_dir.is_dir());
        assert!(restore_ko.headline.contains("복사 완료"));

        // 3. Japanese execution: VerifyAudit
        let ver_ja = execute_gui_job(
            GuiJobRequest::VerifyAudit {
                audit_log: rec_dir.join("recover.audit.jsonl"),
                manifest: rec_dir.join("recover.manifest.json"),
                pubkey: None,
                tsr: None,
                tsa_ca: None,
            },
            UiLanguage::Japanese,
        );
        assert!(ver_ja.success, "verify failed: {}", ver_ja.detail_log);
        assert!(ver_ja.headline.contains("検証合格"));

        Ok(())
    }

    #[test]
    fn every_help_button_and_language_setting_is_populated_and_persists(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let cfg_file = tmp.path().join("gui_settings.json");

        // Verify round-trip persistence for Korean, English, and Japanese
        for lang in UiLanguage::ALL {
            let settings = GuiSettings {
                language: lang,
                default_case_id: String::from("CASE-I18N-99"),
                default_operator: String::from("analyst_sato"),
                default_verify_after_write: false,
                signing_key_file: String::from("examiner.key"),
            };
            settings.save_to_path(&cfg_file)?;
            let loaded = GuiSettings::load_from_path(&cfg_file).ok_or("failed to load settings")?;
            assert_eq!(loaded.language, lang);
            assert_eq!(loaded.default_case_id, "CASE-I18N-99");
            assert_eq!(loaded.default_operator, "analyst_sato");
            assert!(!loaded.default_verify_after_write);

            let txt = ui_text(lang);
            assert!(!txt.home_heading.is_empty());
            assert!(!txt.nav_settings.is_empty());

            // Verify every single `[?]` button HelpId has complete non-empty guidance in all 3 languages
            for help_id in HelpId::ALL {
                let topic = help_id.topic(lang);
                assert!(!topic.title.is_empty());
                assert!(!topic.summary.is_empty());
                assert!(!topic.what_it_does.is_empty());
                assert!(!topic.safety_note.is_empty());
                assert!(!topic.output_or_effect.is_empty());
            }
        }

        let (ko_lbl, _, _) = status_badge(&RecoveryStatus::VerifiedFull, UiLanguage::Korean);
        let (en_lbl, _, _) = status_badge(&RecoveryStatus::VerifiedFull, UiLanguage::English);
        let (ja_lbl, _, _) = status_badge(&RecoveryStatus::VerifiedFull, UiLanguage::Japanese);
        assert!(ko_lbl.contains("완전 복구"));
        assert_eq!(en_lbl, "Verified Full");
        assert!(ja_lbl.contains("完全復元"));
        assert_eq!(format_human_bytes(1024 * 1024), "1.0 MB");

        Ok(())
    }

    #[test]
    fn quick_recovery_scans_deleted_and_recovers_only_checked_files(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::quick_recovery::{
            parse_windows_recycle_bin_i_file, recover_selected_items, scan_recently_deleted,
            QuickSourceKind,
        };

        // 1. Build a FAT32 image with TWO deleted files: KEEP.TXT and SKIP.TXT
        let mut img = build_synthetic_fat32_with_pdf();
        let data_start = 40 * 512usize;
        // Mark first entry (HELLO.TXT -> 0xE5 + "ELLO   TXT") as deleted
        img[data_start] = 0xE5;
        // Add second deleted entry at offset +32 pointing to cluster 4
        let e2 = data_start + 32;
        img[e2..e2 + 11].copy_from_slice(b"\xE5KIP    TXT");
        img[e2 + 11] = 0x20;
        img[e2 + 26..e2 + 28].copy_from_slice(&4u16.to_le_bytes());
        img[e2 + 28..e2 + 32].copy_from_slice(&9u32.to_le_bytes());
        img[data_start + 2048..data_start + 2057].copy_from_slice(b"SKIP_DATA");

        let tmp = TempDir::new()?;
        let img_path = tmp.path().join("quick_usb.img");
        fs::write(&img_path, &img)?;

        let scan = scan_recently_deleted(&QuickSourceKind::ImageFile {
            path: img_path.clone(),
        })?;
        assert_eq!(scan.items.len(), 2, "expected 2 deleted FAT32 entries");

        // Check ONLY the first item, leave the second unchecked
        let mut items = scan.items;
        items[0].selected = true;
        items[1].selected = false;

        let out_dir = tmp.path().join("quick_out");
        let summary = recover_selected_items(&items, &out_dir)?;
        assert_eq!(summary.matched_count, 1);
        assert_eq!(summary.mismatch_or_degraded_count, 0);
        assert_eq!(summary.failed_count, 0);
        assert_eq!(summary.artifacts.len(), 1);
        let verified = summary
            .item_results
            .get(&items[0].item_key)
            .ok_or("missing per-item verification result")?;
        assert_eq!(
            verified.status,
            crate::quick_recovery::QuickVerifyStatus::HashMatched
        );
        assert!(verified.source_sha256.is_some());
        assert_eq!(verified.source_sha256, verified.recovered_sha256);

        // 1b. Full-image selective scan (`include_active_files = true`) lists BOTH active & deleted entries
        let active_img_path = tmp.path().join("full_image_active_and_del.img");
        let mut active_plus_del = build_synthetic_fat32_with_pdf();
        // Keep entry 0 (HELLO.TXT) active, add entry 1 deleted
        let e2_off = 40 * 512 + 32;
        active_plus_del[e2_off..e2_off + 11].copy_from_slice(b"\xE5ELETED TXT");
        active_plus_del[e2_off + 11] = 0x20;
        active_plus_del[e2_off + 26..e2_off + 28].copy_from_slice(&4u16.to_le_bytes());
        active_plus_del[e2_off + 28..e2_off + 32].copy_from_slice(&6u32.to_le_bytes());
        active_plus_del[40 * 512 + 2048..40 * 512 + 2054].copy_from_slice(b"DEL_OK");
        fs::write(&active_img_path, &active_plus_del)?;

        let full_scan = crate::quick_recovery::scan_recently_deleted_with_cancel(
            &QuickSourceKind::ImageFile {
                path: active_img_path,
            },
            true,
            None,
        )?;
        assert_eq!(full_scan.items.len(), 2);
        assert!(full_scan.items.iter().any(|i| !i.is_deleted));
        assert!(full_scan.items.iter().any(|i| i.is_deleted));

        // 2. Verify Windows $Recycle.Bin $I v2 metadata parser
        let mut i_meta = Vec::new();
        i_meta.extend_from_slice(&2u64.to_le_bytes()); // version 2
        i_meta.extend_from_slice(&4096u64.to_le_bytes()); // size
        i_meta.extend_from_slice(&133_500_000_000_000_000u64.to_le_bytes()); // FILETIME
        let path_u16: Vec<u16> = r"C:\Users\demo\report.pdf"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        i_meta.extend_from_slice(&(path_u16.len() as u32).to_le_bytes());
        for cu in path_u16 {
            i_meta.extend_from_slice(&cu.to_le_bytes());
        }
        let parsed = parse_windows_recycle_bin_i_file(&i_meta)
            .ok_or("failed to parse Windows $I v2 metadata")?;
        assert_eq!(parsed.0, 4096);
        assert!(parsed.1.contains('T'));
        assert_eq!(parsed.2, r"C:\Users\demo\report.pdf");

        // 3. Verify UTC timestamp helper, cooperative cancellation, and same-drive RecycleBin safety guard
        assert_eq!(
            forensic_audit::format_unix_secs_utc_iso8601(1_798_588_800),
            "2026-12-30T00:00:00Z"
        );
        let now_iso = forensic_audit::current_utc_iso8601();
        assert!(now_iso.ends_with('Z') && now_iso.len() == 20);

        use std::sync::atomic::AtomicBool;
        let cancel_flag = AtomicBool::new(true);
        let cancelled_scan = crate::quick_recovery::scan_recently_deleted_with_cancel(
            &QuickSourceKind::ImageFile { path: img_path },
            true,
            Some(&cancel_flag),
        );
        assert!(cancelled_scan.is_err());

        #[cfg(windows)]
        {
            use crate::quick_recovery::{QuickDeletedItem, QuickItemBacking, QuickSurvivalHint};
            let rb_item = QuickDeletedItem {
                selected: true,
                item_key: String::from("rb:C:\\$Recycle.Bin\\S-1-5-21\\$R123456.mp4"),
                file_name: String::from("clip.mp4"),
                original_path: String::from("C:\\Users\\demo\\clip.mp4"),
                size_bytes: 1024,
                is_deleted: true,
                survival_hint: QuickSurvivalHint::High,
                deleted_or_modified_time: String::from("2026-12-30T00:00:00Z"),
                source_label: String::from("RecycleBin"),
                backing: QuickItemBacking::RecycleBinFile {
                    data_file_path: std::path::PathBuf::from(
                        r"C:\$Recycle.Bin\S-1-5-21\$R123456.mp4",
                    ),
                },
            };
            let same_drive_target = std::path::PathBuf::from(r"C:\__forensic_should_never_exist__");
            let blocked = recover_selected_items(&[rb_item], &same_drive_target);
            assert!(
                blocked.is_err(),
                "expected same-drive RecycleBin recovery to be blocked"
            );
            assert!(
                !same_drive_target.exists(),
                "must not create output directory before safety block"
            );

            // Also verify GUI live conflict helper blocks `C:\` -> `C:\...` immediately while allowing `D:\...`
            let c_src = QuickSourceKind::LogicalDrive {
                drive_root: std::path::PathBuf::from(r"C:\"),
                volume_path: String::from(r"\\.\C:"),
            };
            assert!(crate::quick_recovery::check_quick_output_dir_conflict(
                &c_src,
                std::path::Path::new(r"C:\Users\demo\recovered"),
            )
            .is_some());
            assert!(crate::quick_recovery::check_quick_output_dir_conflict(
                &c_src,
                std::path::Path::new(r"D:\recovered"),
            )
            .is_none());
        }

        Ok(())
    }

    #[test]
    fn quick_recovery_preserves_folders_detects_overwritten_headers_exports_certificate_and_previews_png(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::path::Path;

        use crate::quick_recovery::{
            read_quick_item_preview, recover_selected_items_with_options,
            resolve_preserved_output_dir, QuickDeletedItem, QuickItemBacking, QuickRecoverOptions,
            QuickSurvivalHint, QuickVerifyStatus,
        };

        let tmp = TempDir::new()?;

        // 1. Verify path-traversal-proof preserved directory reconstruction
        let base_out = tmp.path().join("restored");
        let safe_sub = resolve_preserved_output_dir(
            &base_out,
            r"C:\..\..\Users\demo\CON\2026_Taxes\receipt.pdf",
        );
        assert_eq!(
            safe_sub,
            base_out
                .join("Users")
                .join("demo")
                .join("_CON")
                .join("2026_Taxes")
        );

        // 2. Create a valid 1x1 PNG file and an overwritten `.jpg` file
        let valid_png: [u8; 67] = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0xC9, 0xFE, 0x92,
            0xEF, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42,
        ];
        // Append final CRC byte of IEND (`0x82`) -> 68-byte valid 1x1 PNG
        let mut png_vec = Vec::from(&valid_png[..]);
        png_vec.push(0x82);

        let src_dir = tmp.path().join("mock_src");
        fs::create_dir_all(&src_dir)?;
        let png_src = src_dir.join("evidence_photo.png");
        let overwritten_jpg_src = src_dir.join("overwritten_photo.jpg");
        fs::write(&png_src, &png_vec)?;
        fs::write(&overwritten_jpg_src, b"NOT_A_JPEG_CLUSTER_WAS_OVERWRITTEN!")?;

        let items = [
            QuickDeletedItem {
                selected: true,
                item_key: String::from("item_png"),
                file_name: String::from("evidence_photo.png"),
                original_path: String::from(r"/Cases/Photos/evidence_photo.png"),
                size_bytes: png_vec.len() as u64,
                is_deleted: true,
                survival_hint: QuickSurvivalHint::High,
                deleted_or_modified_time: String::from("2026-12-30T12:00:00Z"),
                source_label: String::from("Test"),
                backing: QuickItemBacking::RecycleBinFile {
                    data_file_path: png_src,
                },
            },
            QuickDeletedItem {
                selected: true,
                item_key: String::from("item_bad_jpg"),
                file_name: String::from("overwritten_photo.jpg"),
                original_path: String::from(r"/Cases/Photos/overwritten_photo.jpg"),
                size_bytes: 35,
                is_deleted: true,
                survival_hint: QuickSurvivalHint::SuspectOverwrite,
                deleted_or_modified_time: String::from("2026-12-30T11:00:00"),
                source_label: String::from("Test"),
                backing: QuickItemBacking::RecycleBinFile {
                    data_file_path: overwritten_jpg_src,
                },
            },
        ];

        // 3. Live Preview decodes the 1x1 PNG into RGBA8 thumbnail and flags overwritten JPG
        let png_preview = read_quick_item_preview(&items[0])?;
        assert_eq!(png_preview.survival_hint, QuickSurvivalHint::High);
        assert!(png_preview.decoded_rgba_thumb.is_some());
        assert!(png_preview.hex_dump.contains("89 50 4E 47"));

        let bad_jpg_preview = read_quick_item_preview(&items[1])?;
        assert_eq!(
            bad_jpg_preview.survival_hint,
            QuickSurvivalHint::SuspectOverwrite
        );

        // 4. Recover with folder preservation + Court HTML Certificate (onto a temp subfolder)
        // Note: on Windows same-drive guard blocks `RecycleBinFile` when `src` and `dst` share a drive letter,
        // so test folder preservation & magic header classification on a synthetic FAT32 image!
        let mut fat_img = build_synthetic_fat32_with_pdf();
        let data_start = 40 * 512usize;
        // Overwrite `HELLO.TXT` entry in root dir with `PHOTO   JPG` whose cluster 3 holds ASCII `"GUI Test OK!"` (not FF D8 FF!)
        fat_img[data_start..data_start + 11].copy_from_slice(b"\xE5HOTO   JPG");
        let fat_img_path = tmp.path().join("overwritten_fat.img");
        fs::write(&fat_img_path, &fat_img)?;

        let fat_scan = crate::quick_recovery::scan_recently_deleted_with_cancel(
            &crate::quick_recovery::QuickSourceKind::ImageFile { path: fat_img_path },
            true,
            None,
        )?;
        assert_eq!(fat_scan.items.len(), 1);
        assert_eq!(
            fat_scan.items[0].survival_hint,
            QuickSurvivalHint::SuspectOverwrite
        );

        let mut fat_items = fat_scan.items;
        fat_items[0].selected = true;
        fat_items[0].original_path = String::from("/DCIM/Camera/_HOTO.JPG");

        let out_dir = tmp.path().join("selective_cert_out");
        let opts = QuickRecoverOptions {
            preserve_folder_structure: true,
            export_court_certificate: true,
            case_id: String::from("CASE-2027-CERT"),
            operator: String::from("examiner_lee"),
        };
        let summary = recover_selected_items_with_options(&fat_items, &out_dir, &opts, None)?;
        assert_eq!(summary.matched_count, 0);
        assert_eq!(summary.mismatch_or_degraded_count, 1);
        let res = summary
            .item_results
            .get(&fat_items[0].item_key)
            .ok_or("missing item result")?;
        assert!(matches!(
            res.status,
            QuickVerifyStatus::HashMismatchOrDegraded { .. }
        ));
        assert!(Path::new(&out_dir).join("DCIM").join("Camera").is_dir());
        assert!(out_dir.join("evidence_certificate.html").is_file());

        Ok(())
    }

    #[test]
    #[ignore = "Requires NIST CFTT / CFReDS dataset in NIST_CFTT_DIR"]
    fn nist_cftt_gui_full_verification() -> Result<(), Box<dyn std::error::Error>> {
        use std::collections::BTreeMap;
        use std::io::Read;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::time::Instant;

        use forensic_core::progress::{install_thread_progress_tracker, ProgressTracker};
        use sha2::{Digest, Sha256};

        use crate::quick_recovery::{
            read_quick_item_preview, recover_selected_items_with_options,
            scan_recently_deleted_with_cancel, QuickRecoverOptions, QuickSourceKind,
            QuickSurvivalHint,
        };

        fn sha256_file_hex(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
            let mut file = fs::File::open(path)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }

        let base_dir = PathBuf::from(
            std::env::var("NIST_CFTT_DIR")
                .map_err(|_| "Set NIST_CFTT_DIR to the downloaded NIST CFTT scratch directory")?,
        );
        let data_dir = base_dir.join("data");
        let gt_dir = base_dir.join("ground_truth");
        let out_root = base_dir.join("gui_verify_out");
        if out_root.exists() {
            fs::remove_dir_all(&out_root)?;
        }
        fs::create_dir_all(&out_root)?;

        println!("=== NIST CFTT / CFReDS GUI Full Verification (v0.2.3) ===");

        // -------------------------------------------------------------------
        // A. GUI Disk Imaging (`GuiJobRequest::Acquire`) — .E01 vs .dd bit-exact
        // -------------------------------------------------------------------
        let e01_path = data_dir.join("Cfreds-utf-8.E01");
        let ref_dd_path = data_dir.join("Cfreds001A001.dd");
        let e01_sha_before = sha256_file_hex(&e01_path)?;
        let ref_dd_sha = sha256_file_hex(&ref_dd_path)?;

        let acq_dir = out_root.join("gui_acquire_e01");
        fs::create_dir_all(&acq_dir)?;
        let acq_out = acq_dir.join("cfreds_gui_acquired.dd");

        let acq_tracker = Arc::new(ProgressTracker::new());
        let acq_t0 = Instant::now();
        let acq_outcome = {
            let _guard = install_thread_progress_tracker(Arc::clone(&acq_tracker));
            execute_gui_job(
                GuiJobRequest::Acquire {
                    source: e01_path.clone(),
                    output: acq_out.clone(),
                    split_mb: None,
                    verify_after_write: true,
                    write_blocker_used: true,
                    case_id: String::from("NIST-CFTT-GUI-E01"),
                    operator: String::from("gui_bench"),
                    signing_key_file: None,
                },
                UiLanguage::Korean,
            )
        };
        let acq_elapsed = acq_t0.elapsed().as_secs_f64();
        assert!(
            acq_outcome.success,
            "GUI Acquire failed: {}",
            acq_outcome.detail_log
        );
        let acq_pct = acq_tracker.percent_f32();
        assert_eq!(
            acq_tracker.percent_bps(),
            10_000,
            "GUI Acquire tracker must reach 100%"
        );

        let acq_out_sha = sha256_file_hex(&acq_out)?;
        let acq_out_size = fs::metadata(&acq_out)?.len();
        assert_eq!(
            acq_out_sha, ref_dd_sha,
            "GUI Acquire .E01->.dd SHA-256 mismatch"
        );
        assert_eq!(
            sha256_file_hex(&e01_path)?,
            e01_sha_before,
            "Input .E01 mutated!"
        );

        let acq_pub =
            fs::read_to_string(acq_dir.join("cfreds_gui_acquired.dd.manifest.json.pubkey.hex"))?;
        let acq_verify_t0 = Instant::now();
        let acq_verify = execute_gui_job(
            GuiJobRequest::VerifyAudit {
                audit_log: acq_dir.join("cfreds_gui_acquired.dd.audit.jsonl"),
                manifest: acq_dir.join("cfreds_gui_acquired.dd.manifest.json"),
                pubkey: Some(acq_pub.trim().to_string()),
                tsr: None,
                tsa_ca: None,
            },
            UiLanguage::Korean,
        );
        let acq_verify_elapsed = acq_verify_t0.elapsed().as_secs_f64();
        assert!(
            acq_verify.success,
            "GUI Acquire VerifyAudit failed: {}",
            acq_verify.detail_log
        );

        println!(
            "[A] GUI Acquire E01->DD: size={}B sha_exact=true progress={:.1}% elapsed={:.3}s verify_elapsed={:.3}s verify_pass=true",
            acq_out_size, acq_pct, acq_elapsed, acq_verify_elapsed
        );

        // -------------------------------------------------------------------
        // B. GUI Standard Selective Mode + Forensic Mode + VerifyAudit (6 DFR Images)
        // -------------------------------------------------------------------
        let dfr_images = [
            ("dfr-01-fat.dd", "FAT32"),
            ("dfr-01-xfat.dd", "exFAT"),
            ("dfr-01-ntfs.dd", "NTFS"),
            ("dfr-01-ext.dd", "ext2"),
            ("dfr-02-ntfs.dd", "NTFS (Multi)"),
            ("dfr-11-mft-ntfs.dd", "NTFS (100+ MFT)"),
        ];

        let mut dfr_results_json = Vec::new();
        for (img_name, fs_label) in dfr_images {
            let img_path = data_dir.join(img_name);
            let sha_before = sha256_file_hex(&img_path)?;

            // B1. Standard Mode Scan (with ProgressTracker)
            let scan_tracker = Arc::new(ProgressTracker::new());
            let scan_t0 = Instant::now();
            let scan_res = {
                let _guard = install_thread_progress_tracker(Arc::clone(&scan_tracker));
                scan_recently_deleted_with_cancel(
                    &QuickSourceKind::ImageFile {
                        path: img_path.clone(),
                    },
                    false,
                    None,
                )
                .map_err(|e| format!("GUI quick scan failed on {img_name}: {e}"))?
            };
            let scan_elapsed = scan_t0.elapsed().as_secs_f64();

            let high_count = scan_res
                .items
                .iter()
                .filter(|i| i.survival_hint == QuickSurvivalHint::High)
                .count();
            let zeroed_count = scan_res
                .items
                .iter()
                .filter(|i| i.survival_hint == QuickSurvivalHint::ZeroedOrLost)
                .count();
            let suspect_count = scan_res
                .items
                .iter()
                .filter(|i| i.survival_hint == QuickSurvivalHint::SuspectOverwrite)
                .count();

            // B2. Live Read-Only Preview on the first detected item
            let mut preview_ok = false;
            let mut preview_first_name = String::new();
            if let Some(first_item) = scan_res.items.first() {
                let pv = read_quick_item_preview(first_item)
                    .map_err(|e| format!("GUI preview failed on {img_name}: {e}"))?;
                preview_ok = !pv.hex_dump.is_empty();
                preview_first_name = first_item.file_name.clone();
            }

            // B3. Standard Mode Selective Recovery (all detected deleted items + folder tree + HTML certificate)
            let mut sel_items = scan_res.items;
            for item in &mut sel_items {
                item.selected = true;
            }
            let sel_out = out_root.join(format!("std_{}", img_name.replace(".dd", "")));
            let sel_tracker = Arc::new(ProgressTracker::new());
            let sel_t0 = Instant::now();
            let sel_summary = {
                let _guard = install_thread_progress_tracker(Arc::clone(&sel_tracker));
                recover_selected_items_with_options(
                    &sel_items,
                    &sel_out,
                    &QuickRecoverOptions {
                        preserve_folder_structure: true,
                        export_court_certificate: true,
                        case_id: format!("NIST-GUI-STD-{img_name}"),
                        operator: String::from("gui_bench"),
                    },
                    None,
                )
                .map_err(|e| format!("GUI selective recover failed on {img_name}: {e}"))?
            };
            let sel_elapsed = sel_t0.elapsed().as_secs_f64();
            let cert_exists = sel_out.join("evidence_certificate.html").is_file();
            assert!(cert_exists, "HTML certificate missing for {img_name}");
            assert_eq!(
                sel_tracker.percent_bps(),
                10_000,
                "Selective recovery progress != 100% on {img_name}"
            );

            // B4. Forensic Mode Recovery + GUI VerifyAudit
            let for_out = out_root.join(format!("for_{}", img_name.replace(".dd", "")));
            let for_tracker = Arc::new(ProgressTracker::new());
            let for_t0 = Instant::now();
            let for_outcome = {
                let _guard = install_thread_progress_tracker(Arc::clone(&for_tracker));
                execute_gui_job(
                    GuiJobRequest::Recover {
                        input: img_path.clone(),
                        mapfile: None,
                        output_dir: for_out.clone(),
                        carve: false,
                        carve_full_disk: false,
                        export_reports: true,
                        case_id: format!("NIST-GUI-FOR-{img_name}"),
                        operator: String::from("gui_bench"),
                        signing_key_file: None,
                    },
                    UiLanguage::Korean,
                )
            };
            let for_elapsed = for_t0.elapsed().as_secs_f64();
            assert!(
                for_outcome.success,
                "GUI Forensic recover failed on {img_name}: {}",
                for_outcome.detail_log
            );
            assert_eq!(
                for_tracker.percent_bps(),
                10_000,
                "Forensic recover progress != 100% on {img_name}"
            );

            let pub_hex = fs::read_to_string(for_out.join("recover.manifest.json.pubkey.hex"))?;
            let ver_t0 = Instant::now();
            let ver_outcome = execute_gui_job(
                GuiJobRequest::VerifyAudit {
                    audit_log: for_out.join("recover.audit.jsonl"),
                    manifest: for_out.join("recover.manifest.json"),
                    pubkey: Some(pub_hex.trim().to_string()),
                    tsr: None,
                    tsa_ca: None,
                },
                UiLanguage::Korean,
            );
            let ver_elapsed = ver_t0.elapsed().as_secs_f64();
            assert!(
                ver_outcome.success,
                "GUI VerifyAudit failed on {img_name}: {}",
                ver_outcome.detail_log
            );

            let immutable = sha256_file_hex(&img_path)? == sha_before;
            assert!(immutable, "Source image mutated on {img_name}!");

            println!(
                "[B] {} ({}): std_deleted={} (high={}, suspect={}, zeroed={}) preview={}({}) std_matched={} std_elapsed={:.3}s for_artifacts={} for_elapsed={:.3}s ver_elapsed={:.3}s verify=PASS immutable=true",
                img_name,
                fs_label,
                sel_items.len(),
                high_count,
                suspect_count,
                zeroed_count,
                preview_ok,
                preview_first_name,
                sel_summary.matched_count,
                scan_elapsed + sel_elapsed,
                for_outcome.recovered_artifacts.len(),
                for_elapsed,
                ver_elapsed,
            );

            dfr_results_json.push(serde_json::json!({
                "image": img_name,
                "fs": fs_label,
                "std_scan_deleted": sel_items.len(),
                "survival_high": high_count,
                "survival_suspect": suspect_count,
                "survival_zeroed": zeroed_count,
                "preview_ok": preview_ok,
                "preview_sample": preview_first_name,
                "std_matched": sel_summary.matched_count,
                "std_degraded": sel_summary.mismatch_or_degraded_count,
                "std_failed": sel_summary.failed_count,
                "std_cert_html": cert_exists,
                "std_scan_secs": scan_elapsed,
                "std_recover_secs": sel_elapsed,
                "for_artifacts": for_outcome.recovered_artifacts.len(),
                "for_elapsed_secs": for_elapsed,
                "verify_elapsed_secs": ver_elapsed,
                "verify_pass": ver_outcome.success,
                "immutable": immutable,
            }));
        }

        // -------------------------------------------------------------------
        // C. GUI Forensic Mode Unallocated Carving (4 NIST L0 Images, 12 Ground-Truth Files)
        // -------------------------------------------------------------------
        let carving_cases = [
            ("L0_Graphic.dd", "L0_Graphic", 2usize),
            ("L0_Documents.dd", "L0_Documents", 7usize),
            ("L0_Archive.dd", "L0_Archive", 2usize),
            ("L0_Video.dd", "L0_Video", 1usize),
        ];

        let supported_exts = [
            "jpg", "jpeg", "png", "pdf", "docx", "xlsx", "pptx", "zip", "7z", "mp4",
        ];
        let mut total_gt = 0usize;
        let mut total_exact = 0usize;
        let mut total_bonus = 0usize;
        let mut carving_results_json = Vec::new();

        for (img_name, gt_sub, expected_count) in carving_cases {
            let img_path = data_dir.join(img_name);
            let sha_before = sha256_file_hex(&img_path)?;

            let mut gt_hashes: BTreeMap<String, String> = BTreeMap::new();
            for entry in fs::read_dir(gt_dir.join(gt_sub))? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let ext_lc = entry
                        .path()
                        .extension()
                        .map(|e| e.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    if supported_exts.contains(&ext_lc.as_str()) {
                        let h = sha256_file_hex(&entry.path())?;
                        gt_hashes.insert(fname, h);
                    }
                }
            }
            assert_eq!(
                gt_hashes.len(),
                expected_count,
                "Supported ground truth count mismatch in {gt_sub}"
            );
            total_gt += gt_hashes.len();

            let carve_out = out_root.join(format!("carve_{gt_sub}"));
            let carve_tracker = Arc::new(ProgressTracker::new());
            let carve_t0 = Instant::now();
            let carve_outcome = {
                let _guard = install_thread_progress_tracker(Arc::clone(&carve_tracker));
                execute_gui_job(
                    GuiJobRequest::Recover {
                        input: img_path.clone(),
                        mapfile: None,
                        output_dir: carve_out.clone(),
                        carve: true,
                        carve_full_disk: false,
                        export_reports: true,
                        case_id: format!("NIST-GUI-CARVE-{gt_sub}"),
                        operator: String::from("gui_bench"),
                        signing_key_file: None,
                    },
                    UiLanguage::Korean,
                )
            };
            let carve_elapsed = carve_t0.elapsed().as_secs_f64();
            assert!(
                carve_outcome.success,
                "GUI Carve failed on {img_name}: {}",
                carve_outcome.detail_log
            );
            assert_eq!(
                carve_tracker.percent_bps(),
                10_000,
                "GUI Carve progress != 100% on {img_name}"
            );

            let carved_artifacts: Vec<_> = carve_outcome
                .recovered_artifacts
                .iter()
                .filter(|a| a.discovery_method.starts_with("Carving_"))
                .collect();

            let mut matched_gt = 0usize;
            for gt_sha in gt_hashes.values() {
                if carved_artifacts
                    .iter()
                    .any(|a| a.sha256_recovered.as_deref() == Some(gt_sha.as_str()))
                {
                    matched_gt += 1;
                }
            }
            let bonus_valid = carved_artifacts
                .iter()
                .filter(|a| {
                    !gt_hashes
                        .values()
                        .any(|h| Some(h.as_str()) == a.sha256_recovered.as_deref())
                })
                .count();
            total_exact += matched_gt;
            total_bonus += bonus_valid;

            let pub_hex = fs::read_to_string(carve_out.join("recover.manifest.json.pubkey.hex"))?;
            let ver_t0 = Instant::now();
            let ver_outcome = execute_gui_job(
                GuiJobRequest::VerifyAudit {
                    audit_log: carve_out.join("recover.audit.jsonl"),
                    manifest: carve_out.join("recover.manifest.json"),
                    pubkey: Some(pub_hex.trim().to_string()),
                    tsr: None,
                    tsa_ca: None,
                },
                UiLanguage::Korean,
            );
            let ver_elapsed = ver_t0.elapsed().as_secs_f64();
            assert!(
                ver_outcome.success,
                "GUI Carve VerifyAudit failed on {img_name}: {}",
                ver_outcome.detail_log
            );

            let immutable = sha256_file_hex(&img_path)? == sha_before;
            assert!(immutable, "Source image mutated on {img_name}!");
            assert_eq!(
                matched_gt, expected_count,
                "Carving exact match shortfall on {img_name}"
            );

            println!(
                "[C] {}: carved={} exact_sha256={}/{} bonus_valid={} progress={:.1}% elapsed={:.3}s ver_elapsed={:.3}s verify=PASS immutable=true",
                img_name,
                carved_artifacts.len(),
                matched_gt,
                expected_count,
                bonus_valid,
                carve_tracker.percent_f32(),
                carve_elapsed,
                ver_elapsed,
            );

            carving_results_json.push(serde_json::json!({
                "image": img_name,
                "expected": expected_count,
                "carved": carved_artifacts.len(),
                "exact_sha256": matched_gt,
                "bonus_valid": bonus_valid,
                "progress_pct": carve_tracker.percent_f32(),
                "elapsed_secs": carve_elapsed,
                "verify_elapsed_secs": ver_elapsed,
                "verify_pass": ver_outcome.success,
                "immutable": immutable,
            }));
        }

        let summary_json = serde_json::json!({
            "version": "v0.2.3",
            "acquire_e01": {
                "size_bytes": acq_out_size,
                "sha256": acq_out_sha,
                "matches_reference_dd": acq_out_sha == ref_dd_sha,
                "progress_pct": acq_pct,
                "elapsed_secs": acq_elapsed,
                "verify_elapsed_secs": acq_verify_elapsed,
                "verify_pass": acq_verify.success,
            },
            "dfr": dfr_results_json,
            "carving": carving_results_json,
            "carving_total_exact": total_exact,
            "carving_total_gt": total_gt,
            "carving_total_bonus": total_bonus,
        });
        fs::write(
            base_dir.join("gui_benchmark_results.json"),
            serde_json::to_string_pretty(&summary_json)?,
        )?;
        println!(
            "=== ALL 11 NIST CFTT IMAGES GUI VERIFIED: Carving {}/{} (100.0%, bonus_valid={}), 11/11 VerifyAudit PASS ===",
            total_exact, total_gt, total_bonus
        );

        Ok(())
    }

    #[test]
    fn restore_tree_preserves_verify_audit_and_cli_keygen_supports_out_dir(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;

        // 1. Verify CLI `keygen --out-dir` creates `examiner.key` and `examiner.key.pub`
        let keys_dir = tmp.path().join("keys");
        let keygen_report = forensic_cli::run_from_os_args([
            "forensic-cli",
            "keygen",
            "--out-dir",
            &keys_dir.to_string_lossy(),
        ])?;
        let key_path = keys_dir.join("examiner.key");
        let pub_path = keys_dir.join("examiner.key.pub");
        assert!(key_path.is_file());
        assert!(pub_path.is_file());
        assert!(keygen_report.contains("Persistent Examiner Ed25519 Keypair Generated"));

        // 2. Run Forensic Recover with persistent signing key, then RestoreTree, then VerifyAudit
        let src_path = tmp.path().join("src_usb.img");
        fs::write(&src_path, build_synthetic_fat32_with_pdf())?;
        let rec_dir = tmp.path().join("sealed_recovered");

        let rec = execute_gui_job(
            GuiJobRequest::Recover {
                input: src_path,
                mapfile: None,
                output_dir: rec_dir.clone(),
                carve: true,
                carve_full_disk: false,
                export_reports: true,
                case_id: String::from("CASE-RESTORE-VERIFY"),
                operator: String::from("examiner_park"),
                signing_key_file: Some(key_path),
            },
            UiLanguage::Korean,
        );
        assert!(rec.success, "recover failed: {}", rec.detail_log);

        // Attempt into subfolder of `sealed_recovered` -> must be blocked without mutating `sealed_recovered`
        let blocked = execute_gui_job(
            GuiJobRequest::RestoreTree {
                artifacts_csv: rec_dir.join("artifacts.csv"),
                restore_dir: rec_dir.join("illegal_sub"),
                include_partial: true,
            },
            UiLanguage::Korean,
        );
        assert!(!blocked.success);

        // Copy into separate `restored_tree` folder
        let restore_dir = tmp.path().join("restored_tree");
        let restored = execute_gui_job(
            GuiJobRequest::RestoreTree {
                artifacts_csv: rec_dir.join("artifacts.csv"),
                restore_dir: restore_dir.clone(),
                include_partial: true,
            },
            UiLanguage::Korean,
        );
        assert!(
            restored.success,
            "restore_tree failed: {}",
            restored.detail_log
        );
        assert!(restore_dir.join("HELLO.TXT").is_file());
        assert!(restore_dir.join("_Carved_Unallocated").is_dir());

        // Sealed `sealed_recovered/` MUST still pass VerifyAudit 100% with external trusted public key!
        let trusted_pub = fs::read_to_string(&pub_path)?.trim().to_string();
        let verify = execute_gui_job(
            GuiJobRequest::VerifyAudit {
                audit_log: rec_dir.join("recover.audit.jsonl"),
                manifest: rec_dir.join("recover.manifest.json"),
                pubkey: Some(trusted_pub),
                tsr: None,
                tsa_ca: None,
            },
            UiLanguage::Korean,
        );
        assert!(
            verify.success,
            "verify-audit failed after RestoreTree: {}",
            verify.detail_log
        );

        Ok(())
    }
}
