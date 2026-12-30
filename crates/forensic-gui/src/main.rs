#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Clean card-based Windows/Desktop GUI executable (`forensic-gui.exe`)
//! for the Forensic Data Recovery Suite, featuring right-end `[?]` contextual help
//! on every button and multi-language (`한국어` / `English` / `日本語`) Settings & execution.

mod app;
mod i18n;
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
            },
            UiLanguage::English,
        );
        assert!(rec_en.success, "recover failed: {}", rec_en.detail_log);
        assert_eq!(rec_en.recovered_artifacts.len(), 2);
        assert!(rec_en.headline.contains("Recovered 2"));

        // 3. Japanese execution: VerifyAudit
        let ver_ja = execute_gui_job(
            GuiJobRequest::VerifyAudit {
                audit_log: rec_dir.join("recover.audit.jsonl"),
                manifest: rec_dir.join("recover.manifest.json"),
                pubkey: None,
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
}
