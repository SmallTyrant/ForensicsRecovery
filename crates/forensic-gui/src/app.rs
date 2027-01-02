use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Id, Layout, Margin, RichText, Sense, Stroke,
    UiBuilder,
};
use forensic_audit::{current_binary_sha256, GIT_COMMIT_HASH, LEGAL_DISCLAIMER, TOOL_VERSION};
use forensic_core::{
    install_thread_progress_tracker, is_same_or_subpath, ProgressTracker, RecoveryStatus,
};

use crate::i18n::{ui_text, GuiSettings, HelpId, UiLanguage};
use crate::quick_recovery::{
    check_quick_output_dir_conflict, read_quick_item_preview, QuickDeletedItem, QuickDiskChoice,
    QuickItemRecoveryResult, QuickPreviewData, QuickRecoverOptions, QuickSourceKind,
    QuickSurvivalHint, QuickVerifyStatus,
};
use crate::theme::{
    apply_language_fonts, configure_cjk_fonts_and_light_theme, format_human_bytes, status_badge,
    ACCENT_BLUE, ACCENT_BLUE_HOVER, ACCENT_BLUE_LIGHT, BADGE_AMBER_BG, BADGE_AMBER_FG,
    BADGE_GREEN_BG, BADGE_GREEN_FG, BADGE_RED_BG, BADGE_RED_FG, BADGE_SLATE_BG, BADGE_SLATE_FG,
    BG_CANVAS, BG_CARD, BORDER_SUBTLE, TEXT_MUTED, TEXT_PRIMARY,
};
use crate::worker::{
    execute_gui_job, run_quick_list_disks, run_quick_recover_selected, run_quick_scan_deleted,
    GuiDeviceRow, GuiJobOutcome, GuiJobRequest, QuickWorkerEvent,
};

const FORM_LABEL_WIDTH: f32 = 172.0;
const FORM_INPUT_WIDTH: f32 = 430.0;
const FORM_ROW_HEIGHT: f32 = 36.0;
const FORM_BTN_MIN_WIDTH: f32 = 142.0;
const ACTION_BTN_SIZE: egui::Vec2 = egui::vec2(224.0, 44.0);
const ACTION_HELP_SIZE: egui::Vec2 = egui::vec2(40.0, 44.0);

/// Top-level active screen in the card-based launcher GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveScreen {
    Home,
    Recover,
    Acquire,
    Scan,
    Clone,
    Devices,
    VerifyAudit,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoverSubMode {
    Standard,
    Forensic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuickEntryFilter {
    All,
    DeletedOnly,
    ActiveOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactFilter {
    All,
    IntactOnly,
    DegradedOnly,
    FailedOrTrimmed,
}

struct ActivePreviewModal {
    data: QuickPreviewData,
    texture: Option<egui::TextureHandle>,
}

pub struct ForensicGuiApp {
    screen: ActiveScreen,
    settings: GuiSettings,
    settings_saved_banner: bool,
    active_help: Option<HelpId>,

    binary_sha_full: String,
    binary_sha_short: String,

    // Shared Case Metadata
    case_id: String,
    operator: String,

    // 1. Recover state (sub-modes: Standard Quick Recovery + Forensic Recovery)
    recover_sub_mode: RecoverSubMode,
    quick_disks: Vec<QuickDiskChoice>,
    quick_selected_disk_id: Option<String>,
    quick_selected_source: Option<QuickSourceKind>,
    quick_deleted_items: Vec<QuickDeletedItem>,
    quick_item_results: BTreeMap<String, QuickItemRecoveryResult>,
    quick_include_active: bool,
    quick_entry_filter: QuickEntryFilter,
    quick_scan_note: Option<String>,
    quick_outdir_error: Option<String>,
    quick_has_scanned: bool,
    quick_search: String,
    quick_output_dir: String,
    quick_preserve_folders: bool,
    quick_export_certificate: bool,
    active_preview: Option<ActivePreviewModal>,
    quick_rx: Option<Receiver<QuickWorkerEvent>>,

    recover_input: String,
    recover_mapfile: String,
    recover_output_dir: String,
    recover_carve: bool,
    recover_carve_full_disk: bool,
    recover_export_reports: bool,
    artifact_search: String,
    artifact_filter: ArtifactFilter,
    restore_modal_open: bool,
    restore_csv_input: String,
    restore_target_dir_input: String,
    restore_include_partial: bool,

    // 2. Acquire state
    acquire_source: String,
    acquire_output: String,
    acquire_split_enabled: bool,
    acquire_split_mb: u64,
    acquire_verify_after_write: bool,
    acquire_write_blocker: bool,

    // 3. Scan state
    scan_input: String,
    scan_deep: bool,

    // 4. Clone state
    clone_source: String,
    clone_target: String,
    clone_confirm_token: String,
    clone_wipe_tail: bool,

    // 5. Verify Audit state
    verify_audit_jsonl: String,
    verify_manifest_json: String,
    verify_pubkey_hex: String,
    verify_tsr_file: String,
    verify_tsa_ca_file: String,

    // Cached physical devices & running background worker
    cached_devices: Vec<GuiDeviceRow>,
    running_job_label: Option<String>,
    job_started_at: Option<Instant>,
    job_cancel_flag: Option<Arc<AtomicBool>>,
    job_progress: Option<Arc<ProgressTracker>>,
    worker_rx: Option<Receiver<GuiJobOutcome>>,
    last_outcome: Option<GuiJobOutcome>,
    show_raw_log: bool,
}

impl ForensicGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings = GuiSettings::load_or_default();
        configure_cjk_fonts_and_light_theme(&cc.egui_ctx, settings.language);
        let binary_sha_full =
            current_binary_sha256().unwrap_or_else(|_| String::from("unknown_sha256"));
        let binary_sha_short = binary_sha_full.chars().take(12).collect();

        let case_id = settings.default_case_id.clone();
        let operator = settings.default_operator.clone();
        let verify_default = settings.default_verify_after_write;

        Self {
            screen: ActiveScreen::Home,
            settings,
            settings_saved_banner: false,
            active_help: None,
            binary_sha_full,
            binary_sha_short,
            case_id,
            operator,

            recover_sub_mode: RecoverSubMode::Standard,
            quick_disks: Vec::new(),
            quick_selected_disk_id: None,
            quick_selected_source: None,
            quick_deleted_items: Vec::new(),
            quick_item_results: BTreeMap::new(),
            quick_include_active: false,
            quick_entry_filter: QuickEntryFilter::All,
            quick_scan_note: None,
            quick_outdir_error: None,
            quick_has_scanned: false,
            quick_search: String::new(),
            quick_output_dir: String::new(),
            quick_preserve_folders: false,
            quick_export_certificate: true,
            active_preview: None,
            quick_rx: None,

            recover_input: String::new(),
            recover_mapfile: String::new(),
            recover_output_dir: String::new(),
            recover_carve: true,
            recover_carve_full_disk: false,
            recover_export_reports: true,
            artifact_search: String::new(),
            artifact_filter: ArtifactFilter::All,
            restore_modal_open: false,
            restore_csv_input: String::new(),
            restore_target_dir_input: String::new(),
            restore_include_partial: true,

            acquire_source: String::new(),
            acquire_output: String::new(),
            acquire_split_enabled: false,
            acquire_split_mb: 2048,
            acquire_verify_after_write: verify_default,
            acquire_write_blocker: false,

            scan_input: String::new(),
            scan_deep: false,

            clone_source: String::new(),
            clone_target: String::new(),
            clone_confirm_token: String::new(),
            clone_wipe_tail: false,

            verify_audit_jsonl: String::new(),
            verify_manifest_json: String::new(),
            verify_pubkey_hex: String::new(),
            verify_tsr_file: String::new(),
            verify_tsa_ca_file: String::new(),

            cached_devices: Vec::new(),
            running_job_label: None,
            job_started_at: None,
            job_cancel_flag: None,
            job_progress: None,
            worker_rx: None,
            last_outcome: None,
            show_raw_log: false,
        }
    }

    const fn lang(&self) -> UiLanguage {
        self.settings.language
    }

    fn configured_signing_key(&self) -> Option<PathBuf> {
        let trimmed = self.settings.signing_key_file.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    }

    fn set_language(&mut self, ctx: &egui::Context, next_lang: UiLanguage) {
        self.settings.language = next_lang;
        apply_language_fonts(ctx, next_lang);
        self.settings_saved_banner = true;
        let _ = self.settings.save_default();
    }

    fn spawn_job(&mut self, ctx: &egui::Context, label: &str, request: GuiJobRequest) {
        if self.worker_rx.is_some() || self.quick_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let job_lang = self.lang();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let progress = Arc::new(ProgressTracker::new());
        let progress_worker = Arc::clone(&progress);
        self.running_job_label = Some(String::from(label));
        self.job_started_at = Some(Instant::now());
        self.job_cancel_flag = Some(cancel);
        self.job_progress = Some(progress);
        self.worker_rx = Some(rx);

        thread::spawn(move || {
            let _cancel_guard = forensic_core::install_thread_cancel_flag(cancel_worker);
            let _progress_guard = install_thread_progress_tracker(progress_worker);
            let outcome = execute_gui_job(request, job_lang);
            let _ = tx.send(outcome);
            repaint_ctx.request_repaint();
        });
    }

    fn spawn_quick_list_disks(&mut self, ctx: &egui::Context) {
        if self.worker_rx.is_some() || self.quick_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        self.quick_rx = Some(rx);
        thread::spawn(move || {
            let ev = run_quick_list_disks();
            let _ = tx.send(ev);
            repaint_ctx.request_repaint();
        });
    }

    fn spawn_quick_scan(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        source: QuickSourceKind,
        include_active_files: bool,
    ) {
        if self.worker_rx.is_some() || self.quick_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let progress = Arc::new(ProgressTracker::new());
        let progress_worker = Arc::clone(&progress);
        self.running_job_label = Some(String::from(label));
        self.job_started_at = Some(Instant::now());
        self.job_cancel_flag = Some(cancel);
        self.job_progress = Some(progress);
        self.quick_selected_disk_id = Some(source.display_key());
        self.quick_selected_source = Some(source.clone());
        // If the currently entered output folder resides on the newly selected source drive, clear it immediately!
        if !self.quick_output_dir.trim().is_empty() {
            let out_p = PathBuf::from(self.quick_output_dir.trim());
            if let Some(conflict) = check_quick_output_dir_conflict(&source, &out_p) {
                self.quick_output_dir.clear();
                let t = ui_text(self.lang());
                self.quick_outdir_error =
                    Some(format!("[{conflict}] {}", t.quick_same_drive_blocked));
            } else {
                self.quick_outdir_error = None;
            }
        } else {
            self.quick_outdir_error = None;
        }
        self.quick_item_results.clear();
        self.last_outcome = None;
        self.quick_rx = Some(rx);
        thread::spawn(move || {
            let _progress_guard = install_thread_progress_tracker(progress_worker);
            let ev =
                run_quick_scan_deleted(source, include_active_files, Some(cancel_worker.as_ref()));
            let _ = tx.send(ev);
            repaint_ctx.request_repaint();
        });
    }

    fn open_item_preview_modal(&mut self, ctx: &egui::Context, item: &QuickDeletedItem) {
        match read_quick_item_preview(item) {
            Ok(data) => {
                let texture = data.decoded_rgba_thumb.as_ref().map(|(w, h, rgba)| {
                    let color_img =
                        egui::ColorImage::from_rgba_unmultiplied([*w as usize, *h as usize], rgba);
                    ctx.load_texture(
                        format!("quick_preview_{}", item.item_key),
                        color_img,
                        egui::TextureOptions::LINEAR,
                    )
                });
                self.active_preview = Some(ActivePreviewModal { data, texture });
            }
            Err(err) => {
                self.active_preview = Some(ActivePreviewModal {
                    data: QuickPreviewData {
                        file_name: item.file_name.clone(),
                        original_path: item.original_path.clone(),
                        total_size_bytes: item.size_bytes,
                        sampled_bytes: 0,
                        survival_hint: QuickSurvivalHint::ZeroedOrLost,
                        magic_summary: format!("Preview error: {err}"),
                        hex_dump: String::from("(unable to read source preview bytes)"),
                        text_preview: None,
                        decoded_rgba_thumb: None,
                    },
                    texture: None,
                });
            }
        }
    }

    fn spawn_quick_recover(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        items: Vec<QuickDeletedItem>,
        output_dir: PathBuf,
        options: QuickRecoverOptions,
    ) {
        if self.worker_rx.is_some() || self.quick_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let job_lang = self.lang();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let progress = Arc::new(ProgressTracker::new());
        let progress_worker = Arc::clone(&progress);
        self.running_job_label = Some(String::from(label));
        self.job_started_at = Some(Instant::now());
        self.job_cancel_flag = Some(cancel);
        self.job_progress = Some(progress);
        self.quick_rx = Some(rx);
        thread::spawn(move || {
            let _progress_guard = install_thread_progress_tracker(progress_worker);
            let ev = run_quick_recover_selected(
                items,
                output_dir,
                options,
                job_lang,
                Some(cancel_worker.as_ref()),
            );
            let _ = tx.send(ev);
            repaint_ctx.request_repaint();
        });
    }

    fn cancel_running_job(&mut self) {
        if let Some(ref flag) = self.job_cancel_flag {
            flag.store(true, Ordering::Relaxed);
        }
        let t = ui_text(self.lang());
        self.running_job_label = None;
        self.job_started_at = None;
        self.job_cancel_flag = None;
        self.job_progress = None;
        self.worker_rx = None;
        self.quick_rx = None;
        self.last_outcome = Some(GuiJobOutcome {
            title: String::from(t.btn_cancel_job),
            success: false,
            headline: String::from(t.msg_job_cancelled),
            detail_log: String::new(),
            openable_folder: None,
            devices: Vec::new(),
            recovered_artifacts: Vec::new(),
        });
    }

    fn poll_worker(&mut self) {
        let finished = match &self.worker_rx {
            Some(rx) => rx.try_recv().ok(),
            None => None,
        };
        if let Some(mut outcome) = finished {
            if !outcome.devices.is_empty() {
                self.cached_devices = outcome.devices.clone();
            }
            if outcome.recovered_artifacts.is_empty()
                && self.screen == ActiveScreen::Recover
                && self.recover_sub_mode == RecoverSubMode::Forensic
            {
                if let Some(ref prev) = self.last_outcome {
                    if !prev.recovered_artifacts.is_empty() {
                        outcome.recovered_artifacts = prev.recovered_artifacts.clone();
                    }
                }
            }
            self.running_job_label = None;
            self.job_started_at = None;
            self.job_cancel_flag = None;
            self.job_progress = None;
            self.worker_rx = None;
            self.last_outcome = Some(outcome);
        }

        let quick_ev = match &self.quick_rx {
            Some(rx) => rx.try_recv().ok(),
            None => None,
        };
        if let Some(ev) = quick_ev {
            self.quick_rx = None;
            self.job_started_at = None;
            self.job_cancel_flag = None;
            self.job_progress = None;
            match ev {
                QuickWorkerEvent::DisksEnumerated(disks) => {
                    self.quick_disks = disks;
                }
                QuickWorkerEvent::ScanFinished(res) => {
                    self.running_job_label = None;
                    self.quick_has_scanned = true;
                    match res {
                        Ok(scan) => {
                            self.quick_deleted_items = scan.items;
                            self.quick_scan_note = scan.note;
                        }
                        Err(err) => {
                            self.quick_deleted_items.clear();
                            self.quick_scan_note = Some(err);
                        }
                    }
                }
                QuickWorkerEvent::RecoverFinished {
                    outcome,
                    item_results,
                } => {
                    self.running_job_label = None;
                    for (k, v) in item_results {
                        self.quick_item_results.insert(k, v);
                    }
                    self.last_outcome = Some(outcome);
                }
            }
        }
    }

    fn switch_screen(&mut self, next: ActiveScreen) {
        if self.screen != next {
            self.screen = next;
            self.settings_saved_banner = false;
            if next != ActiveScreen::Settings {
                self.last_outcome = None;
            }
        }
    }

    fn open_folder_in_os_explorer(folder: &Path) {
        #[cfg(target_os = "windows")]
        {
            let _ = Command::new("explorer").arg(folder).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("open").arg(folder).spawn();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("xdg-open").arg(folder).spawn();
        }
    }

    /// Renders a compact right-end `[ ? ]` help button with localized hover tooltip
    /// and click-to-open rich help modal.
    fn render_help_q_button(
        &mut self,
        ui: &mut egui::Ui,
        help_id: HelpId,
        min_height: f32,
    ) -> egui::Response {
        let lang = self.lang();
        let t = ui_text(lang);
        let topic = help_id.topic(lang);

        let q_width = if min_height >= 32.0 { 28.0 } else { 24.0 };
        let q_btn = egui::Button::new(
            RichText::new("?")
                .size(12.5)
                .strong()
                .color(ACCENT_BLUE_HOVER),
        )
        .min_size(egui::vec2(q_width, min_height))
        .fill(ACCENT_BLUE_LIGHT)
        .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
        .corner_radius(CornerRadius::same(6));

        let resp = ui.add(q_btn).on_hover_ui(|ui| {
            ui.set_max_width(320.0);
            ui.label(RichText::new(topic.title).strong().color(ACCENT_BLUE_HOVER));
            ui.label(RichText::new(topic.summary).size(12.5));
            ui.label(
                RichText::new(format!("💡 {}", t.help_tooltip_hint))
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
        });

        if resp.clicked() {
            self.active_help = Some(help_id);
        }
        resp
    }

    /// Renders `[ Action Button ][ ? ]` flatly inside an existing horizontal layout
    /// so it never creates nested horizontal strips that shift vertically.
    fn button_with_help(&mut self, ui: &mut egui::Ui, label: &str, help_id: HelpId) -> bool {
        let prev_spacing = ui.spacing().item_spacing.x;
        ui.spacing_mut().item_spacing.x = 4.0;
        let main_clicked = ui
            .add(
                egui::Button::new(RichText::new(label).size(13.2).color(TEXT_PRIMARY))
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(0.0, 32.0))
                    .corner_radius(CornerRadius::same(7)),
            )
            .clicked();
        ui.spacing_mut().item_spacing.x = prev_spacing;
        let _ = self.render_help_q_button(ui, help_id, 32.0);
        main_clicked
    }

    /// Renders a single exact-height (`FORM_ROW_HEIGHT`) horizontal form row so that
    /// the left label, text input, and right-side buttons share identical top/bottom edges.
    fn render_form_row(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), FORM_ROW_HEIGHT),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                add_contents(ui);
            },
        );
        ui.add_space(8.0);
    }

    /// Renders a uniform-height left label inside `render_form_row`.
    fn render_form_label(ui: &mut egui::Ui, text: &str, strong: bool) {
        ui.allocate_ui_with_layout(
            egui::vec2(FORM_LABEL_WIDTH, FORM_ROW_HEIGHT),
            Layout::left_to_right(Align::Center),
            |ui| {
                let rt = if strong {
                    RichText::new(text).size(13.8).strong().color(TEXT_PRIMARY)
                } else {
                    RichText::new(text).size(13.8).color(TEXT_PRIMARY)
                };
                ui.label(rt);
            },
        );
    }

    /// Renders a uniform-height single-line text input matching adjacent form buttons.
    fn render_form_text_input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
        ui.add_sized(
            egui::vec2(width, FORM_ROW_HEIGHT),
            egui::TextEdit::singleline(value)
                .hint_text(hint)
                .vertical_align(Align::Center)
                .margin(Margin::symmetric(12, 8)),
        );
    }

    /// Renders a uniform-height, non-truncating form browse/action button paired flatly with `[ ? ]`.
    fn form_button_with_help(&mut self, ui: &mut egui::Ui, label: &str, help_id: HelpId) -> bool {
        let prev_spacing = ui.spacing().item_spacing.x;
        ui.spacing_mut().item_spacing.x = 4.0;
        let main_clicked = ui
            .add(
                egui::Button::new(RichText::new(label).size(13.5).color(TEXT_PRIMARY))
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(FORM_BTN_MIN_WIDTH, FORM_ROW_HEIGHT))
                    .corner_radius(CornerRadius::same(7)),
            )
            .clicked();
        ui.spacing_mut().item_spacing.x = prev_spacing;
        let _ = self.render_help_q_button(ui, help_id, FORM_ROW_HEIGHT);
        main_clicked
    }

    /// Renders `[ Navigation Tab ][ ? ]` flatly in the top navigation bar
    /// without nested horizontal layouts so the top bar keeps a crisp single-row height.
    fn nav_button_with_help(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        selected: bool,
        help_id: HelpId,
    ) -> bool {
        let prev_spacing = ui.spacing().item_spacing.x;
        ui.spacing_mut().item_spacing.x = 3.0;
        let btn = egui::Button::new(RichText::new(label).size(13.0).strong().color(if selected {
            Color32::WHITE
        } else {
            TEXT_PRIMARY
        }))
        .wrap_mode(egui::TextWrapMode::Extend)
        .min_size(egui::vec2(0.0, 32.0))
        .fill(if selected {
            ACCENT_BLUE
        } else {
            Color32::WHITE
        })
        .stroke(if selected {
            Stroke::NONE
        } else {
            Stroke::new(1.0_f32, BORDER_SUBTLE)
        })
        .corner_radius(CornerRadius::same(7));

        let nav_clicked = ui.add(btn).clicked();
        ui.spacing_mut().item_spacing.x = prev_spacing;
        let _ = self.render_help_q_button(ui, help_id, 32.0);
        ui.add_space(3.0);
        nav_clicked
    }

    /// Renders `[ Filter Tab ][ ? ]` flatly in the recovered files filter bar.
    fn filter_button_with_help(
        &mut self,
        ui: &mut egui::Ui,
        target_filter: ArtifactFilter,
        label: &str,
        help_id: HelpId,
    ) {
        let selected = self.artifact_filter == target_filter;
        let prev_spacing = ui.spacing().item_spacing.x;
        ui.spacing_mut().item_spacing.x = 3.0;
        let btn = egui::Button::new(RichText::new(label).size(12.6).strong().color(if selected {
            Color32::WHITE
        } else {
            TEXT_PRIMARY
        }))
        .min_size(egui::vec2(0.0, 30.0))
        .fill(if selected {
            ACCENT_BLUE
        } else {
            Color32::WHITE
        })
        .stroke(Stroke::new(
            1.0_f32,
            if selected { ACCENT_BLUE } else { BORDER_SUBTLE },
        ))
        .corner_radius(CornerRadius::same(6));

        if ui.add(btn).clicked() {
            self.artifact_filter = target_filter;
        }
        ui.spacing_mut().item_spacing.x = prev_spacing;
        let _ = self.render_help_q_button(ui, help_id, 30.0);
        ui.add_space(3.0);
    }

    /// Renders `[ ▶ Primary Execute Button ][ ? ]` where `[ ? ]` remains clickable
    /// even while the execute button is awaiting required fields.
    fn primary_action_with_help(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        enabled: bool,
        help_id: HelpId,
    ) -> bool {
        let t = ui_text(self.lang());
        let busy = self.worker_rx.is_some();
        let can_click = enabled && !busy;
        let mut clicked = false;

        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), ACTION_BTN_SIZE.y),
            Layout::left_to_right(Align::Center),
            |ui| {
                let prev_spacing = ui.spacing().item_spacing.x;
                ui.spacing_mut().item_spacing.x = 4.0;
                let btn = egui::Button::new(
                    RichText::new(if busy { t.btn_running_busy } else { label })
                        .size(15.0)
                        .strong()
                        .color(Color32::WHITE),
                )
                .wrap_mode(egui::TextWrapMode::Extend)
                .min_size(ACTION_BTN_SIZE)
                .fill(if can_click {
                    ACCENT_BLUE
                } else {
                    Color32::from_rgb(148, 163, 184)
                })
                .corner_radius(CornerRadius::same(8));

                if ui.add_enabled(can_click, btn).clicked() {
                    clicked = true;
                }
                ui.spacing_mut().item_spacing.x = prev_spacing;

                let q_btn = egui::Button::new(
                    RichText::new("?")
                        .size(15.0)
                        .strong()
                        .color(ACCENT_BLUE_HOVER),
                )
                .min_size(ACTION_HELP_SIZE)
                .fill(ACCENT_BLUE_LIGHT)
                .stroke(Stroke::new(1.5_f32, ACCENT_BLUE))
                .corner_radius(CornerRadius::same(8));

                let topic = help_id.topic(self.lang());
                let q_resp = ui.add(q_btn).on_hover_ui(|ui| {
                    ui.set_max_width(320.0);
                    ui.label(RichText::new(topic.title).strong().color(ACCENT_BLUE_HOVER));
                    ui.label(RichText::new(topic.summary).size(12.5));
                    ui.label(
                        RichText::new(format!("💡 {}", t.help_tooltip_hint))
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                });
                if q_resp.clicked() {
                    self.active_help = Some(help_id);
                }
            },
        );

        clicked
    }

    /// Renders the popup `?` Help Modal Window when any right-end `?` button is clicked.
    /// Deliberately omits the title-bar `X` button so it closes exclusively via `[닫기 / Close / 閉じる]`.
    fn render_help_modal(&mut self, ctx: &egui::Context) {
        let Some(help_id) = self.active_help else {
            return;
        };

        let lang = self.lang();
        let t = ui_text(lang);
        let topic = help_id.topic(lang);
        let mut close_clicked = false;

        const HELP_MODAL_WIDTH: f32 = 580.0;
        let max_modal_h = (ctx.screen_rect().height() - 60.0).max(320.0);
        egui::Window::new(format!("❓ {} — {}", t.help_modal_header, topic.title))
            .id(Id::new("contextual_help_modal_window"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .min_width(HELP_MODAL_WIDTH)
            .max_width(HELP_MODAL_WIDTH)
            .max_height(max_modal_h)
            .show(ctx, |ui| {
                let inner_w = ui.available_width();
                Frame::NONE
                    .fill(ACCENT_BLUE_LIGHT)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(14))
                    .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                    .show(ui, |ui| {
                        ui.set_width((inner_w - 28.0).max(200.0));
                        ui.label(
                            RichText::new(topic.summary)
                                .size(13.8)
                                .strong()
                                .color(ACCENT_BLUE_HOVER),
                        );
                    });

                ui.add_space(12.0);
                ui.label(
                    RichText::new(format!("• {}", t.help_section_what))
                        .size(13.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(topic.what_it_does)
                        .size(13.0)
                        .color(TEXT_PRIMARY),
                );

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("• {}", t.help_section_safety))
                        .size(13.5)
                        .strong()
                        .color(BADGE_GREEN_FG),
                );
                ui.label(
                    RichText::new(topic.safety_note)
                        .size(13.0)
                        .color(TEXT_PRIMARY),
                );

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("• {}", t.help_section_output))
                        .size(13.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(topic.output_or_effect)
                        .size(13.0)
                        .color(TEXT_MUTED),
                );

                ui.add_space(14.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(inner_w, 36.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        let close_btn = egui::Button::new(
                            RichText::new(t.help_btn_close)
                                .size(13.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(104.0, 34.0))
                        .fill(ACCENT_BLUE)
                        .corner_radius(CornerRadius::same(7));

                        if ui.add(close_btn).clicked() {
                            close_clicked = true;
                        }
                    },
                );
            });

        if close_clicked {
            self.active_help = None;
        }
    }

    fn render_top_bar(&mut self, ctx: &egui::Context) {
        let t = ui_text(self.lang());
        egui::TopBottomPanel::top("top_nav_bar")
            .frame(
                Frame::NONE
                    .fill(Color32::WHITE)
                    .inner_margin(Margin::symmetric(18, 10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.spacing_mut().button_padding = egui::vec2(10.5, 6.0);
                ui.horizontal(|ui| {
                    let brand_clicked = ui
                        .add(
                            egui::Button::new(
                                RichText::new("Forensic Recovery")
                                    .size(15.5)
                                    .strong()
                                    .color(ACCENT_BLUE),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE),
                        )
                        .clicked();
                    if brand_clicked {
                        self.switch_screen(ActiveScreen::Home);
                    }

                    ui.label(RichText::new("|").size(15.0).color(BORDER_SUBTLE));

                    // Home button (intentionally without a `[?]` button)
                    let home_selected = self.screen == ActiveScreen::Home;
                    let home_btn =
                        egui::Button::new(RichText::new(t.nav_home).size(13.0).strong().color(
                            if home_selected {
                                Color32::WHITE
                            } else {
                                TEXT_PRIMARY
                            },
                        ))
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(48.0, 32.0))
                        .fill(if home_selected {
                            ACCENT_BLUE
                        } else {
                            Color32::WHITE
                        })
                        .stroke(if home_selected {
                            Stroke::NONE
                        } else {
                            Stroke::new(1.0_f32, BORDER_SUBTLE)
                        })
                        .corner_radius(CornerRadius::same(7));

                    if ui.add(home_btn).clicked() {
                        self.switch_screen(ActiveScreen::Home);
                    }
                    ui.add_space(2.0);

                    let nav_items = [
                        (ActiveScreen::Recover, t.nav_recover, HelpId::NavRecover),
                        (ActiveScreen::Acquire, t.nav_acquire, HelpId::NavAcquire),
                        (ActiveScreen::Scan, t.nav_scan, HelpId::NavScan),
                        (ActiveScreen::Clone, t.nav_clone, HelpId::NavClone),
                        (ActiveScreen::Devices, t.nav_devices, HelpId::NavDevices),
                        (
                            ActiveScreen::VerifyAudit,
                            t.nav_verify,
                            HelpId::NavVerifyAudit,
                        ),
                    ];

                    for (target, label, help_id) in nav_items {
                        let selected = self.screen == target;
                        if self.nav_button_with_help(ui, label, selected, help_id) {
                            self.switch_screen(target);
                            if target == ActiveScreen::Devices && self.cached_devices.is_empty() {
                                self.spawn_job(ctx, t.progress_devices, GuiJobRequest::ListDevices);
                            } else if target == ActiveScreen::Recover && self.quick_disks.is_empty()
                            {
                                self.spawn_quick_list_disks(ctx);
                            }
                        }
                    }

                    // Settings button (without `[?]` help button)
                    let settings_selected = self.screen == ActiveScreen::Settings;
                    let settings_btn =
                        egui::Button::new(RichText::new(t.nav_settings).size(13.0).strong().color(
                            if settings_selected {
                                Color32::WHITE
                            } else {
                                TEXT_PRIMARY
                            },
                        ))
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(0.0, 32.0))
                        .fill(if settings_selected {
                            ACCENT_BLUE
                        } else {
                            Color32::WHITE
                        })
                        .stroke(if settings_selected {
                            Stroke::NONE
                        } else {
                            Stroke::new(1.0_f32, BORDER_SUBTLE)
                        })
                        .corner_radius(CornerRadius::same(7));

                    if ui.add(settings_btn).clicked() {
                        self.switch_screen(ActiveScreen::Settings);
                    }

                    // Only render the right-aligned Read-Only badge when sufficient space remains
                    // so it can never overlap or block clicks on the Settings button.
                    let compact_badge = match self.lang() {
                        UiLanguage::Korean => "Read-Only 보호",
                        UiLanguage::English => "Read-Only",
                        UiLanguage::Japanese => "Read-Only保護",
                    };
                    if ui.available_width() >= 120.0 {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            Frame::NONE
                                .fill(BADGE_GREEN_BG)
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(compact_badge)
                                            .size(11.8)
                                            .strong()
                                            .color(BADGE_GREEN_FG),
                                    )
                                    .on_hover_text(t.badge_readonly_guard);
                                });
                        });
                    }
                });
            });
    }

    fn render_bottom_legal_bar(&self, ctx: &egui::Context) {
        let t = ui_text(self.lang());
        let legal_text = t.legal_translation_note.unwrap_or(LEGAL_DISCLAIMER);
        egui::TopBottomPanel::bottom("bottom_legal_footer")
            .frame(
                Frame::NONE
                    .fill(Color32::WHITE)
                    .inner_margin(Margin::symmetric(18, 8))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "v{TOOL_VERSION}+{GIT_COMMIT_HASH} (SHA256: {}…) [{}]",
                            self.binary_sha_short,
                            self.lang().native_name()
                        ))
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                    );
                    ui.label(RichText::new(" | ").size(11.5).color(BORDER_SUBTLE));
                    ui.label(RichText::new(legal_text).size(11.5).color(TEXT_MUTED));
                });
            });
    }

    /// Clean card-based Home Launcher with 6 big clickable task cards,
    /// each equipped with a dedicated right-end `[ ? ]` help button.
    fn render_home_launcher(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        ui.add_space(8.0);
        ui.label(
            RichText::new(t.home_heading)
                .size(22.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new(t.home_subheading)
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        let cards: [(ActiveScreen, &str, &str, &str, HelpId); 6] = [
            (
                ActiveScreen::Recover,
                t.card_recover_title,
                t.card_recover_badge,
                t.card_recover_desc,
                HelpId::NavRecover,
            ),
            (
                ActiveScreen::Acquire,
                t.card_acquire_title,
                t.card_acquire_badge,
                t.card_acquire_desc,
                HelpId::NavAcquire,
            ),
            (
                ActiveScreen::Scan,
                t.card_scan_title,
                t.card_scan_badge,
                t.card_scan_desc,
                HelpId::NavScan,
            ),
            (
                ActiveScreen::Clone,
                t.card_clone_title,
                t.card_clone_badge,
                t.card_clone_desc,
                HelpId::NavClone,
            ),
            (
                ActiveScreen::Devices,
                t.card_devices_title,
                t.card_devices_badge,
                t.card_devices_desc,
                HelpId::NavDevices,
            ),
            (
                ActiveScreen::VerifyAudit,
                t.card_verify_title,
                t.card_verify_badge,
                t.card_verify_desc,
                HelpId::NavVerifyAudit,
            ),
        ];

        let avail_w = ui.available_width();
        let cols = if avail_w >= 860.0 { 3 } else { 2 };
        let spacing = 16.0;
        let card_w = ((avail_w - spacing * ((cols - 1) as f32)) / (cols as f32)).max(250.0);
        let card_h = 194.0;

        egui::Grid::new("launcher_home_cards")
            .spacing([spacing, spacing])
            .show(ui, |ui| {
                for (idx, (target, title, badge, desc, help_id)) in cards.iter().enumerate() {
                    // Allocate card click area FIRST so the inner right-end `[ ? ]` button
                    // registered afterward receives higher pointer hit-test priority in egui.
                    let (card_rect, card_resp) =
                        ui.allocate_exact_size(egui::vec2(card_w, card_h), Sense::click());
                    let card_hovered = card_resp.hovered();
                    if card_hovered {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }

                    let mut child_ui = ui.new_child(
                        UiBuilder::new()
                            .max_rect(card_rect)
                            .layout(Layout::top_down(Align::Min)),
                    );

                    let mut help_clicked_or_hovered = false;
                    Frame::NONE
                        .fill(if card_hovered {
                            ACCENT_BLUE_LIGHT
                        } else {
                            BG_CARD
                        })
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::same(20))
                        .stroke(Stroke::new(
                            if card_hovered { 2.0_f32 } else { 1.0_f32 },
                            if card_hovered {
                                ACCENT_BLUE
                            } else {
                                BORDER_SUBTLE
                            },
                        ))
                        .show(&mut child_ui, |ui| {
                            ui.set_min_size(egui::vec2(card_w - 40.0, card_h - 40.0));
                            ui.set_max_size(egui::vec2(card_w - 40.0, card_h - 40.0));
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    Frame::NONE
                                        .fill(Color32::from_rgb(226, 232, 240))
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(8, 3))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(*badge)
                                                    .size(11.5)
                                                    .strong()
                                                    .color(ACCENT_BLUE),
                                            );
                                        });

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let q_resp = self.render_help_q_button(ui, *help_id, 24.0);
                                        if q_resp.clicked() || q_resp.hovered() {
                                            help_clicked_or_hovered = true;
                                        }
                                    });
                                });

                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(*title)
                                        .size(16.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.add_space(4.0);
                                ui.label(RichText::new(*desc).size(12.6).color(TEXT_MUTED));
                            });
                        });

                    if card_resp.clicked() && !help_clicked_or_hovered {
                        self.switch_screen(*target);
                        if *target == ActiveScreen::Devices {
                            self.spawn_job(ctx, t.progress_devices, GuiJobRequest::ListDevices);
                        } else if *target == ActiveScreen::Recover && self.quick_disks.is_empty() {
                            self.spawn_quick_list_disks(ctx);
                        }
                    }

                    if (idx + 1).is_multiple_of(cols) {
                        ui.end_row();
                    }
                }
            });
    }

    fn render_case_meta_collapsible(&mut self, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        ui.add_space(2.0);
        ui.collapsing(t.case_meta_header, |ui| {
            ui.add_space(4.0);
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 34.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(t.label_case_id);
                    ui.add_sized(
                        egui::vec2(190.0, 34.0),
                        egui::TextEdit::singleline(&mut self.case_id)
                            .vertical_align(Align::Center)
                            .margin(Margin::symmetric(10, 7)),
                    );
                    ui.add_space(14.0);
                    ui.label(t.label_operator);
                    ui.add_sized(
                        egui::vec2(170.0, 34.0),
                        egui::TextEdit::singleline(&mut self.operator)
                            .vertical_align(Align::Center)
                            .margin(Margin::symmetric(10, 7)),
                    );
                },
            );
            ui.add_space(2.0);
        });
    }

    fn render_recover_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());

        // Sub-menu bar splitting File Recovery into Standard (Quick) Mode and Forensic Mode
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 8))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), FORM_ROW_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let modes = [
                            (RecoverSubMode::Standard, t.recover_mode_standard),
                            (RecoverSubMode::Forensic, t.recover_mode_forensic),
                        ];
                        for (mode, label) in modes {
                            let active = self.recover_sub_mode == mode;
                            let btn = egui::Button::new(
                                RichText::new(label).size(13.8).strong().color(if active {
                                    Color32::WHITE
                                } else {
                                    TEXT_PRIMARY
                                }),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(170.0, FORM_ROW_HEIGHT))
                            .fill(if active { ACCENT_BLUE } else { Color32::WHITE })
                            .stroke(Stroke::new(
                                1.2_f32,
                                if active { ACCENT_BLUE } else { BORDER_SUBTLE },
                            ))
                            .corner_radius(CornerRadius::same(7));

                            if ui.add(btn).clicked() {
                                self.recover_sub_mode = mode;
                                self.last_outcome = None;
                                if mode == RecoverSubMode::Standard && self.quick_disks.is_empty() {
                                    self.spawn_quick_list_disks(ctx);
                                }
                            }
                            ui.add_space(6.0);
                        }
                    },
                );
            });

        ui.add_space(8.0);

        match self.recover_sub_mode {
            RecoverSubMode::Standard => self.render_quick_recover_mode(ctx, ui),
            RecoverSubMode::Forensic => self.render_forensic_recover_mode(ctx, ui),
        }
    }

    fn render_quick_recover_mode(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        let busy = self.worker_rx.is_some() || self.quick_rx.is_some();

        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(22, 18))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.quick_title).size(18.0).strong());
                let std_warn = match self.lang() {
                    UiLanguage::Korean => "⚠ 개인용 간편 복구 모드입니다. 법정 제출용 정식 증거 수집은 [디스크 이미징 → 포렌식 복구 모드]를 사용하세요.",
                    UiLanguage::English => "⚠ Personal quick recovery mode. For court-admissible evidence collection, use [Disk Imaging -> Forensic Recovery Mode].",
                    UiLanguage::Japanese => "⚠ 個人向け簡易復元モードです。法廷提出用の正式な証拠保全には［イメージ作成 → フォレンジック復元モード］を使用してください。",
                };
                ui.label(RichText::new(std_warn).size(11.8).color(BADGE_AMBER_FG));
                ui.label(RichText::new(t.quick_desc).size(13.0).color(TEXT_MUTED));
                ui.add_space(8.0);

                // Step 1: Clickable disks / drives + Refresh + Image File picker
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), FORM_ROW_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.label(
                            RichText::new(t.quick_pick_disk_header)
                                .size(14.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(10.0);
                        let refresh_btn = egui::Button::new(
                            RichText::new(t.quick_btn_refresh_disks)
                                .size(13.0)
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(120.0, 30.0))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add_enabled(!busy, refresh_btn).clicked() {
                            self.spawn_quick_list_disks(ctx);
                        }

                        ui.add_space(4.0);
                        let img_btn = egui::Button::new(
                            RichText::new(t.quick_btn_pick_image)
                                .size(13.0)
                                .color(ACCENT_BLUE_HOVER),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(150.0, 30.0))
                        .fill(ACCENT_BLUE_LIGHT)
                        .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add_enabled(!busy, img_btn).clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_file() {
                                // Full-image selective recovery always scans active + deleted files for beginners
                                self.quick_include_active = true;
                                self.quick_entry_filter = QuickEntryFilter::All;
                                self.spawn_quick_scan(
                                    ctx,
                                    t.quick_progress_scan,
                                    QuickSourceKind::ImageFile { path: p },
                                    true,
                                );
                            }
                        }

                        ui.add_space(8.0);
                        ui.checkbox(&mut self.quick_include_active, t.quick_chk_include_active);
                    },
                );
                ui.add_space(8.0);

                // Clickable disk buttons wrapped cleanly
                let disks_snapshot = self.quick_disks.clone();
                let mut clicked_source: Option<QuickSourceKind> = None;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                    for disk in &disks_snapshot {
                        let is_selected = self
                            .quick_selected_disk_id
                            .as_deref()
                            .is_some_and(|sel| sel == disk.id);
                        let label = format!("{}\n{}", disk.display_name, disk.detail);
                        let disk_btn =
                            egui::Button::new(RichText::new(label).size(12.8).strong().color(
                                if is_selected {
                                    Color32::WHITE
                                } else {
                                    TEXT_PRIMARY
                                },
                            ))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(170.0, 44.0))
                            .fill(if is_selected {
                                ACCENT_BLUE
                            } else {
                                Color32::WHITE
                            })
                            .stroke(Stroke::new(
                                if is_selected { 1.5_f32 } else { 1.0_f32 },
                                if is_selected {
                                    ACCENT_BLUE
                                } else {
                                    BORDER_SUBTLE
                                },
                            ))
                            .corner_radius(CornerRadius::same(8));

                        if ui.add_enabled(!busy, disk_btn).clicked() {
                            clicked_source = Some(disk.source.clone());
                        }
                    }
                });
                if let Some(src) = clicked_source {
                    let include_active = self.quick_include_active;
                    self.spawn_quick_scan(ctx, t.quick_progress_scan, src, include_active);
                }

                if let Some(ref note) = self.quick_scan_note {
                    ui.add_space(6.0);
                    ui.label(RichText::new(note).size(12.2).color(TEXT_MUTED));
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                // Step 2: File list table with checkboxes + color-coded hash/failure badges
                let selected_count = self
                    .quick_deleted_items
                    .iter()
                    .filter(|i| i.selected)
                    .count();
                let total_count = self.quick_deleted_items.len();

                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), FORM_ROW_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} ({selected_count}/{total_count})",
                                t.quick_list_header
                            ))
                            .size(14.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.add_space(8.0);
                        ui.add_sized(
                            egui::vec2(205.0, 32.0),
                            egui::TextEdit::singleline(&mut self.quick_search)
                                .hint_text(t.search_hint)
                                .vertical_align(Align::Center)
                                .margin(Margin::symmetric(10, 6)),
                        );
                        ui.add_space(6.0);

                        let filter_tabs = [
                            (QuickEntryFilter::All, t.quick_filter_all),
                            (QuickEntryFilter::DeletedOnly, t.quick_filter_deleted),
                            (QuickEntryFilter::ActiveOnly, t.quick_filter_active),
                        ];
                        for (flt, flt_lbl) in filter_tabs {
                            let active = self.quick_entry_filter == flt;
                            let fbtn = egui::Button::new(
                                RichText::new(flt_lbl).size(12.5).strong().color(if active {
                                    Color32::WHITE
                                } else {
                                    TEXT_PRIMARY
                                }),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(56.0, 28.0))
                            .fill(if active { ACCENT_BLUE } else { Color32::WHITE })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if active { ACCENT_BLUE } else { BORDER_SUBTLE },
                            ))
                            .corner_radius(CornerRadius::same(6));
                            if ui.add(fbtn).clicked() {
                                self.quick_entry_filter = flt;
                            }
                        }

                        ui.add_space(6.0);
                        let sel_all = egui::Button::new(
                            RichText::new(t.quick_btn_select_all)
                                .size(12.8)
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(78.0, 28.0))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add_enabled(total_count > 0, sel_all).clicked() {
                            let q_sel = self.quick_search.trim().to_lowercase();
                            let active_flt = self.quick_entry_filter;
                            for item in &mut self.quick_deleted_items {
                                let pass_flt = match active_flt {
                                    QuickEntryFilter::All => true,
                                    QuickEntryFilter::DeletedOnly => item.is_deleted,
                                    QuickEntryFilter::ActiveOnly => !item.is_deleted,
                                };
                                let pass_q = q_sel.is_empty()
                                    || item.file_name.to_lowercase().contains(&q_sel)
                                    || item.original_path.to_lowercase().contains(&q_sel);
                                if pass_flt && pass_q {
                                    item.selected = true;
                                }
                            }
                        }

                        let desel_all = egui::Button::new(
                            RichText::new(t.quick_btn_deselect_all)
                                .size(12.8)
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(78.0, 28.0))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add_enabled(selected_count > 0, desel_all).clicked() {
                            for item in &mut self.quick_deleted_items {
                                item.selected = false;
                            }
                        }
                    },
                );
                ui.add_space(8.0);

                if !self.quick_has_scanned {
                    ui.label(RichText::new(t.quick_empty_hint).color(TEXT_MUTED));
                } else if self.quick_deleted_items.is_empty() {
                    ui.label(RichText::new(t.quick_no_deleted).color(TEXT_MUTED));
                    ui.add_space(6.0);
                    let jump_btn = egui::Button::new(
                        RichText::new(t.quick_btn_jump_forensic_carve)
                            .size(13.2)
                            .strong()
                            .color(ACCENT_BLUE_HOVER),
                    )
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(320.0, 34.0))
                    .fill(ACCENT_BLUE_LIGHT)
                    .stroke(Stroke::new(1.2_f32, ACCENT_BLUE))
                    .corner_radius(CornerRadius::same(7));
                    if ui.add(jump_btn).clicked() {
                        if let Some(ref src) = self.quick_selected_source {
                            self.recover_input = match src {
                                QuickSourceKind::ImageFile { path } => path.display().to_string(),
                                QuickSourceKind::PhysicalDisk { device_path } => {
                                    device_path.clone()
                                }
                                QuickSourceKind::LogicalDrive { volume_path, .. } => {
                                    volume_path.clone()
                                }
                            };
                        }
                        self.recover_carve = true;
                        self.recover_carve_full_disk = true;
                        self.recover_sub_mode = RecoverSubMode::Forensic;
                    }
                } else {
                    let q = self.quick_search.trim().to_lowercase();
                    let active_flt = self.quick_entry_filter;
                    let col_chk_w = 34.0;
                    let col_verify_w = 142.0;
                    let col_survival_w = 96.0;
                    let col_preview_w = 88.0;
                    let col_name_w = 210.0;
                    let col_size_w = 82.0;
                    let col_time_w = 154.0;
                    let col_path_w = (ui.available_width()
                        - (col_chk_w
                            + col_verify_w
                            + col_survival_w
                            + col_preview_w
                            + col_name_w
                            + col_size_w
                            + col_time_w
                            + 112.0))
                        .max(165.0);

                    // Fixed-width header bar (always visible above scroll area)
                    Frame::NONE
                        .fill(Color32::from_rgb(241, 245, 249))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), 22.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    ui.add_sized(
                                        egui::vec2(col_chk_w, 20.0),
                                        egui::Label::new(
                                            RichText::new("✓").strong().color(TEXT_PRIMARY),
                                        ),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_verify_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.quick_col_verify)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_survival_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.quick_col_survival)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_preview_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.quick_btn_preview)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_name_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.col_art_name)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_size_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.col_art_size)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_time_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.quick_col_time)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        egui::vec2(col_path_w, 20.0),
                                        egui::Label::new(
                                            RichText::new(t.col_art_path)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                },
                            );
                        });

                    ui.add_space(4.0);
                    let extra_err = if self.quick_outdir_error.is_some() {
                        44.0
                    } else {
                        0.0
                    };
                    let extra_raw_log = if self.last_outcome.is_some() && self.show_raw_log {
                        152.0
                    } else {
                        0.0
                    };
                    let reserved_bottom = if self.running_job_label.is_some() {
                        294.0 + extra_err
                    } else if self.last_outcome.is_some() {
                        286.0 + extra_raw_log + extra_err
                    } else {
                        186.0 + extra_err
                    };
                    let list_height = (ui.available_height() - reserved_bottom).max(56.0);
                    let cur_lang = self.lang();
                    let results_map = &self.quick_item_results;
                    let mut preview_candidate: Option<QuickDeletedItem> = None;

                    egui::ScrollArea::vertical()
                        .id_salt("quick_deleted_files_scroll")
                        .min_scrolled_height(list_height)
                        .max_height(list_height)
                        .show(ui, |ui| {
                            let mut visible_idx = 0usize;
                            for item in &mut self.quick_deleted_items {
                                let pass_flt = match active_flt {
                                    QuickEntryFilter::All => true,
                                    QuickEntryFilter::DeletedOnly => item.is_deleted,
                                    QuickEntryFilter::ActiveOnly => !item.is_deleted,
                                };
                                if !pass_flt {
                                    continue;
                                }
                                if !q.is_empty()
                                    && !item.file_name.to_lowercase().contains(&q)
                                    && !item.original_path.to_lowercase().contains(&q)
                                {
                                    continue;
                                }

                                let verify_res = results_map.get(&item.item_key);
                                let row_bg = match verify_res.map(|r| &r.status) {
                                    Some(QuickVerifyStatus::Failed { .. }) => {
                                        Color32::from_rgb(254, 242, 242)
                                    }
                                    Some(QuickVerifyStatus::HashMismatchOrDegraded { .. }) => {
                                        Color32::from_rgb(255, 251, 235)
                                    }
                                    Some(QuickVerifyStatus::HashMatched) => {
                                        Color32::from_rgb(240, 253, 244)
                                    }
                                    None => {
                                        if visible_idx.is_multiple_of(2) {
                                            Color32::WHITE
                                        } else {
                                            Color32::from_rgb(248, 250, 252)
                                        }
                                    }
                                };
                                visible_idx += 1;

                                let time_display = if item.deleted_or_modified_time.is_empty() {
                                    String::from("-")
                                } else {
                                    item.deleted_or_modified_time
                                        .replace('T', " ")
                                        .trim_end_matches('Z')
                                        .to_string()
                                };

                                let (badge_text, badge_bg, badge_fg, badge_tooltip) =
                                    match verify_res {
                                        Some(res) => match &res.status {
                                            QuickVerifyStatus::HashMatched => (
                                                t.quick_badge_hash_ok,
                                                BADGE_GREEN_BG,
                                                BADGE_GREEN_FG,
                                                match cur_lang {
                                                    UiLanguage::Korean => format!(
                                                        "SHA-256 일치 ({} bytes)\n원본: {}\n복구: {}",
                                                        res.recovered_bytes,
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                    UiLanguage::English => format!(
                                                        "SHA-256 Match ({} bytes)\nSource: {}\nRestored: {}",
                                                        res.recovered_bytes,
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                    UiLanguage::Japanese => format!(
                                                        "SHA-256 一致 ({} bytes)\n元データ: {}\n復元後: {}",
                                                        res.recovered_bytes,
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                },
                                            ),
                                            QuickVerifyStatus::HashMismatchOrDegraded {
                                                reason,
                                            } => (
                                                t.quick_badge_hash_diff,
                                                BADGE_AMBER_BG,
                                                BADGE_AMBER_FG,
                                                match cur_lang {
                                                    UiLanguage::Korean => format!(
                                                        "{reason}\n원본 SHA-256: {}\n복구 SHA-256: {}",
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                    UiLanguage::English => format!(
                                                        "{reason}\nSource SHA-256: {}\nRestored SHA-256: {}",
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                    UiLanguage::Japanese => format!(
                                                        "{reason}\n元 SHA-256: {}\n復元 SHA-256: {}",
                                                        res.source_sha256.as_deref().unwrap_or("-"),
                                                        res.recovered_sha256.as_deref().unwrap_or("-")
                                                    ),
                                                },
                                            ),
                                            QuickVerifyStatus::Failed { reason } => (
                                                t.quick_badge_failed,
                                                BADGE_RED_BG,
                                                BADGE_RED_FG,
                                                reason.clone(),
                                            ),
                                        },
                                        None => {
                                            if item.is_deleted {
                                                (
                                                    t.quick_badge_deleted,
                                                    BADGE_SLATE_BG,
                                                    BADGE_SLATE_FG,
                                                    item.source_label.clone(),
                                                )
                                            } else {
                                                (
                                                    t.quick_badge_active,
                                                    ACCENT_BLUE_LIGHT,
                                                    ACCENT_BLUE_HOVER,
                                                    item.source_label.clone(),
                                                )
                                            }
                                        }
                                    };

                                let (surv_txt, surv_bg, surv_fg) = match item.survival_hint {
                                    QuickSurvivalHint::High => {
                                        (t.quick_survival_high, BADGE_GREEN_BG, BADGE_GREEN_FG)
                                    }
                                    QuickSurvivalHint::SuspectOverwrite => {
                                        (t.quick_survival_suspect, BADGE_AMBER_BG, BADGE_AMBER_FG)
                                    }
                                    QuickSurvivalHint::ZeroedOrLost => {
                                        (t.quick_survival_lost, BADGE_RED_BG, BADGE_RED_FG)
                                    }
                                };

                                Frame::NONE
                                    .fill(row_bg)
                                    .inner_margin(Margin::symmetric(12, 6))
                                    .show(ui, |ui| {
                                        ui.allocate_ui_with_layout(
                                            egui::vec2(ui.available_width(), 28.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = 10.0;
                                                ui.allocate_ui_with_layout(
                                                    egui::vec2(col_chk_w, 26.0),
                                                    Layout::centered_and_justified(
                                                        egui::Direction::LeftToRight,
                                                    ),
                                                    |ui| {
                                                        ui.checkbox(&mut item.selected, "");
                                                    },
                                                );

                                                ui.allocate_ui_with_layout(
                                                    egui::vec2(col_verify_w, 26.0),
                                                    Layout::left_to_right(Align::Center),
                                                    |ui| {
                                                        let badge_resp = Frame::NONE
                                                            .fill(badge_bg)
                                                            .corner_radius(CornerRadius::same(6))
                                                            .inner_margin(Margin::symmetric(9, 3))
                                                            .show(ui, |ui| {
                                                                ui.label(
                                                                    RichText::new(badge_text)
                                                                        .size(11.6)
                                                                        .strong()
                                                                        .color(badge_fg),
                                                                );
                                                            })
                                                            .response;
                                                        badge_resp.on_hover_text(&badge_tooltip);
                                                    },
                                                );

                                                ui.allocate_ui_with_layout(
                                                    egui::vec2(col_survival_w, 26.0),
                                                    Layout::left_to_right(Align::Center),
                                                    |ui| {
                                                        Frame::NONE
                                                            .fill(surv_bg)
                                                            .corner_radius(CornerRadius::same(6))
                                                            .inner_margin(Margin::symmetric(8, 3))
                                                            .show(ui, |ui| {
                                                                ui.label(
                                                                    RichText::new(surv_txt)
                                                                        .size(11.2)
                                                                        .strong()
                                                                        .color(surv_fg),
                                                                );
                                                            });
                                                    },
                                                );

                                                let prev_pad = ui.spacing().button_padding;
                                                ui.spacing_mut().button_padding =
                                                    egui::vec2(8.0, 4.0);
                                                let pbtn = egui::Button::new(
                                                    RichText::new(t.quick_btn_preview)
                                                        .size(11.5)
                                                        .color(ACCENT_BLUE_HOVER),
                                                )
                                                .wrap_mode(egui::TextWrapMode::Extend)
                                                .min_size(egui::vec2(col_preview_w, 26.0))
                                                .fill(ACCENT_BLUE_LIGHT)
                                                .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                                                .corner_radius(CornerRadius::same(6));
                                                if ui.add_enabled(!busy, pbtn).clicked() {
                                                    preview_candidate = Some(item.clone());
                                                }
                                                ui.spacing_mut().button_padding = prev_pad;

                                                ui.add_sized(
                                                    egui::vec2(col_name_w, 22.0),
                                                    egui::Label::new(
                                                        RichText::new(&item.file_name)
                                                            .strong()
                                                            .color(TEXT_PRIMARY),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&item.file_name);

                                                ui.add_sized(
                                                    egui::vec2(col_size_w, 22.0),
                                                    egui::Label::new(
                                                        RichText::new(format_human_bytes(
                                                            item.size_bytes,
                                                        ))
                                                        .color(TEXT_PRIMARY),
                                                    )
                                                    .truncate(),
                                                );

                                                ui.add_sized(
                                                    egui::vec2(col_time_w, 22.0),
                                                    egui::Label::new(
                                                        RichText::new(&time_display)
                                                            .monospace()
                                                            .size(12.0)
                                                            .color(TEXT_PRIMARY),
                                                    )
                                                    .truncate(),
                                                );

                                                ui.add_sized(
                                                    egui::vec2(col_path_w, 22.0),
                                                    egui::Label::new(
                                                        RichText::new(&item.original_path)
                                                            .size(12.2)
                                                            .color(TEXT_MUTED),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&item.original_path);
                                            },
                                        );
                                    });
                            }
                        });

                    if let Some(ref item_to_preview) = preview_candidate {
                        self.open_item_preview_modal(ctx, item_to_preview);
                    }
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                // Step 3: Output folder & Recover Selected button (with live same-drive prevention)
                let live_conflict = self.quick_selected_source.as_ref().and_then(|src| {
                    let trimmed = self.quick_output_dir.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        check_quick_output_dir_conflict(src, Path::new(trimmed))
                    }
                });
                if live_conflict.is_some() {
                    if let Some(ref conflict) = live_conflict {
                        self.quick_outdir_error =
                            Some(format!("[{conflict}] {}", t.quick_same_drive_blocked));
                    }
                } else if !self.quick_output_dir.trim().is_empty() {
                    self.quick_outdir_error = None;
                }

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.quick_outdir_label, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.quick_output_dir,
                        t.recover_hint_outdir,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(
                        ui,
                        t.btn_browse_folder,
                        HelpId::PickRecoverOutputDir,
                    ) {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            if let Some(conflict) = self
                                .quick_selected_source
                                .as_ref()
                                .and_then(|src| check_quick_output_dir_conflict(src, &dir))
                            {
                                // Reject selecting a folder on the same source drive immediately!
                                self.quick_output_dir.clear();
                                self.quick_outdir_error =
                                    Some(format!("[{conflict}] {}", t.quick_same_drive_blocked));
                            } else {
                                self.quick_output_dir = dir.display().to_string();
                                self.quick_outdir_error = None;
                            }
                        }
                    }
                });

                if let Some(ref err_msg) = self.quick_outdir_error {
                    let err_inner_w = (ui.available_width() - 22.0).max(200.0);
                    Frame::NONE
                        .fill(BADGE_RED_BG)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 5))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(239, 68, 68)))
                        .show(ui, |ui| {
                            ui.set_width(err_inner_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("🚫 {err_msg}"))
                                        .size(12.4)
                                        .strong()
                                        .color(BADGE_RED_FG),
                                )
                                .wrap_mode(egui::TextWrapMode::Wrap),
                            );
                        });
                    ui.add_space(4.0);
                }

                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 24.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        ui.checkbox(
                            &mut self.quick_preserve_folders,
                            t.quick_chk_preserve_folders,
                        );
                        ui.checkbox(&mut self.quick_export_certificate, t.quick_chk_court_cert);
                    },
                );

                ui.add_space(4.0);
                let ready = selected_count > 0
                    && !self.quick_output_dir.trim().is_empty()
                    && live_conflict.is_none();
                let run_label = format!("{} ({selected_count})", t.quick_btn_recover_selected);
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), ACTION_BTN_SIZE.y),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let btn = egui::Button::new(
                            RichText::new(if busy { t.btn_running_busy } else { &run_label })
                                .size(15.0)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(ACTION_BTN_SIZE)
                        .fill(if ready && !busy {
                            ACCENT_BLUE
                        } else {
                            Color32::from_rgb(148, 163, 184)
                        })
                        .corner_radius(CornerRadius::same(8));

                        if ui.add_enabled(ready && !busy, btn).clicked() {
                            let items_clone = self.quick_deleted_items.clone();
                            let out_dir = PathBuf::from(self.quick_output_dir.trim());
                            let opts = QuickRecoverOptions {
                                preserve_folder_structure: self.quick_preserve_folders,
                                export_court_certificate: self.quick_export_certificate,
                                case_id: self.case_id.clone(),
                                operator: self.operator.clone(),
                            };
                            self.spawn_quick_recover(
                                ctx,
                                t.quick_progress_recover,
                                items_clone,
                                out_dir,
                                opts,
                            );
                        }
                    },
                );
            });
    }

    fn open_restore_tree_modal(&mut self, preferred_csv: Option<PathBuf>) {
        if let Some(csv) = preferred_csv {
            self.restore_csv_input = csv.display().to_string();
        } else if self.restore_csv_input.trim().is_empty() {
            let out_dir = self.recover_output_dir.trim();
            if !out_dir.is_empty() {
                let candidate = PathBuf::from(out_dir).join("artifacts.csv");
                if candidate.is_file() {
                    self.restore_csv_input = candidate.display().to_string();
                }
            }
        }
        self.restore_modal_open = true;
    }

    fn render_forensic_recover_mode(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(22, 18))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.recover_title).size(18.5).strong());
                ui.label(RichText::new(t.recover_desc).size(13.0).color(TEXT_MUTED));
                ui.add_space(10.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.recover_lbl_input, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.recover_input,
                        t.recover_hint_input,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_browse_file, HelpId::PickRecoverInput) {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.recover_input = p.display().to_string();
                            let mut auto_mf = p.as_os_str().to_os_string();
                            auto_mf.push(".mapfile.json");
                            let auto_mf_path = PathBuf::from(auto_mf);
                            if auto_mf_path.exists() && self.recover_mapfile.is_empty() {
                                self.recover_mapfile = auto_mf_path.display().to_string();
                            }
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.recover_lbl_outdir, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.recover_output_dir,
                        t.recover_hint_outdir,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(
                        ui,
                        t.btn_browse_folder,
                        HelpId::PickRecoverOutputDir,
                    ) {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            self.recover_output_dir = dir.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.recover_lbl_mapfile, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.recover_mapfile,
                        t.recover_hint_mapfile,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(
                        ui,
                        t.btn_browse_mapfile,
                        HelpId::PickRecoverMapfile,
                    ) {
                        if let Some(mf) = rfd::FileDialog::new()
                            .add_filter("Mapfile JSON", &["json"])
                            .pick_file()
                        {
                            self.recover_mapfile = mf.display().to_string();
                        }
                    }
                });

                ui.add_space(4.0);
                ui.checkbox(&mut self.recover_carve, t.recover_chk_carve);
                if self.recover_carve {
                    ui.indent("carve_scope_indent", |ui| {
                        ui.checkbox(&mut self.recover_carve_full_disk, t.recover_chk_carve_full);
                    });
                }
                ui.checkbox(&mut self.recover_export_reports, t.recover_chk_reports);

                self.render_case_meta_collapsible(ui);
                ui.add_space(6.0);

                let ready = !self.recover_input.trim().is_empty()
                    && !self.recover_output_dir.trim().is_empty();
                if self.primary_action_with_help(ui, t.btn_run_recover, ready, HelpId::RunRecover) {
                    let mf = if self.recover_mapfile.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(self.recover_mapfile.trim()))
                    };
                    self.spawn_job(
                        ctx,
                        t.progress_recover,
                        GuiJobRequest::Recover {
                            input: PathBuf::from(self.recover_input.trim()),
                            mapfile: mf,
                            output_dir: PathBuf::from(self.recover_output_dir.trim()),
                            carve: self.recover_carve,
                            carve_full_disk: self.recover_carve_full_disk,
                            export_reports: self.recover_export_reports,
                            case_id: self.case_id.clone(),
                            operator: self.operator.clone(),
                            signing_key_file: self.configured_signing_key(),
                        },
                    );
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    if self.button_with_help(ui, t.btn_restore_tree, HelpId::RestoreTree) {
                        let out_dir = self.recover_output_dir.trim();
                        let default_csv = (!out_dir.is_empty())
                            .then(|| PathBuf::from(out_dir).join("artifacts.csv"))
                            .filter(|p| p.is_file());
                        self.open_restore_tree_modal(default_csv);
                    }
                    ui.add_space(6.0);
                    let pick_csv_btn = egui::Button::new(
                        RichText::new(t.btn_restore_tree_pick_csv)
                            .size(13.2)
                            .color(TEXT_PRIMARY),
                    )
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(0.0, 32.0))
                    .corner_radius(CornerRadius::same(7));
                    if ui.add(pick_csv_btn).clicked() {
                        if let Some(csv) = rfd::FileDialog::new()
                            .add_filter("Artifacts CSV", &["csv"])
                            .pick_file()
                        {
                            self.open_restore_tree_modal(Some(csv));
                        } else {
                            self.open_restore_tree_modal(None);
                        }
                    }
                });
                ui.add_space(2.0);
                ui.label(
                    RichText::new(t.restore_tree_hint)
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
    }

    fn render_acquire_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(22, 18))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.acquire_title).size(18.5).strong());
                ui.label(RichText::new(t.acquire_desc).size(13.0).color(TEXT_MUTED));
                ui.add_space(10.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.acquire_lbl_source, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.acquire_source,
                        t.acquire_hint_source,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(
                        ui,
                        t.btn_browse_file,
                        HelpId::PickAcquireSourceFile,
                    ) {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.acquire_source = p.display().to_string();
                        }
                    }
                    if self.form_button_with_help(
                        ui,
                        t.btn_find_physical_disk,
                        HelpId::FindPhysicalDisk,
                    ) {
                        self.switch_screen(ActiveScreen::Devices);
                        self.spawn_job(ctx, t.progress_devices, GuiJobRequest::ListDevices);
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.acquire_lbl_output, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.acquire_output,
                        t.acquire_hint_output,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(
                        ui,
                        t.btn_pick_save_path,
                        HelpId::PickAcquireOutputFile,
                    ) {
                        if let Some(p) = rfd::FileDialog::new()
                            .set_file_name("evidence.dd")
                            .save_file()
                        {
                            self.acquire_output = p.display().to_string();
                        }
                    }
                });

                ui.add_space(6.0);
                ui.checkbox(&mut self.acquire_verify_after_write, t.acquire_chk_verify);
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.acquire_split_enabled, t.acquire_chk_split);
                    ui.add_enabled(
                        self.acquire_split_enabled,
                        egui::DragValue::new(&mut self.acquire_split_mb)
                            .range(1..=65_536)
                            .suffix(" MB"),
                    );
                });
                ui.checkbox(&mut self.acquire_write_blocker, t.acquire_chk_write_blocker);

                self.render_case_meta_collapsible(ui);
                ui.add_space(8.0);

                let ready = !self.acquire_source.trim().is_empty()
                    && !self.acquire_output.trim().is_empty();
                if self.primary_action_with_help(ui, t.btn_run_acquire, ready, HelpId::RunAcquire) {
                    self.spawn_job(
                        ctx,
                        t.progress_acquire,
                        GuiJobRequest::Acquire {
                            source: PathBuf::from(self.acquire_source.trim()),
                            output: PathBuf::from(self.acquire_output.trim()),
                            split_mb: if self.acquire_split_enabled {
                                Some(self.acquire_split_mb)
                            } else {
                                None
                            },
                            verify_after_write: self.acquire_verify_after_write,
                            write_blocker_used: self.acquire_write_blocker,
                            case_id: self.case_id.clone(),
                            operator: self.operator.clone(),
                            signing_key_file: self.configured_signing_key(),
                        },
                    );
                }
            });
    }

    fn render_scan_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(20))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.scan_title).size(19.0).strong());
                ui.label(RichText::new(t.scan_desc).color(TEXT_MUTED));
                ui.add_space(10.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.scan_lbl_input, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.scan_input,
                        t.recover_hint_input,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_browse_file, HelpId::PickScanInput) {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.scan_input = p.display().to_string();
                        }
                    }
                });

                ui.add_space(6.0);
                ui.checkbox(&mut self.scan_deep, t.scan_chk_deep);
                ui.add_space(8.0);

                let ready = !self.scan_input.trim().is_empty();
                if self.primary_action_with_help(ui, t.btn_run_scan, ready, HelpId::RunScan) {
                    self.spawn_job(
                        ctx,
                        t.progress_scan,
                        GuiJobRequest::Scan {
                            input: PathBuf::from(self.scan_input.trim()),
                            deep_sector_scan: self.scan_deep,
                        },
                    );
                }
            });
    }

    fn render_clone_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(22, 18))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.clone_title).size(18.5).strong());
                ui.label(RichText::new(t.clone_desc).size(13.0).color(TEXT_MUTED));
                ui.add_space(10.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.clone_lbl_source, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.clone_source,
                        t.acquire_hint_source,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_pick_source, HelpId::PickCloneSource) {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.clone_source = p.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.clone_lbl_target, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.clone_target,
                        t.acquire_hint_output,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_pick_target, HelpId::PickCloneTarget) {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.clone_target = p.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.clone_lbl_token, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.clone_confirm_token,
                        t.clone_hint_token,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_lookup_token, HelpId::LookupDeviceToken)
                    {
                        self.switch_screen(ActiveScreen::Devices);
                        self.spawn_job(ctx, t.progress_devices, GuiJobRequest::ListDevices);
                    }
                });

                ui.add_space(6.0);
                ui.checkbox(&mut self.clone_wipe_tail, t.clone_chk_wipe_tail);
                self.render_case_meta_collapsible(ui);
                ui.add_space(8.0);

                let ready = !self.clone_source.trim().is_empty()
                    && !self.clone_target.trim().is_empty()
                    && self.clone_confirm_token.trim().len() == 8;
                if self.primary_action_with_help(ui, t.btn_run_clone, ready, HelpId::RunClone) {
                    self.spawn_job(
                        ctx,
                        t.progress_clone,
                        GuiJobRequest::Clone {
                            source: PathBuf::from(self.clone_source.trim()),
                            target: PathBuf::from(self.clone_target.trim()),
                            confirm_token: self.clone_confirm_token.trim().to_string(),
                            wipe_tail: self.clone_wipe_tail,
                            case_id: self.case_id.clone(),
                            operator: self.operator.clone(),
                            signing_key_file: self.configured_signing_key(),
                        },
                    );
                }
            });
    }

    fn render_devices_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(20))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 30.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.label(RichText::new(t.devices_title).size(19.0).strong());
                        ui.add_space(12.0);
                        if self.button_with_help(ui, t.btn_refresh, HelpId::RefreshDevices) {
                            self.spawn_job(ctx, t.progress_devices, GuiJobRequest::ListDevices);
                        }
                    },
                );
                ui.label(RichText::new(t.devices_desc).color(TEXT_MUTED));
                ui.add_space(12.0);

                if self.cached_devices.is_empty() {
                    ui.label(t.devices_empty_msg);
                } else {
                    let rows = self.cached_devices.clone();
                    Frame::NONE
                        .fill(Color32::from_rgb(248, 250, 252))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .show(ui, |ui| {
                            egui::ScrollArea::horizontal()
                                .id_salt("devices_table_hscroll")
                                .show(ui, |ui| {
                                    egui::Grid::new("devices_table_grid")
                                        .striped(true)
                                        .min_row_height(36.0)
                                        .spacing([16.0, 10.0])
                                        .show(ui, |ui| {
                                            ui.label(RichText::new(t.col_dev_path).strong());
                                            ui.label(RichText::new(t.col_dev_model).strong());
                                            ui.label(RichText::new(t.col_dev_size).strong());
                                            ui.label(RichText::new(t.col_dev_serial).strong());
                                            ui.label(RichText::new(t.col_dev_token).strong());
                                            ui.label(RichText::new(t.col_dev_actions).strong());
                                            ui.end_row();

                                            for row in rows {
                                                ui.monospace(&row.info.device_path);
                                                ui.label(&row.info.model);
                                                ui.label(format_human_bytes(row.info.size_bytes));
                                                ui.label(
                                                    row.info
                                                        .serial
                                                        .as_deref()
                                                        .unwrap_or(t.serial_none),
                                                );
                                                ui.monospace(&row.confirm_token);
                                                ui.horizontal(|ui| {
                                                    if self.button_with_help(
                                                        ui,
                                                        t.btn_select_for_acquire,
                                                        HelpId::SelectAsAcquireSource,
                                                    ) {
                                                        self.acquire_source =
                                                            row.info.device_path.clone();
                                                        self.switch_screen(ActiveScreen::Acquire);
                                                    }
                                                    ui.add_space(6.0);
                                                    if self.button_with_help(
                                                        ui,
                                                        t.btn_copy_token,
                                                        HelpId::CopyConfirmToken,
                                                    ) {
                                                        ui.ctx()
                                                            .copy_text(row.confirm_token.clone());
                                                    }
                                                });
                                                ui.end_row();
                                            }
                                        });
                                });
                        });
                }
            });
    }

    fn render_verify_audit_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(20))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.verify_title).size(19.0).strong());
                ui.label(RichText::new(t.verify_desc).color(TEXT_MUTED));
                ui.add_space(10.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.verify_lbl_audit, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.verify_audit_jsonl,
                        t.verify_hint_audit,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_pick_audit, HelpId::PickAuditLog) {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Audit JSONL", &["jsonl"])
                            .pick_file()
                        {
                            self.verify_audit_jsonl = p.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.verify_lbl_manifest, true);
                    Self::render_form_text_input(
                        ui,
                        &mut self.verify_manifest_json,
                        t.verify_hint_manifest,
                        FORM_INPUT_WIDTH,
                    );
                    if self.form_button_with_help(ui, t.btn_pick_manifest, HelpId::PickManifestJson)
                    {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Manifest JSON", &["json"])
                            .pick_file()
                        {
                            self.verify_manifest_json = p.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.verify_lbl_pubkey, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.verify_pubkey_hex,
                        t.verify_hint_pubkey,
                        FORM_INPUT_WIDTH,
                    );
                });

                let (tsr_lbl, tsr_hint, tsr_btn, ca_lbl, ca_hint, ca_btn) = match self.lang() {
                    UiLanguage::Korean => (
                        "RFC 3161 .tsr (선택):",
                        "공인 타임스탬프 토큰(.tsr) — 입력 시 매니페스트 시점 교차 검증",
                        "TSR 선택",
                        "TSA CA .pem (선택):",
                        "TSA 루트/중간 CA 인증서(.pem/.crt) — X.509 체인 검증",
                        "CA 선택",
                    ),
                    UiLanguage::English => (
                        "RFC 3161 .tsr (opt):",
                        "Optional RFC 3161 timestamp response token (.tsr)",
                        "Browse TSR",
                        "TSA CA .pem (opt):",
                        "Optional TSA CA PEM/CRT bundle for X.509 verification",
                        "Browse CA",
                    ),
                    UiLanguage::Japanese => (
                        "RFC 3161 .tsr (任意):",
                        "RFC 3161 タイムスタンプトークン(.tsr)",
                        "TSR 選択",
                        "TSA CA .pem (任意):",
                        "X.509 チェーン検証用 TSA CA 証明書(.pem/.crt)",
                        "CA 選択",
                    ),
                };

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, tsr_lbl, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.verify_tsr_file,
                        tsr_hint,
                        FORM_INPUT_WIDTH,
                    );
                    let btn =
                        egui::Button::new(RichText::new(tsr_btn).size(13.0).color(TEXT_PRIMARY))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(104.0, FORM_ROW_HEIGHT))
                            .corner_radius(CornerRadius::same(7));
                    if ui.add(btn).clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("RFC 3161 TSR", &["tsr"])
                            .pick_file()
                        {
                            self.verify_tsr_file = p.display().to_string();
                        }
                    }
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, ca_lbl, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.verify_tsa_ca_file,
                        ca_hint,
                        FORM_INPUT_WIDTH,
                    );
                    let btn =
                        egui::Button::new(RichText::new(ca_btn).size(13.0).color(TEXT_PRIMARY))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(104.0, FORM_ROW_HEIGHT))
                            .corner_radius(CornerRadius::same(7));
                    if ui.add(btn).clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("CA Certificate", &["pem", "crt", "cer"])
                            .pick_file()
                        {
                            self.verify_tsa_ca_file = p.display().to_string();
                        }
                    }
                });

                ui.add_space(6.0);
                let ready = !self.verify_audit_jsonl.trim().is_empty()
                    && !self.verify_manifest_json.trim().is_empty();
                if self.primary_action_with_help(
                    ui,
                    t.btn_run_verify,
                    ready,
                    HelpId::RunVerifyAudit,
                ) {
                    let tsr_opt = if self.verify_tsr_file.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(self.verify_tsr_file.trim()))
                    };
                    let ca_opt = if self.verify_tsa_ca_file.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(self.verify_tsa_ca_file.trim()))
                    };
                    self.spawn_job(
                        ctx,
                        t.progress_verify,
                        GuiJobRequest::VerifyAudit {
                            audit_log: PathBuf::from(self.verify_audit_jsonl.trim()),
                            manifest: PathBuf::from(self.verify_manifest_json.trim()),
                            pubkey: Some(self.verify_pubkey_hex.clone()),
                            tsr: tsr_opt,
                            tsa_ca: ca_opt,
                        },
                    );
                }
            });
    }

    fn render_settings_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let t = ui_text(self.lang());
        Frame::NONE
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(20))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .show(ui, |ui| {
                ui.label(RichText::new(t.settings_title).size(19.0).strong());
                ui.label(RichText::new(t.settings_desc).color(TEXT_MUTED));
                ui.add_space(12.0);

                // 1. Language switcher (한국어 / English / 日本語) without [ ? ] help buttons
                ui.label(
                    RichText::new(t.settings_lang_section)
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(t.settings_lang_hint)
                        .size(12.8)
                        .color(TEXT_MUTED),
                );
                ui.add_space(6.0);

                let lang_options = [
                    (UiLanguage::Korean, "한국어 (Korean)"),
                    (UiLanguage::English, "English (영어)"),
                    (UiLanguage::Japanese, "日本語 (Japanese)"),
                ];

                ui.horizontal(|ui| {
                    for (lang_opt, label) in lang_options {
                        let active = self.lang() == lang_opt;
                        let btn = egui::Button::new(
                            RichText::new(if active {
                                format!("● {label}")
                            } else {
                                String::from(label)
                            })
                            .size(14.0)
                            .strong()
                            .color(if active {
                                Color32::WHITE
                            } else {
                                TEXT_PRIMARY
                            }),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(170.0, 36.0))
                        .fill(if active { ACCENT_BLUE } else { Color32::WHITE })
                        .stroke(Stroke::new(
                            1.5_f32,
                            if active { ACCENT_BLUE } else { BORDER_SUBTLE },
                        ))
                        .corner_radius(CornerRadius::same(8));

                        if ui.add(btn).clicked() {
                            self.set_language(ctx, lang_opt);
                        }
                        ui.add_space(6.0);
                    }
                });

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(10.0);

                // Re-fetch localized strings in case user just clicked a language button above
                let t = ui_text(self.lang());

                // 2. Default Case & Operator Metadata
                ui.label(
                    RichText::new(t.settings_defaults_section)
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(6.0);

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.label_case_id, false);
                    Self::render_form_text_input(ui, &mut self.settings.default_case_id, "", 260.0);
                });

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, t.label_operator, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.settings.default_operator,
                        "",
                        260.0,
                    );
                });

                let (key_lbl, key_hint, btn_pick_key, btn_gen_key) = match self.lang() {
                    UiLanguage::Korean => (
                        "고정 Ed25519 서명 키:",
                        "비워두면 일회용 세션 키 사용 (법정용은 사전 등록 개인키 .key 지정 권장)",
                        "키 파일 선택",
                        "새 키쌍 생성",
                    ),
                    UiLanguage::English => (
                        "Persistent Ed25519 Key:",
                        "Optional 64-hex secret key file (blank = ephemeral session key)",
                        "Browse Key",
                        "Generate Keypair",
                    ),
                    UiLanguage::Japanese => (
                        "固定 Ed25519 署名鍵:",
                        "空欄時は使い捨てセッション鍵（法廷提出用は事前登録秘密鍵 .key を推奨）",
                        "鍵ファイル選択",
                        "新規鍵ペア生成",
                    ),
                };

                Self::render_form_row(ui, |ui| {
                    Self::render_form_label(ui, key_lbl, false);
                    Self::render_form_text_input(
                        ui,
                        &mut self.settings.signing_key_file,
                        key_hint,
                        FORM_INPUT_WIDTH,
                    );
                    let pick_btn = egui::Button::new(
                        RichText::new(btn_pick_key).size(13.0).color(TEXT_PRIMARY),
                    )
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(106.0, FORM_ROW_HEIGHT))
                    .corner_radius(CornerRadius::same(7));
                    if ui.add(pick_btn).clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Ed25519 Secret Key", &["key", "hex", "txt"])
                            .pick_file()
                        {
                            self.settings.signing_key_file = p.display().to_string();
                        }
                    }
                    let gen_btn = egui::Button::new(
                        RichText::new(btn_gen_key)
                            .size(13.0)
                            .strong()
                            .color(ACCENT_BLUE_HOVER),
                    )
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(114.0, FORM_ROW_HEIGHT))
                    .fill(ACCENT_BLUE_LIGHT)
                    .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                    .corner_radius(CornerRadius::same(7));
                    if ui.add(gen_btn).clicked() {
                        if let Some(out_path) = rfd::FileDialog::new()
                            .set_file_name("examiner_ed25519.key")
                            .save_file()
                        {
                            if let Ok(kp) = forensic_audit::Ed25519KeyPair::generate() {
                                let _ =
                                    std::fs::write(&out_path, format!("{}\n", kp.secret_key_hex()));
                                let mut pub_os = out_path.as_os_str().to_os_string();
                                pub_os.push(".pub");
                                let _ = std::fs::write(
                                    PathBuf::from(pub_os),
                                    format!("{}\n", kp.public_key_hex()),
                                );
                                self.settings.signing_key_file = out_path.display().to_string();
                                self.settings_saved_banner = true;
                                let _ = self.settings.save_default();
                            }
                        }
                    }
                });

                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.settings.default_verify_after_write,
                    t.settings_chk_default_verify,
                );
                ui.add_space(10.0);

                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), ACTION_BTN_SIZE.y),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let save_btn = egui::Button::new(
                            RichText::new(t.btn_save_settings)
                                .size(15.0)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(ACTION_BTN_SIZE)
                        .fill(ACCENT_BLUE)
                        .corner_radius(CornerRadius::same(8));

                        if ui.add(save_btn).clicked() {
                            self.case_id = self.settings.default_case_id.clone();
                            self.operator = self.settings.default_operator.clone();
                            self.acquire_verify_after_write =
                                self.settings.default_verify_after_write;
                            self.settings_saved_banner = true;
                            let _ = self.settings.save_default();
                        }

                        ui.add_space(10.0);
                        let reset_btn = egui::Button::new(
                            RichText::new(t.btn_reset_settings)
                                .size(15.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(ACTION_BTN_SIZE)
                        .fill(Color32::WHITE)
                        .stroke(Stroke::new(1.5_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(8));

                        if ui.add(reset_btn).clicked() {
                            let defaults = GuiSettings::default();
                            self.settings = defaults;
                            apply_language_fonts(ctx, self.settings.language);
                            self.case_id = self.settings.default_case_id.clone();
                            self.operator = self.settings.default_operator.clone();
                            self.acquire_verify_after_write =
                                self.settings.default_verify_after_write;
                            self.settings_saved_banner = true;
                            let _ = self.settings.save_default();
                        }
                    },
                );

                if self.settings_saved_banner {
                    let t_now = ui_text(self.lang());
                    ui.add_space(10.0);
                    Frame::NONE
                        .fill(BADGE_GREEN_BG)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(34, 197, 94)))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(t_now.settings_saved_toast)
                                    .strong()
                                    .color(BADGE_GREEN_FG),
                            );
                        });
                }

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(10.0);

                // 3. Tool Provenance & Legal Scope Notice
                let t = ui_text(self.lang());
                ui.label(
                    RichText::new(t.settings_env_section)
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                ui.monospace(format!("Tool Version : v{TOOL_VERSION}+{GIT_COMMIT_HASH}"));
                ui.monospace(format!("Binary SHA256: {}", self.binary_sha_full));
                if let Some(cfg_path) = GuiSettings::default_config_path() {
                    ui.monospace(format!("Config Path  : {}", cfg_path.display()));
                }
                ui.add_space(6.0);
                let legal_text = t.legal_translation_note.unwrap_or(LEGAL_DISCLAIMER);
                ui.label(RichText::new(legal_text).size(12.2).color(TEXT_MUTED));
            });
    }

    fn render_running_or_outcome_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang();
        let t = ui_text(lang);

        if let Some(job_label) = self.running_job_label.clone() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
            let elapsed_secs = self
                .job_started_at
                .map(|st| st.elapsed().as_secs())
                .unwrap_or(0);
            let elapsed_str = if elapsed_secs >= 60 {
                format!("{}m {:02}s", elapsed_secs / 60, elapsed_secs % 60)
            } else {
                format!("{elapsed_secs}s")
            };

            let (fraction, pct) = match &self.job_progress {
                Some(tracker) => (tracker.fraction().clamp(0.0, 1.0), tracker.percent_f32()),
                None => (0.0, 0.0),
            };
            let pct_label = format!("{pct:.1}%");

            let mut cancel_clicked = false;
            let panel_w = ui.available_width();
            let inner_w = (panel_w - 28.0).max(200.0);
            ui.add_space(8.0);
            Frame::NONE
                .fill(ACCENT_BLUE_LIGHT)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 10))
                .stroke(Stroke::new(1.5_f32, ACCENT_BLUE))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.allocate_ui_with_layout(
                        egui::vec2(inner_w, 28.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spinner();
                            let lbl_max_w = (inner_w - 210.0).max(120.0);
                            ui.add_sized(
                                egui::vec2(lbl_max_w, 24.0),
                                egui::Label::new(
                                    RichText::new(format!("{job_label} ({elapsed_str})"))
                                        .size(14.0)
                                        .strong()
                                        .color(ACCENT_BLUE),
                                )
                                .truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let cancel_btn = egui::Button::new(
                                    RichText::new(t.btn_cancel_job)
                                        .size(12.8)
                                        .strong()
                                        .color(BADGE_RED_FG),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend)
                                .min_size(egui::vec2(102.0, 28.0))
                                .fill(BADGE_RED_BG)
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(239, 68, 68)))
                                .corner_radius(CornerRadius::same(6));

                                if ui.add(cancel_btn).clicked() {
                                    cancel_clicked = true;
                                }
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(&pct_label)
                                        .size(14.5)
                                        .strong()
                                        .monospace()
                                        .color(ACCENT_BLUE_HOVER),
                                );
                            });
                        },
                    );
                    ui.add_space(6.0);
                    let bar = egui::ProgressBar::new(fraction)
                        .desired_width(inner_w)
                        .desired_height(18.0)
                        .fill(ACCENT_BLUE)
                        .text(RichText::new(&pct_label).size(12.0).strong().color(
                            if fraction >= 0.52 {
                                Color32::WHITE
                            } else {
                                TEXT_PRIMARY
                            },
                        ))
                        .animate(true);
                    ui.add(bar);
                });

            if cancel_clicked {
                self.cancel_running_job();
            }
            return;
        }

        if self.last_outcome.is_none() {
            return;
        }

        // Extract lightweight fields so `self.button_with_help(...)` can mutably borrow `self`.
        let (
            outcome_success,
            outcome_title,
            outcome_headline,
            openable_folder,
            artifacts,
            detail_log,
        ) = match &self.last_outcome {
            Some(o) => (
                o.success,
                o.title.clone(),
                o.headline.clone(),
                o.openable_folder.clone(),
                o.recovered_artifacts.clone(),
                o.detail_log.clone(),
            ),
            None => return,
        };

        let panel_w = ui.available_width();
        let banner_inner_w = (panel_w - 36.0).max(200.0);
        ui.add_space(10.0);
        let (bg, fg, border) = if outcome_success {
            (
                BADGE_GREEN_BG,
                BADGE_GREEN_FG,
                Color32::from_rgb(34, 197, 94),
            )
        } else {
            (BADGE_RED_BG, BADGE_RED_FG, Color32::from_rgb(239, 68, 68))
        };

        Frame::NONE
            .fill(bg)
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(18, 12))
            .stroke(Stroke::new(1.5_f32, border))
            .show(ui, |ui| {
                ui.set_width(banner_inner_w);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("[{outcome_title}] {outcome_headline}"))
                            .size(13.8)
                            .strong()
                            .color(fg),
                    )
                    .wrap_mode(egui::TextWrapMode::Wrap),
                );
                if let Some(ref folder) = openable_folder {
                    let artifacts_csv_path = folder.join("artifacts.csv");
                    let has_artifacts_csv = artifacts_csv_path.is_file();
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if self.button_with_help(ui, t.btn_open_folder, HelpId::OpenOutputFolder) {
                            Self::open_folder_in_os_explorer(folder);
                        }
                        if has_artifacts_csv {
                            ui.add_space(6.0);
                            if self.button_with_help(ui, t.btn_restore_tree, HelpId::RestoreTree) {
                                self.open_restore_tree_modal(Some(artifacts_csv_path));
                            }
                        }
                    });
                }
            });

        // Interactive Recovered Files Explorer Table (shown in Forensic mode; Standard mode shows inline color badges)
        let in_quick_standard_mode = self.screen == ActiveScreen::Recover
            && self.recover_sub_mode == RecoverSubMode::Standard;
        if !artifacts.is_empty() && !in_quick_standard_mode {
            let list_inner_w = (panel_w - 36.0).max(200.0);
            ui.add_space(10.0);
            Frame::NONE
                .fill(BG_CARD)
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(18, 14))
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .show(ui, |ui| {
                    ui.set_width(list_inner_w);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(t.recovered_list_title).size(15.5).strong());
                        ui.add_space(8.0);
                        ui.add_sized(
                            egui::vec2(215.0, 30.0),
                            egui::TextEdit::singleline(&mut self.artifact_search)
                                .hint_text(t.search_hint)
                                .vertical_align(Align::Center)
                                .margin(Margin::symmetric(10, 6)),
                        );
                        ui.add_space(4.0);
                        self.filter_button_with_help(
                            ui,
                            ArtifactFilter::All,
                            t.filter_all,
                            HelpId::FilterAll,
                        );
                        self.filter_button_with_help(
                            ui,
                            ArtifactFilter::IntactOnly,
                            t.filter_intact,
                            HelpId::FilterIntact,
                        );
                        self.filter_button_with_help(
                            ui,
                            ArtifactFilter::DegradedOnly,
                            t.filter_degraded,
                            HelpId::FilterDegraded,
                        );
                        self.filter_button_with_help(
                            ui,
                            ArtifactFilter::FailedOrTrimmed,
                            t.filter_failed,
                            HelpId::FilterFailedOrTrimmed,
                        );
                    });
                    ui.add_space(10.0);

                    let q = self.artifact_search.trim().to_lowercase();
                    let art_list_h = ui.available_height().clamp(190.0, 320.0);
                    Frame::NONE
                        .fill(Color32::from_rgb(248, 250, 252))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 8))
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .show(ui, |ui| {
                            egui::ScrollArea::both()
                                .id_salt("recovered_artifacts_scroll")
                                .max_width((list_inner_w - 22.0).max(160.0))
                                .max_height(art_list_h)
                                .show(ui, |ui| {
                                    egui::Grid::new("recovered_artifacts_grid")
                                        .striped(true)
                                        .min_row_height(32.0)
                                        .spacing([16.0, 8.0])
                                        .show(ui, |ui| {
                                            ui.label(RichText::new("ID").strong());
                                            ui.label(RichText::new(t.col_art_status).strong());
                                            ui.label(RichText::new(t.col_art_rate).strong());
                                            ui.label(RichText::new(t.col_art_name).strong());
                                            ui.label(RichText::new(t.col_art_method).strong());
                                            ui.label(RichText::new(t.col_art_size).strong());
                                            ui.label(RichText::new(t.col_art_path).strong());
                                            ui.end_row();

                                            for rec in &artifacts {
                                                let pass_filter = match self.artifact_filter {
                                                    ArtifactFilter::All => true,
                                                    ArtifactFilter::IntactOnly => matches!(
                                                        rec.status,
                                                        RecoveryStatus::VerifiedFull
                                                            | RecoveryStatus::CompleteUnverified
                                                    ),
                                                    ArtifactFilter::DegradedOnly => matches!(
                                                        rec.status,
                                                        RecoveryStatus::PartialBadSector { .. }
                                                            | RecoveryStatus::PartialTruncated { .. }
                                                            | RecoveryStatus::RecoveredCarvedConflict { .. }
                                                    ),
                                                    ArtifactFilter::FailedOrTrimmed => matches!(
                                                        rec.status,
                                                        RecoveryStatus::Failed { .. }
                                                            | RecoveryStatus::ZeroedOrTrimmed
                                                    ),
                                                };
                                                if !pass_filter {
                                                    continue;
                                                }
                                                if !q.is_empty()
                                                    && !rec.file_name.to_lowercase().contains(&q)
                                                    && !rec
                                                        .original_path
                                                        .to_lowercase()
                                                        .contains(&q)
                                                {
                                                    continue;
                                                }

                                                let (badge_txt, b_bg, b_fg) =
                                                    status_badge(&rec.status, lang);
                                                ui.monospace(&rec.artifact_id);
                                                Frame::NONE
                                                    .fill(b_bg)
                                                    .corner_radius(CornerRadius::same(6))
                                                    .inner_margin(Margin::symmetric(10, 3))
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            RichText::new(badge_txt)
                                                                .size(12.0)
                                                                .strong()
                                                                .color(b_fg),
                                                        );
                                                    });
                                                ui.label(&rec.coverage_percent);
                                                ui.label(RichText::new(&rec.file_name).strong());
                                                ui.label(&rec.discovery_method);
                                                ui.label(format_human_bytes(rec.recovered_bytes));
                                                ui.label(&rec.original_path);
                                                ui.end_row();
                                            }
                                        });
                                });
                        });
                });
        }

        if !detail_log.is_empty() {
            ui.add_space(6.0);
            ui.checkbox(&mut self.show_raw_log, t.chk_show_raw_log);
            if self.show_raw_log {
                let log_inner_w = (panel_w - 24.0).max(200.0);
                let max_cap = if artifacts.is_empty() || in_quick_standard_mode {
                    210.0
                } else {
                    120.0
                };
                let log_h = (ui.available_height() - 22.0).clamp(36.0, max_cap);
                Frame::NONE
                    .fill(Color32::WHITE)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .show(ui, |ui| {
                        ui.set_width(log_inner_w);
                        egui::ScrollArea::vertical()
                            .id_salt("raw_detail_log_scroll")
                            .max_height(log_h)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&detail_log)
                                            .monospace()
                                            .size(11.6)
                                            .color(TEXT_PRIMARY),
                                    )
                                    .wrap_mode(egui::TextWrapMode::Wrap),
                                );
                            });
                    });
            }
        }
    }
}

impl eframe::App for ForensicGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.render_top_bar(ctx);
        self.render_bottom_legal_bar(ctx);

        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                let use_quick_fixed_scroll = self.screen == ActiveScreen::Recover
                    && self.recover_sub_mode == RecoverSubMode::Standard;
                if use_quick_fixed_scroll {
                    self.render_recover_screen(ctx, ui);
                    self.render_running_or_outcome_panel(ui);
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("central_panel_vscroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            match self.screen {
                                ActiveScreen::Home => self.render_home_launcher(ctx, ui),
                                ActiveScreen::Recover => self.render_recover_screen(ctx, ui),
                                ActiveScreen::Acquire => self.render_acquire_screen(ctx, ui),
                                ActiveScreen::Scan => self.render_scan_screen(ctx, ui),
                                ActiveScreen::Clone => self.render_clone_screen(ctx, ui),
                                ActiveScreen::Devices => self.render_devices_screen(ctx, ui),
                                ActiveScreen::VerifyAudit => {
                                    self.render_verify_audit_screen(ctx, ui)
                                }
                                ActiveScreen::Settings => self.render_settings_screen(ctx, ui),
                            }

                            if self.screen != ActiveScreen::Home
                                && self.screen != ActiveScreen::Settings
                            {
                                self.render_running_or_outcome_panel(ui);
                            }
                            ui.add_space(12.0);
                        });
                }
            });

        self.render_restore_tree_modal(ctx);
        self.render_help_modal(ctx);
        self.render_preview_modal(ctx);
    }
}

impl ForensicGuiApp {
    /// Renders the dedicated Modal Dialog for copying sealed Forensic Recovery artifacts (`artifacts.csv`)
    /// into a separate folder using their original folder & filename tree without touching `recovered/`.
    fn render_restore_tree_modal(&mut self, ctx: &egui::Context) {
        if !self.restore_modal_open {
            return;
        }

        let t = ui_text(self.lang());
        let busy = self.worker_rx.is_some() || self.quick_rx.is_some();
        const MODAL_WIDTH: f32 = 650.0;
        let max_modal_h = (ctx.screen_rect().height() - 60.0).max(340.0);

        let mut close_clicked = false;
        let mut start_request: Option<(PathBuf, PathBuf, bool)> = None;

        egui::Window::new(format!("📁 {}", t.restore_modal_title))
            .id(Id::new("restore_original_tree_modal_window"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .min_width(MODAL_WIDTH)
            .max_width(MODAL_WIDTH)
            .max_height(max_modal_h)
            .show(ctx, |ui| {
                let inner_w = ui.available_width();

                Frame::NONE
                    .fill(ACCENT_BLUE_LIGHT)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(14, 12))
                    .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                    .show(ui, |ui| {
                        ui.set_width((inner_w - 28.0).max(200.0));
                        ui.label(
                            RichText::new(format!("🛡 {}", t.restore_tree_hint))
                                .size(13.2)
                                .strong()
                                .color(ACCENT_BLUE_HOVER),
                        );
                    });

                ui.add_space(12.0);

                let lbl_w = 152.0;
                let btn_w = 124.0;
                let input_w = (inner_w - lbl_w - btn_w - 28.0).max(180.0);

                // Row 1: artifacts.csv
                ui.allocate_ui_with_layout(
                    egui::vec2(inner_w, FORM_ROW_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.allocate_ui_with_layout(
                            egui::vec2(lbl_w, FORM_ROW_HEIGHT),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(t.restore_lbl_csv)
                                        .size(13.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                            },
                        );
                        Self::render_form_text_input(
                            ui,
                            &mut self.restore_csv_input,
                            t.restore_hint_csv,
                            input_w,
                        );
                        let pick_csv = egui::Button::new(
                            RichText::new(t.btn_browse_file)
                                .size(13.2)
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(btn_w, FORM_ROW_HEIGHT))
                        .corner_radius(CornerRadius::same(7));
                        if ui.add(pick_csv).clicked() {
                            if let Some(p) = rfd::FileDialog::new()
                                .add_filter("Artifacts CSV", &["csv"])
                                .pick_file()
                            {
                                self.restore_csv_input = p.display().to_string();
                            }
                        }
                    },
                );
                ui.add_space(8.0);

                // Row 2: target empty folder
                ui.allocate_ui_with_layout(
                    egui::vec2(inner_w, FORM_ROW_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.allocate_ui_with_layout(
                            egui::vec2(lbl_w, FORM_ROW_HEIGHT),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(t.restore_lbl_dir)
                                        .size(13.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                            },
                        );
                        Self::render_form_text_input(
                            ui,
                            &mut self.restore_target_dir_input,
                            t.restore_hint_dir,
                            input_w,
                        );
                        let pick_dir = egui::Button::new(
                            RichText::new(t.btn_browse_folder)
                                .size(13.2)
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(btn_w, FORM_ROW_HEIGHT))
                        .corner_radius(CornerRadius::same(7));
                        if ui.add(pick_dir).clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                self.restore_target_dir_input = dir.display().to_string();
                            }
                        }
                    },
                );

                // Live safety check: prevent copying back into `recovered/` or its subdirectories
                let csv_trim = self.restore_csv_input.trim();
                let dir_trim = self.restore_target_dir_input.trim();
                let subpath_blocked = if !csv_trim.is_empty() && !dir_trim.is_empty() {
                    let csv_parent = Path::new(csv_trim)
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    is_same_or_subpath(csv_parent, Path::new(dir_trim)).unwrap_or(false)
                } else {
                    false
                };

                if subpath_blocked {
                    ui.add_space(6.0);
                    Frame::NONE
                        .fill(BADGE_RED_BG)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(12, 8))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(239, 68, 68)))
                        .show(ui, |ui| {
                            ui.set_width((inner_w - 24.0).max(200.0));
                            ui.label(
                                RichText::new(format!("🚫 {}", t.restore_err_subpath))
                                    .size(12.6)
                                    .strong()
                                    .color(BADGE_RED_FG),
                            );
                        });
                }

                ui.add_space(10.0);
                ui.checkbox(
                    &mut self.restore_include_partial,
                    t.restore_chk_include_partial,
                );

                ui.add_space(14.0);
                let can_start = !busy
                    && !csv_trim.is_empty()
                    && Path::new(csv_trim).is_file()
                    && !dir_trim.is_empty()
                    && !subpath_blocked;

                ui.allocate_ui_with_layout(
                    egui::vec2(inner_w, 38.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        let close_btn = egui::Button::new(
                            RichText::new(t.help_btn_close)
                                .size(13.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(96.0, 36.0))
                        .fill(Color32::WHITE)
                        .stroke(Stroke::new(1.2_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(7));
                        if ui.add(close_btn).clicked() {
                            close_clicked = true;
                        }

                        ui.add_space(8.0);
                        let run_btn = egui::Button::new(
                            RichText::new(t.restore_btn_start)
                                .size(14.0)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(210.0, 36.0))
                        .fill(if can_start {
                            ACCENT_BLUE
                        } else {
                            Color32::from_rgb(148, 163, 184)
                        })
                        .corner_radius(CornerRadius::same(7));
                        if ui.add_enabled(can_start, run_btn).clicked() {
                            start_request = Some((
                                PathBuf::from(csv_trim),
                                PathBuf::from(dir_trim),
                                self.restore_include_partial,
                            ));
                        }
                    },
                );
            });

        if close_clicked {
            self.restore_modal_open = false;
        }
        if let Some((artifacts_csv, restore_dir, include_partial)) = start_request {
            self.restore_modal_open = false;
            self.spawn_job(
                ctx,
                t.progress_restore_tree,
                GuiJobRequest::RestoreTree {
                    artifacts_csv,
                    restore_dir,
                    include_partial,
                },
            );
        }
    }

    /// Renders the fixed-width Pre-Recovery Live Preview Modal (image thumbnail, text snippet, and 256B Hex+ASCII dump).
    fn render_preview_modal(&mut self, ctx: &egui::Context) {
        let Some(ref modal) = self.active_preview else {
            return;
        };

        let t = ui_text(self.lang());
        let mut close_clicked = false;
        const PREVIEW_MODAL_WIDTH: f32 = 640.0;
        let max_preview_h = (ctx.screen_rect().height() - 60.0).max(360.0);

        let (surv_txt, surv_bg, surv_fg) = match modal.data.survival_hint {
            QuickSurvivalHint::High => (t.quick_survival_high, BADGE_GREEN_BG, BADGE_GREEN_FG),
            QuickSurvivalHint::SuspectOverwrite => {
                (t.quick_survival_suspect, BADGE_AMBER_BG, BADGE_AMBER_FG)
            }
            QuickSurvivalHint::ZeroedOrLost => (t.quick_survival_lost, BADGE_RED_BG, BADGE_RED_FG),
        };

        egui::Window::new(format!(
            "🔍 {} — {}",
            t.preview_modal_title, modal.data.file_name
        ))
        .id(Id::new("quick_live_preview_modal_window"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .min_width(PREVIEW_MODAL_WIDTH)
        .max_width(PREVIEW_MODAL_WIDTH)
        .max_height(max_preview_h)
        .show(ctx, |ui| {
            let inner_w = ui.available_width();

            Frame::NONE
                .fill(Color32::from_rgb(248, 250, 252))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(12))
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .show(ui, |ui| {
                    ui.set_width((inner_w - 24.0).max(200.0));
                    ui.allocate_ui_with_layout(
                        egui::vec2((inner_w - 24.0).max(200.0), 26.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            Frame::NONE
                                .fill(surv_bg)
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(8, 3))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(surv_txt).size(12.0).strong().color(surv_fg),
                                    );
                                });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!(
                                    "{} ({}, sampled {} B)",
                                    modal.data.file_name,
                                    format_human_bytes(modal.data.total_size_bytes),
                                    modal.data.sampled_bytes
                                ))
                                .strong()
                                .color(TEXT_PRIMARY),
                            );
                        },
                    );
                    ui.label(
                        RichText::new(&modal.data.original_path)
                            .size(11.8)
                            .monospace()
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            t.preview_lbl_magic, modal.data.magic_summary
                        ))
                        .size(12.2)
                        .strong()
                        .color(ACCENT_BLUE_HOVER),
                    );
                });

            if let Some(ref tex) = modal.texture {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(t.preview_lbl_image)
                        .size(13.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                Frame::NONE
                    .fill(Color32::WHITE)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .show(ui, |ui| {
                        ui.add(egui::Image::new(tex).max_size(egui::vec2(360.0, 200.0)));
                    });
            }

            if let Some(ref text_snippet) = modal.data.text_preview {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(t.preview_lbl_text)
                        .size(13.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                Frame::NONE
                    .fill(Color32::WHITE)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .show(ui, |ui| {
                        ui.set_width((inner_w - 20.0).max(200.0));
                        egui::ScrollArea::vertical()
                            .id_salt("preview_text_snippet_scroll")
                            .max_height(120.0)
                            .show(ui, |ui| {
                                ui.monospace(text_snippet);
                            });
                    });
            }

            ui.add_space(8.0);
            ui.label(
                RichText::new(t.preview_lbl_hex)
                    .size(13.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            Frame::NONE
                .fill(Color32::from_rgb(241, 245, 249))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(10))
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .show(ui, |ui| {
                    ui.set_width((inner_w - 20.0).max(200.0));
                    egui::ScrollArea::vertical()
                        .id_salt("preview_hex_dump_scroll")
                        .max_height(145.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(&modal.data.hex_dump)
                                    .monospace()
                                    .size(11.4)
                                    .color(TEXT_PRIMARY),
                            );
                        });
                });

            ui.add_space(12.0);
            ui.allocate_ui_with_layout(
                egui::vec2(inner_w, 36.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    let close_btn = egui::Button::new(
                        RichText::new(t.help_btn_close)
                            .size(13.5)
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(egui::vec2(104.0, 34.0))
                    .fill(ACCENT_BLUE)
                    .corner_radius(CornerRadius::same(7));

                    if ui.add(close_btn).clicked() {
                        close_clicked = true;
                    }
                },
            );
        });

        if close_clicked {
            self.active_preview = None;
        }
    }
}
