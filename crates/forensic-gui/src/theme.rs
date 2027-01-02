use std::fs;
use std::path::Path;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals,
};
use forensic_core::RecoveryStatus;

use crate::i18n::UiLanguage;

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
pub const ACCENT_BLUE_HOVER: Color32 = Color32::from_rgb(29, 78, 216);
pub const ACCENT_BLUE_LIGHT: Color32 = Color32::from_rgb(239, 246, 255);
pub const BG_CANVAS: Color32 = Color32::from_rgb(244, 246, 250);
pub const BG_CARD: Color32 = Color32::WHITE;
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(218, 226, 238);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);

pub const BADGE_GREEN_BG: Color32 = Color32::from_rgb(220, 252, 231);
pub const BADGE_GREEN_FG: Color32 = Color32::from_rgb(21, 128, 61);
pub const BADGE_AMBER_BG: Color32 = Color32::from_rgb(254, 243, 199);
pub const BADGE_AMBER_FG: Color32 = Color32::from_rgb(180, 83, 9);
pub const BADGE_RED_BG: Color32 = Color32::from_rgb(254, 226, 226);
pub const BADGE_RED_FG: Color32 = Color32::from_rgb(185, 28, 28);
pub const BADGE_SLATE_BG: Color32 = Color32::from_rgb(241, 245, 249);
pub const BADGE_SLATE_FG: Color32 = Color32::from_rgb(71, 85, 105);

fn insert_first_available_font(
    fonts: &mut FontDefinitions,
    font_key: &str,
    candidates: &[&str],
    insert_index: usize,
    y_offset_factor: f32,
) {
    for font_path in candidates {
        let p = Path::new(font_path);
        if p.exists() {
            if let Ok(bytes) = fs::read(p) {
                let mut font_data = FontData::from_owned(bytes);
                if y_offset_factor != 0.0 {
                    font_data.tweak.y_offset_factor = y_offset_factor;
                }
                fonts
                    .font_data
                    .insert(String::from(font_key), std::sync::Arc::new(font_data));
                if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
                    let idx = insert_index.min(prop.len());
                    prop.insert(idx, String::from(font_key));
                }
                if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                    mono.push(String::from(font_key));
                }
                break;
            }
        }
    }
}

/// Applies language-aware CJK font fallback priority so Japanese Kanji/Kana render
/// from a single unified Japanese typeface (`Yu Gothic` / `Meiryo`) without vertical
/// baseline shifts caused by mixing Korean (`Malgun Gothic`) and Japanese fallback glyphs.
pub fn apply_language_fonts(ctx: &egui::Context, lang: UiLanguage) {
    let mut fonts = FontDefinitions::default();

    let korean_font_candidates = [
        r"C:\Windows\Fonts\malgun.ttf",
        r"C:\Windows\Fonts\NanumGothic.ttf",
        r"C:\Windows\Fonts\gulim.ttc",
        "/System/Library/Fonts/AppleSDGothicNeo.ttc",
        "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];

    let japanese_font_candidates = [
        r"C:\Windows\Fonts\YuGothM.ttc",
        r"C:\Windows\Fonts\YuGothR.ttc",
        r"C:\Windows\Fonts\meiryo.ttc",
        r"C:\Windows\Fonts\msgothic.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/ヒラギノ角ゴシック W3.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];

    match lang {
        UiLanguage::Japanese => {
            // Yu Gothic / Meiryo have extra lower line-gap metrics in egui/ab_glyph;
            // a +0.14 y_offset_factor centers Japanese glyphs vertically inside buttons and inputs.
            insert_first_available_font(
                &mut fonts,
                "japanese_ui",
                &japanese_font_candidates,
                0,
                0.14,
            );
            insert_first_available_font(&mut fonts, "korean_ui", &korean_font_candidates, 1, 0.0);
        }
        UiLanguage::Korean | UiLanguage::English => {
            insert_first_available_font(&mut fonts, "korean_ui", &korean_font_candidates, 0, 0.0);
            insert_first_available_font(
                &mut fonts,
                "japanese_ui",
                &japanese_font_candidates,
                1,
                0.14,
            );
        }
    }

    ctx.set_fonts(fonts);
}

/// Loads both Korean (`Malgun Gothic`) and Japanese (`Yu Gothic` / `Meiryo` / `MS Gothic`)
/// system fonts with language-appropriate priority, and applies a clean card-based light theme.
pub fn configure_cjk_fonts_and_light_theme(ctx: &egui::Context, lang: UiLanguage) {
    apply_language_fonts(ctx, lang);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(20.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.8, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, FontFamily::Monospace),
    );

    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.5);
    style.spacing.interact_size = egui::vec2(44.0, 30.0);
    style.spacing.window_margin = Margin::same(20);

    let mut visuals = Visuals::light();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = Color32::WHITE;
    visuals.faint_bg_color = Color32::from_rgb(248, 250, 252);
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = Color32::WHITE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.2_f32, Color32::from_rgb(176, 190, 208));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.2_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = ACCENT_BLUE_LIGHT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, ACCENT_BLUE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = ACCENT_BLUE_LIGHT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.selection.bg_fill = ACCENT_BLUE;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    style.visuals = visuals;
    ctx.set_style(style);
}

/// Maps a 7-state [`RecoveryStatus`] to localized user-friendly label and `(background, foreground)` colors.
pub fn status_badge(status: &RecoveryStatus, lang: UiLanguage) -> (&'static str, Color32, Color32) {
    match (status, lang) {
        (RecoveryStatus::VerifiedFull, UiLanguage::Korean) => {
            ("완전 복구 (구조 검증됨)", BADGE_GREEN_BG, BADGE_GREEN_FG)
        }
        (RecoveryStatus::VerifiedFull, UiLanguage::English) => {
            ("Verified Full", BADGE_GREEN_BG, BADGE_GREEN_FG)
        }
        (RecoveryStatus::VerifiedFull, UiLanguage::Japanese) => {
            ("完全復元（構造検証済）", BADGE_GREEN_BG, BADGE_GREEN_FG)
        }

        (RecoveryStatus::CompleteUnverified, UiLanguage::Korean) => {
            ("완전 복구", ACCENT_BLUE_LIGHT, ACCENT_BLUE_HOVER)
        }
        (RecoveryStatus::CompleteUnverified, UiLanguage::English) => {
            ("Complete", ACCENT_BLUE_LIGHT, ACCENT_BLUE_HOVER)
        }
        (RecoveryStatus::CompleteUnverified, UiLanguage::Japanese) => {
            ("完全復元", ACCENT_BLUE_LIGHT, ACCENT_BLUE_HOVER)
        }

        (RecoveryStatus::PartialBadSector { .. }, UiLanguage::Korean) => {
            ("배드섹터 일부 포함", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::PartialBadSector { .. }, UiLanguage::English) => {
            ("Partial (Bad Sector)", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::PartialBadSector { .. }, UiLanguage::Japanese) => {
            ("不良セクタ一部含む", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }

        (RecoveryStatus::PartialTruncated { .. }, UiLanguage::Korean) => {
            ("일부 절단됨", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::PartialTruncated { .. }, UiLanguage::English) => {
            ("Partial (Truncated)", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::PartialTruncated { .. }, UiLanguage::Japanese) => {
            ("一部切断", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }

        (RecoveryStatus::RecoveredCarvedConflict { .. }, UiLanguage::Korean) => {
            ("카빙 구조 충돌 주의", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::RecoveredCarvedConflict { .. }, UiLanguage::English) => {
            ("Carved Conflict", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }
        (RecoveryStatus::RecoveredCarvedConflict { .. }, UiLanguage::Japanese) => {
            ("カービング構造競合", BADGE_AMBER_BG, BADGE_AMBER_FG)
        }

        (RecoveryStatus::ZeroedOrTrimmed, UiLanguage::Korean) => {
            ("0바이트 (TRIM 의심)", BADGE_SLATE_BG, BADGE_SLATE_FG)
        }
        (RecoveryStatus::ZeroedOrTrimmed, UiLanguage::English) => {
            ("Zeroed / TRIM", BADGE_SLATE_BG, BADGE_SLATE_FG)
        }
        (RecoveryStatus::ZeroedOrTrimmed, UiLanguage::Japanese) => {
            ("0埋め（TRIM疑い）", BADGE_SLATE_BG, BADGE_SLATE_FG)
        }

        (RecoveryStatus::Failed { .. }, UiLanguage::Korean) => {
            ("복구 불가", BADGE_RED_BG, BADGE_RED_FG)
        }
        (RecoveryStatus::Failed { .. }, UiLanguage::English) => {
            ("Failed", BADGE_RED_BG, BADGE_RED_FG)
        }
        (RecoveryStatus::Failed { .. }, UiLanguage::Japanese) => {
            ("復元不可", BADGE_RED_BG, BADGE_RED_FG)
        }
    }
}

/// Formats byte counts into clean human-readable strings (`KB`, `MB`, `GB`) without floating-point drift.
pub fn format_human_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let hundredths = ((bytes % GIB) * 100) / GIB;
        format!("{whole}.{hundredths:02} GB")
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        format!("{whole}.{tenths} MB")
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        format!("{whole} KB")
    } else {
        format!("{bytes} B")
    }
}
