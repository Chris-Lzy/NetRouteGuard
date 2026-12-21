use eframe::egui::{self, Color32, FontFamily, RichText, Rounding, Stroke, Vec2};
use std::fs;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    pub canvas: Color32,
    pub sidebar: Color32,
    pub toolbar: Color32,
    pub card: Color32,
    pub card_border: Color32,
    pub table_head: Color32,
    pub subtle_bg: Color32,
    pub hover_bg: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub divider: Color32,
    pub blue: Color32,
    pub blue_soft: Color32,
    pub green: Color32,
    pub green_soft: Color32,
    pub green_border: Color32,
    pub red: Color32,
    pub red_dot: Color32,
    pub red_soft: Color32,
    pub red_soft_strong: Color32,
    pub red_border: Color32,
    pub amber: Color32,
    pub amber_soft: Color32,
    pub orange: Color32,
    pub seg_bg: Color32,
}

impl Theme {
    pub fn get(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Exact tokens from netrouteguard-v3-ui.html (macOS Sequoia Light)
    pub fn light() -> Self {
        Self {
            dark: false,
            canvas: Color32::from_rgb(245, 246, 248),          // #F5F6F8
            sidebar: Color32::from_rgb(242, 243, 246),         // #F2F3F6
            toolbar: Color32::from_rgb(255, 255, 255),         // #FFFFFF
            card: Color32::from_rgb(255, 255, 255),            // #FFFFFF
            card_border: Color32::from_rgba_unmultiplied(0, 0, 0, 22),
            table_head: Color32::from_rgb(247, 247, 249),      // #F7F7F9
            subtle_bg: Color32::from_rgb(245, 246, 248),       // #F5F6F8
            hover_bg: Color32::from_rgb(249, 250, 251),        // #F9FAFB
            text_primary: Color32::from_rgb(29, 29, 31),       // #1D1D1F
            text_secondary: Color32::from_rgb(110, 110, 115),  // #6E6E73
            text_muted: Color32::from_rgb(142, 142, 147),      // #8E8E93
            divider: Color32::from_rgba_unmultiplied(0, 0, 0, 22),
            blue: Color32::from_rgb(0, 122, 255),              // #007AFF
            blue_soft: Color32::from_rgba_unmultiplied(0, 122, 255, 28),
            green: Color32::from_rgb(36, 138, 61),             // #248A3D
            green_soft: Color32::from_rgb(236, 248, 239),      // #ECF8EF
            green_border: Color32::from_rgba_unmultiplied(36, 138, 61, 56),
            red: Color32::from_rgb(201, 42, 42),               // #C92A2A
            red_dot: Color32::from_rgb(255, 59, 48),           // #FF3B30
            red_soft: Color32::from_rgb(255, 240, 239),        // #FFF0EF
            red_soft_strong: Color32::from_rgb(255, 228, 226), // #FFE4E2
            red_border: Color32::from_rgba_unmultiplied(255, 59, 48, 72),
            amber: Color32::from_rgb(166, 82, 0),              // #A65200
            amber_soft: Color32::from_rgb(255, 245, 230),      // #FFF5E6
            orange: Color32::from_rgb(255, 149, 0),            // #FF9500
            seg_bg: Color32::from_rgba_unmultiplied(118, 118, 128, 30),
        }
    }

    /// Exact tokens from netrouteguard-v3-ui.html (macOS Sequoia Dark)
    pub fn dark() -> Self {
        Self {
            dark: true,
            canvas: Color32::from_rgb(22, 22, 25),             // #161619
            sidebar: Color32::from_rgb(36, 36, 41),            // #242429
            toolbar: Color32::from_rgb(30, 30, 34),            // #1E1E22
            card: Color32::from_rgb(37, 37, 42),               // #25252A
            card_border: Color32::from_rgba_unmultiplied(255, 255, 255, 24),
            table_head: Color32::from_rgb(42, 42, 48),         // #2A2A30
            subtle_bg: Color32::from_rgb(34, 34, 38),          // #222226
            hover_bg: Color32::from_rgb(44, 44, 50),           // #2C2C32
            text_primary: Color32::from_rgb(242, 242, 247),    // #F2F2F7
            text_secondary: Color32::from_rgb(161, 161, 166),  // #A1A1A6
            text_muted: Color32::from_rgb(124, 124, 130),      // #7C7C82
            divider: Color32::from_rgba_unmultiplied(255, 255, 255, 24),
            blue: Color32::from_rgb(10, 132, 255),             // #0A84FF
            blue_soft: Color32::from_rgb(24, 48, 78),          // opaque avoids glow gamma washout
            green: Color32::from_rgb(76, 217, 100),            // #4CD964
            green_soft: Color32::from_rgb(23, 52, 34),
            green_border: Color32::from_rgb(44, 96, 62),
            red: Color32::from_rgb(255, 123, 114),             // #FF7B72
            red_dot: Color32::from_rgb(255, 69, 58),           // #FF453A
            red_soft: Color32::from_rgb(56, 29, 31),
            red_soft_strong: Color32::from_rgb(74, 34, 37),
            red_border: Color32::from_rgb(122, 49, 52),
            amber: Color32::from_rgb(255, 179, 64),            // #FFB340
            amber_soft: Color32::from_rgb(58, 42, 20),
            orange: Color32::from_rgb(255, 159, 10),
            seg_bg: Color32::from_rgba_unmultiplied(118, 118, 128, 72),
        }
    }

    pub fn tint(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 48 } else { 28 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }

    pub fn strong_tint(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 74 } else { 44 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name(Arc::from("bold"))
}

pub fn bold_text(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text)
        .family(bold_family())
        .size(size)
        .color(color)
}

pub fn body_text(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text).size(size).color(color)
}

pub fn mono_text(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text)
        .family(FontFamily::Monospace)
        .size(size)
        .color(color)
}

pub fn setup_fonts_and_style(ctx: &egui::Context, dark: bool) {
    let mut fonts = egui::FontDefinitions::default();

    let reg_candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
    ];
    let bold_candidates = [
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\msyhbd.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
    ];
    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaCode.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ];

    for p in reg_candidates {
        if let Ok(bytes) = fs::read(p) {
            fonts
                .font_data
                .insert("cjk_reg".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk_reg".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk_reg".to_owned());
            break;
        }
    }

    for p in bold_candidates {
        if let Ok(bytes) = fs::read(p) {
            fonts
                .font_data
                .insert("cjk_bold".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .insert(bold_family(), vec!["cjk_bold".to_owned()]);
            break;
        }
    }

    for p in mono_candidates {
        if let Ok(bytes) = fs::read(p) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "win_mono".to_owned());
            break;
        }
    }

    let emoji_candidates = [r"C:\Windows\Fonts\seguiemj.ttf"];
    for p in emoji_candidates {
        if let Ok(bytes) = fs::read(p) {
            fonts
                .font_data
                .insert("win_emoji".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("win_emoji".to_owned());
            fonts
                .families
                .entry(bold_family())
                .or_default()
                .push("win_emoji".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
    apply_theme(ctx, dark);
}

pub fn apply_theme(ctx: &egui::Context, dark: bool) {
    let t = Theme::get(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = t.canvas;
    visuals.window_fill = t.card;
    visuals.extreme_bg_color = t.card;
    visuals.faint_bg_color = t.subtle_bg;
    visuals.override_text_color = Some(t.text_primary);
    visuals.window_rounding = Rounding::same(12.0);
    visuals.window_stroke = Stroke::new(1.0_f32, t.card_border);

    visuals.selection.bg_fill = t.blue_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, t.blue);

    visuals.widgets.noninteractive.bg_fill = t.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, t.divider);
    visuals.widgets.noninteractive.rounding = Rounding::same(7.0);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);

    visuals.widgets.inactive.bg_fill = t.card;
    visuals.widgets.inactive.weak_bg_fill = t.card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, t.card_border);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);

    visuals.widgets.hovered.bg_fill = t.hover_bg;
    visuals.widgets.hovered.weak_bg_fill = t.hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, t.blue);
    visuals.widgets.hovered.rounding = Rounding::same(7.0);

    visuals.widgets.active.bg_fill = t.blue_soft;
    visuals.widgets.active.weak_bg_fill = t.blue_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, t.blue);
    visuals.widgets.active.rounding = Rounding::same(7.0);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.scroll.bar_width = 6.0;
    ctx.set_style(style);
}
