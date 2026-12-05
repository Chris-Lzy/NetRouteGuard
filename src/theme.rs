use eframe::egui::{self, Color32, FontFamily, RichText, Rounding, Stroke, Vec2};
use std::fs;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    pub canvas: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card_border: Color32,
    pub subtle_bg: Color32,
    pub hover_bg: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub divider: Color32,
    // Apple System Semantic Palette
    pub blue: Color32,
    pub green: Color32,
    pub orange: Color32,
    pub red: Color32,
    pub indigo: Color32,
    pub teal: Color32,
}

impl Theme {
    pub fn get(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    pub fn light() -> Self {
        Self {
            dark: false,
            canvas: Color32::from_rgb(244, 246, 250),       // #F4F6FA
            sidebar: Color32::from_rgb(236, 240, 246),      // #ECF0F6
            card: Color32::from_rgb(255, 255, 255),         // #FFFFFF
            card_border: Color32::from_rgb(229, 233, 242),  // #E5E9F2
            subtle_bg: Color32::from_rgb(242, 244, 248),    // #F2F4F8
            hover_bg: Color32::from_rgb(232, 237, 246),     // #E8EDF6
            text_primary: Color32::from_rgb(22, 27, 38),    // #161B26
            text_secondary: Color32::from_rgb(94, 104, 123),// #5E687B
            text_muted: Color32::from_rgb(142, 151, 168),   // #8E97A8
            divider: Color32::from_rgb(232, 236, 243),      // #E8ECF3
            blue: Color32::from_rgb(0, 122, 255),           // #007AFF
            green: Color32::from_rgb(52, 199, 89),          // #34C759
            orange: Color32::from_rgb(255, 149, 0),         // #FF9500
            red: Color32::from_rgb(255, 59, 48),            // #FF3B30
            indigo: Color32::from_rgb(88, 86, 214),         // #5856D6
            teal: Color32::from_rgb(48, 176, 199),          // #30B0C7
        }
    }

    pub fn dark() -> Self {
        Self {
            dark: true,
            canvas: Color32::from_rgb(17, 19, 24),          // #111318
            sidebar: Color32::from_rgb(22, 25, 32),         // #161920
            card: Color32::from_rgb(28, 32, 41),            // #1C2029
            card_border: Color32::from_rgb(41, 47, 61),     // #292F3D
            subtle_bg: Color32::from_rgb(36, 41, 54),       // #242936
            hover_bg: Color32::from_rgb(44, 51, 68),        // #2C3344
            text_primary: Color32::from_rgb(243, 245, 249), // #F3F5F9
            text_secondary: Color32::from_rgb(156, 165, 184), // #9CA5B8
            text_muted: Color32::from_rgb(110, 119, 139),   // #6E778B
            divider: Color32::from_rgb(40, 46, 60),         // #282E3C
            blue: Color32::from_rgb(10, 132, 255),          // #0A84FF
            green: Color32::from_rgb(48, 209, 88),          // #30D158
            orange: Color32::from_rgb(255, 159, 10),        // #FF9F0A
            red: Color32::from_rgb(255, 69, 58),            // #FF453A
            indigo: Color32::from_rgb(94, 92, 230),         // #5E5CE6
            teal: Color32::from_rgb(64, 200, 224),          // #40C8E0
        }
    }

    pub fn tint(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 48 } else { 30 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }

    pub fn strong_tint(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 74 } else { 46 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }

    /// Readable semantic foreground color for text/badges in light/dark mode
    pub fn readable(&self, color: Color32) -> Color32 {
        if self.dark {
            color
        } else if color == self.green {
            Color32::from_rgb(24, 148, 66)
        } else if color == self.orange {
            Color32::from_rgb(198, 104, 0)
        } else if color == self.teal {
            Color32::from_rgb(16, 128, 150)
        } else {
            color
        }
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

pub fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let regular_candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
    ];
    let mut regular_loaded = false;
    for path in regular_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                "msyh".to_string(),
                egui::FontData::from_owned(bytes).into(),
            );
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "msyh".to_string());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("msyh".to_string());
            regular_loaded = true;
            break;
        }
    }

    let bold_candidates = [
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\msyhbd.ttf",
    ];
    let mut bold_loaded = false;
    for path in bold_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                "msyhbd".to_string(),
                egui::FontData::from_owned(bytes).into(),
            );
            fonts
                .families
                .entry(bold_family())
                .or_default()
                .push("msyhbd".to_string());
            if regular_loaded {
                fonts
                    .families
                    .entry(bold_family())
                    .or_default()
                    .push("msyh".to_string());
            }
            bold_loaded = true;
            break;
        }
    }
    if !bold_loaded && regular_loaded {
        fonts
            .families
            .entry(bold_family())
            .or_default()
            .push("msyh".to_string());
    }

    ctx.set_fonts(fonts);
}

pub fn apply_visuals(ctx: &egui::Context, dark: bool) {
    let t = Theme::get(dark);
    let mut style = (*ctx.style()).clone();

    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(16.0);
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.handle_min_length = 28.0;

    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = t.canvas;
    visuals.window_fill = t.card;
    visuals.extreme_bg_color = t.subtle_bg;
    visuals.faint_bg_color = t.subtle_bg;
    visuals.window_rounding = Rounding::same(20.0);
    visuals.window_stroke = Stroke::new(1.0_f32, t.card_border);
    visuals.override_text_color = Some(t.text_primary);
    visuals.selection.bg_fill = t.strong_tint(t.blue);
    visuals.selection.stroke = Stroke::new(1.0_f32, t.blue);

    visuals.widgets.noninteractive.bg_fill = t.card;
    visuals.widgets.noninteractive.weak_bg_fill = t.subtle_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, t.divider);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.noninteractive.rounding = Rounding::same(12.0);

    visuals.widgets.inactive.bg_fill = t.subtle_bg;
    visuals.widgets.inactive.weak_bg_fill = t.subtle_bg;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, t.card_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.inactive.rounding = Rounding::same(12.0);

    visuals.widgets.hovered.bg_fill = t.hover_bg;
    visuals.widgets.hovered.weak_bg_fill = t.hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, t.blue);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.hovered.rounding = Rounding::same(12.0);

    visuals.widgets.active.bg_fill = t.strong_tint(t.blue);
    visuals.widgets.active.weak_bg_fill = t.strong_tint(t.blue);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, t.blue);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.active.rounding = Rounding::same(12.0);

    style.visuals = visuals;
    ctx.set_style(style);
}
