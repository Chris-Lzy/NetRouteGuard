use crate::core;
use crate::icons::{self, Icon};
use crate::theme::{self, Theme};
use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Id, Layout, Margin, Pos2, Rect, Response, RichText,
    Rounding, Sense, Stroke, TextEdit, Vec2,
};
use std::time::Instant;

#[derive(Clone, Copy)]
pub enum BtnStyle {
    Primary,
    Soft(Color32),
    Secondary,
    DangerSoft,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Success,
    Warning,
    Error,
}

#[derive(Clone)]
pub struct ToastMsg {
    pub text: String,
    pub kind: ToastKind,
    pub created_at: Instant,
}

impl ToastMsg {
    pub fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: ToastKind::Success,
            created_at: Instant::now(),
        }
    }
    pub fn warning(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: ToastKind::Warning,
            created_at: Instant::now(),
        }
    }
    pub fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: ToastKind::Error,
            created_at: Instant::now(),
        }
    }
}

pub fn hyper_card<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    Frame::none()
        .fill(theme.card)
        .stroke(Stroke::new(1.0_f32, theme.card_border))
        .rounding(Rounding::same(18.0))
        .inner_margin(Margin::symmetric(18.0, 16.0))
        .show(ui, add_contents)
}

pub fn hyper_toggle(ui: &mut egui::Ui, on: &mut bool, active_color: Color32) -> Response {
    let desired_size = Vec2::new(46.0, 26.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool(response.id, *on);
        let off_bg = if ui.style().visuals.dark_mode {
            Color32::from_rgb(58, 65, 82)
        } else {
            Color32::from_rgb(212, 218, 229)
        };
        let bg = off_bg.lerp_to_gamma(active_color, how_on);
        let rounding = Rounding::same(rect.height() * 0.5);
        ui.painter().rect_filled(rect, rounding, bg);

        let knob_r = rect.height() * 0.5 - 3.0;
        let x_off = rect.left() + 3.0 + knob_r;
        let x_on = rect.right() - 3.0 - knob_r;
        let cx = egui::lerp(x_off..=x_on, how_on);
        let center = Pos2::new(cx, rect.center().y);
        ui.painter().circle_filled(
            center + Vec2::new(0.0, 1.0),
            knob_r,
            Color32::from_rgba_unmultiplied(0, 0, 0, 24),
        );
        ui.painter().circle_filled(center, knob_r, Color32::WHITE);
    }
    response
}

pub fn hyper_control_tile(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    icon: Icon,
    accent: Color32,
    active: bool,
    title: &str,
    subtitle: &str,
    badge_text: &str,
) -> Response {
    let desired_w = ui.available_width().max(150.0);
    let desired_size = Vec2::new(desired_w, 108.0);
    let (rect, response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let anim = ui.ctx().animate_bool(Id::new(id_salt), active);
        let hovered = response.hovered();
        let bg = if active {
            if hovered {
                accent.lerp_to_gamma(Color32::WHITE, 0.08)
            } else {
                accent
            }
        } else if hovered {
            theme.hover_bg
        } else {
            theme.card
        };

        let border = if active {
            Stroke::NONE
        } else {
            Stroke::new(1.0_f32, if hovered { accent } else { theme.card_border })
        };

        let painter = ui.painter();
        painter.rect(rect, Rounding::same(20.0), bg, border);

        // Top row: circular icon container + right status pill
        let icon_center = Pos2::new(rect.left() + 34.0, rect.top() + 32.0);
        let circle_bg = if active {
            Color32::from_rgba_unmultiplied(255, 255, 255, 56)
        } else {
            theme.tint(accent)
        };
        let icon_fg = if active {
            Color32::WHITE
        } else {
            theme.readable(accent)
        };
        painter.circle_filled(icon_center, 18.0, circle_bg);
        let icon_rect = Rect::from_center_size(icon_center, Vec2::splat(20.0));
        icons::draw_icon(painter, icon_rect, icon, icon_fg);

        // Right top status pill
        if !badge_text.is_empty() {
            let pill_fg = if active {
                Color32::WHITE
            } else {
                theme.text_secondary
            };
            let pill_bg = if active {
                Color32::from_rgba_unmultiplied(255, 255, 255, 42)
            } else {
                theme.subtle_bg
            };
            let galley = painter.layout_no_wrap(
                badge_text.to_string(),
                egui::FontId::new(11.0, theme::bold_family()),
                pill_fg,
            );
            let pill_w = galley.size().x + 16.0;
            let pill_h = 22.0;
            let pill_rect = Rect::from_min_size(
                Pos2::new(rect.right() - 16.0 - pill_w, rect.top() + 21.0),
                Vec2::new(pill_w, pill_h),
            );
            painter.rect_filled(pill_rect, Rounding::same(11.0), pill_bg);
            painter.galley(
                Pos2::new(pill_rect.left() + 8.0, pill_rect.center().y - galley.size().y * 0.5),
                galley,
                pill_fg,
            );
        }

        // Bottom text: Title + Subtitle
        let title_col = if active { Color32::WHITE } else { theme.text_primary };
        let sub_col = if active {
            Color32::from_rgba_unmultiplied(255, 255, 255, 215)
        } else {
            theme.text_secondary
        };

        let title_galley = painter.layout_no_wrap(
            title.to_string(),
            egui::FontId::new(15.0, theme::bold_family()),
            title_col,
        );
        painter.galley(
            Pos2::new(rect.left() + 18.0, rect.bottom() - 48.0),
            title_galley,
            title_col,
        );

        let max_sub_w = (rect.width() - 36.0).max(60.0);
        let sub_galley = painter.layout(
            subtitle.to_string(),
            egui::FontId::proportional(12.0),
            sub_col,
            max_sub_w,
        );
        painter.galley(
            Pos2::new(rect.left() + 18.0, rect.bottom() - 26.0),
            sub_galley,
            sub_col,
        );
        let _ = anim;
    }

    response
}

pub fn hyper_segmented<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    theme: &Theme,
    current: &mut T,
    items: &[(T, &str)],
) -> bool {
    let mut changed = false;
    Frame::none()
        .fill(theme.subtle_bg)
        .stroke(Stroke::new(1.0_f32, theme.card_border))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::same(3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for &(val, label) in items {
                    let selected = *current == val;
                    let fill = if selected { theme.card } else { Color32::TRANSPARENT };
                    let text_col = if selected {
                        theme.blue
                    } else {
                        theme.text_secondary
                    };
                    let btn = egui::Button::new(if selected {
                        theme::bold_text(label, 12.5, text_col)
                    } else {
                        RichText::new(label).size(12.5).color(text_col)
                    })
                    .fill(fill)
                    .stroke(if selected {
                        Stroke::new(1.0_f32, theme.card_border)
                    } else {
                        Stroke::NONE
                    })
                    .rounding(Rounding::same(999.0))
                    .min_size(Vec2::new(0.0, 26.0));
                    let resp = ui.add(btn);
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    if resp.clicked() && !selected {
                        *current = val;
                        changed = true;
                    }
                }
            });
        });
    changed
}

pub fn hyper_pill_button(
    ui: &mut egui::Ui,
    theme: &Theme,
    icon: Option<Icon>,
    label: &str,
    style: BtnStyle,
    enabled: bool,
) -> Response {
    let (bg, fg, border) = match style {
        BtnStyle::Primary => (theme.blue, Color32::WHITE, Stroke::NONE),
        BtnStyle::Soft(c) => (theme.tint(c), theme.readable(c), Stroke::NONE),
        BtnStyle::Secondary => (
            theme.card,
            theme.text_primary,
            Stroke::new(1.0_f32, theme.card_border),
        ),
        BtnStyle::DangerSoft => (theme.tint(theme.red), theme.red, Stroke::NONE),
    };

    let font_id = egui::FontId::new(13.0, theme::bold_family());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id.clone(), fg);
    let icon_w = if icon.is_some() { 20.0 } else { 0.0 };
    let pad_x = 15.0;
    let total_w = pad_x * 2.0 + icon_w + galley.size().x;
    let height = 34.0;

    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(total_w, height), sense);
    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let mut draw_bg = bg;
        let mut draw_fg = fg;
        if !enabled {
            draw_bg = theme.subtle_bg;
            draw_fg = theme.text_muted;
        } else if response.is_pointer_button_down_on() {
            draw_bg = match style {
                BtnStyle::Primary => theme.blue.lerp_to_gamma(Color32::BLACK, 0.14),
                BtnStyle::Soft(c) => theme.strong_tint(c),
                BtnStyle::Secondary => theme.hover_bg,
                BtnStyle::DangerSoft => theme.strong_tint(theme.red),
            };
        } else if response.hovered() {
            draw_bg = match style {
                BtnStyle::Primary => theme.blue.lerp_to_gamma(Color32::WHITE, 0.12),
                BtnStyle::Soft(c) => theme.strong_tint(c),
                BtnStyle::Secondary => theme.hover_bg,
                BtnStyle::DangerSoft => theme.strong_tint(theme.red),
            };
        }

        ui.painter()
            .rect(rect, Rounding::same(999.0), draw_bg, border);

        let mut x = rect.left() + pad_x;
        if let Some(ic) = icon {
            let icon_rect = Rect::from_center_size(Pos2::new(x + 7.5, rect.center().y), Vec2::splat(15.0));
            icons::draw_icon(ui.painter(), icon_rect, ic, draw_fg);
            x += icon_w;
        }
        let text_galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), font_id, draw_fg);
        ui.painter().galley(
            Pos2::new(x, rect.center().y - text_galley.size().y * 0.5),
            text_galley,
            draw_fg,
        );
    }

    response
}

pub fn hyper_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::none()
        .fill(bg)
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(10.0, 3.0))
        .show(ui, |ui| {
            ui.label(theme::bold_text(text, 11.5, fg));
        });
}

pub fn hyper_search_box(
    ui: &mut egui::Ui,
    theme: &Theme,
    text: &mut String,
    placeholder: &str,
    width: f32,
) -> Response {
    let mut inner_resp: Option<Response> = None;
    Frame::none()
        .fill(theme.subtle_bg)
        .stroke(Stroke::new(1.0_f32, theme.card_border))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(12.0, 6.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                icons::paint_icon(ui, Icon::Search, 14.0, theme.text_muted);
                let te_w = if text.is_empty() { width } else { (width - 20.0).max(60.0) };
                let r = ui.add(
                    TextEdit::singleline(text)
                        .frame(false)
                        .hint_text(RichText::new(placeholder).color(theme.text_muted))
                        .desired_width(te_w),
                );
                if !text.is_empty() {
                    let (clr_rect, clr_resp) =
                        ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                    if clr_resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    icons::draw_icon(ui.painter(), clr_rect, Icon::Close, theme.text_muted);
                    if clr_resp.clicked() {
                        text.clear();
                    }
                }
                inner_resp = Some(r);
            });
        });
    inner_resp.unwrap()
}

pub fn draw_route_diagram(ui: &mut egui::Ui, theme: &Theme, diag: &core::DiagResult) {
    let browser_is_proxy = diag.wininet_path.starts_with("走代理");
    let rec_is_direct = diag.recommended_mode == "direct";
    let route_col = if browser_is_proxy { theme.blue } else { theme.green };
    let route_fg = theme.readable(route_col);

    Frame::none()
        .fill(theme.subtle_bg)
        .stroke(Stroke::new(1.0_f32, theme.card_border))
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);

                // Node 1: Your PC
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icons::paint_icon(ui, Icon::AppGrid, 16.0, theme.text_secondary);
                            ui.label(theme::bold_text("你的电脑", 13.0, theme.text_primary));
                        });
                    });

                // Channel Arrow + Pill
                ui.label(RichText::new("——").color(route_fg));
                let ch_icon = if browser_is_proxy { Icon::Paperplane } else { Icon::Bolt };
                let ch_text = if browser_is_proxy {
                    format!("通过代理 {}", if diag.proxy_server.is_empty() { "本机端口" } else { &diag.proxy_server })
                } else {
                    "宽带直连通道".to_string()
                };
                Frame::none()
                    .fill(theme.tint(route_col))
                    .rounding(Rounding::same(999.0))
                    .inner_margin(Margin::symmetric(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            icons::paint_icon(ui, ch_icon, 14.0, route_fg);
                            ui.label(theme::bold_text(ch_text, 12.5, route_fg));
                        });
                    });
                ui.label(RichText::new("——▶").color(route_fg));

                // Node 2: Target Website + Geo
                let ip_txt = diag
                    .ips
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "未解析到 IP".to_string());
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icons::paint_icon(ui, Icon::Globe, 16.0, theme.blue);
                            ui.label(theme::bold_text(
                                format!("{}:{}", diag.host, diag.port),
                                13.0,
                                theme.text_primary,
                            ));
                            hyper_badge(
                                ui,
                                &ip_txt,
                                theme.text_secondary,
                                theme.subtle_bg,
                            );
                            let geo_col = if rec_is_direct { theme.green } else { theme.blue };
                            hyper_badge(
                                ui,
                                &diag.region_label,
                                theme.readable(geo_col),
                                theme.tint(geo_col),
                            );
                        });
                    });
            });
        });
}

pub fn show_toast(ctx: &egui::Context, theme: &Theme, toast: &Option<ToastMsg>) {
    let Some(t) = toast else {
        return;
    };
    let elapsed = t.created_at.elapsed().as_secs_f32();
    if elapsed > 3.6 {
        return;
    }

    let (icon, col) = match t.kind {
        ToastKind::Success => (Icon::CheckCircle, theme.green),
        ToastKind::Warning => (Icon::Warning, theme.orange),
        ToastKind::Error => (Icon::XCircle, theme.red),
    };

    egui::Area::new(Id::new("hyper_toast_area"))
        .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
        .order(egui::Order::Foreground)
        .interactable(false)
        .show(ctx, |ui| {
            let fg_col = theme.readable(col);
            let bg = if theme.dark {
                Color32::from_rgb(36, 42, 54)
            } else {
                Color32::from_rgb(28, 33, 44)
            };
            Frame::none()
                .fill(bg)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 36)))
                .rounding(Rounding::same(999.0))
                .inner_margin(Margin::symmetric(16.0, 9.0))
                .show(ui, |ui| {
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        icons::paint_icon(ui, icon, 16.0, fg_col);
                        ui.label(theme::bold_text(&t.text, 13.0, Color32::WHITE));
                    });
                });
        });
}
