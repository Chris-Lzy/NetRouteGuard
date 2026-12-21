use crate::theme::{self, Theme};
use eframe::egui::{self, Color32, CursorIcon, Frame, Margin, Rounding, Sense, Stroke, Vec2};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Default,
    Primary,
    Danger,
    Ghost,
}

#[derive(Clone)]
pub struct Toast {
    pub msg: String,
    pub is_error: bool,
    pub created_at: Instant,
}

pub fn mac_button(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    kind: BtnKind,
    small: bool,
) -> egui::Response {
    let height = if small { 24.0 } else { 28.0 };
    let pad_x = if small { 9.0 } else { 12.0 };
    let font_size = if small { 11.5 } else { 12.0 };

    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(font_size),
        Color32::WHITE,
    );
    let desired = Vec2::new(galley.size().x + pad_x * 2.0, height);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    let (fill, stroke, text_color) = match kind {
        BtnKind::Primary => {
            let f = if resp.hovered() {
                Color32::from_rgb(0, 102, 214)
            } else {
                theme.blue
            };
            (f, Stroke::new(1.0_f32, f), Color32::WHITE)
        }
        BtnKind::Danger => {
            let f = theme.red_soft_strong;
            (f, Stroke::new(1.0_f32, theme.red_border), theme.red)
        }
        BtnKind::Ghost => {
            let f = if resp.hovered() {
                theme.seg_bg
            } else {
                Color32::TRANSPARENT
            };
            (f, Stroke::NONE, if resp.hovered() { theme.text_primary } else { theme.text_secondary })
        }
        BtnKind::Default => {
            let f = if resp.hovered() {
                theme.hover_bg
            } else {
                theme.card
            };
            (f, Stroke::new(1.0_f32, theme.card_border), theme.text_primary)
        }
    };

    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(if small { 6.0 } else { 7.0 }), fill);
    if stroke.width > 0.0 {
        p.rect_stroke(rect, Rounding::same(if small { 6.0 } else { 7.0 }), stroke);
    }
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(font_size),
        text_color,
    );
    resp
}

pub fn mac_text_button_colored(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    color: Color32,
) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(11.5),
        color,
    );
    let desired = Vec2::new(galley.size().x + 14.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter()
            .rect_filled(rect, Rounding::same(6.0), theme.tint(color));
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        color,
    );
    resp
}

pub fn pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(11.5),
        fg,
    );
    let size = Vec2::new(galley.size().x + 16.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(10.0), bg);
    ui.painter()
        .rect_stroke(rect, Rounding::same(10.0), Stroke::new(1.0_f32, border));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(11.5),
        fg,
    );
}

pub fn mac_switch(ui: &mut egui::Ui, on: &mut bool, accent: Color32, off_bg: Color32) -> egui::Response {
    let desired = Vec2::new(32.0, 18.0);
    let (rect, mut resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on { accent } else { off_bg };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(9.0), bg);
    let knob_x = egui::lerp((rect.left() + 9.0)..=(rect.right() - 9.0), t);
    let center = egui::pos2(knob_x, rect.center().y);
    p.circle_filled(center, 7.0, Color32::WHITE);
    resp
}

pub fn mac_segmented<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    theme: &Theme,
    current: &mut T,
    items: &[(T, &str)],
    small: bool,
) -> bool {
    let mut changed = false;
    let h = if small { 22.0 } else { 26.0 };
    let font = if small { 11.5 } else { 12.0 };
    Frame::none()
        .fill(theme.seg_bg)
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(2.0))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.horizontal(|ui| {
                for &(val, label) in items {
                    let active = *current == val;
                    let galley = ui.painter().layout_no_wrap(
                        label.to_string(),
                        egui::FontId::proportional(font),
                        theme.text_primary,
                    );
                    let w = galley.size().x + if small { 16.0 } else { 20.0 };
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    if active {
                        let bg = if theme.dark {
                            Color32::from_rgb(58, 58, 64)
                        } else {
                            Color32::WHITE
                        };
                        ui.painter().rect_filled(rect, Rounding::same(6.0), bg);
                        ui.painter().rect_stroke(
                            rect,
                            Rounding::same(6.0),
                            Stroke::new(0.5_f32, theme.card_border),
                        );
                    }
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        label,
                        egui::FontId::proportional(font),
                        if active {
                            theme.text_primary
                        } else {
                            theme.text_secondary
                        },
                    );
                    if resp.clicked() && !active {
                        *current = val;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Inline Direct | Proxy segmented toggle with green/blue active tint matching the HTML.
pub fn mode_segmented(ui: &mut egui::Ui, theme: &Theme, is_proxy: bool) -> Option<bool> {
    let mut picked = None;
    Frame::none()
        .fill(theme.seg_bg)
        .rounding(Rounding::same(7.0))
        .inner_margin(Margin::same(2.0))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.horizontal(|ui| {
                for (val, label) in [(false, "直连"), (true, "代理")] {
                    let active = is_proxy == val;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(44.0, 22.0), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    let fg = if active {
                        if val { theme.blue } else { theme.green }
                    } else {
                        theme.text_secondary
                    };
                    if active {
                        let bg = if val { theme.blue_soft } else { theme.green_soft };
                        let brd = if val {
                            Color32::from_rgba_unmultiplied(0, 122, 255, 70)
                        } else {
                            theme.green_border
                        };
                        ui.painter().rect_filled(rect, Rounding::same(5.5), bg);
                        ui.painter().rect_stroke(rect, Rounding::same(5.5), Stroke::new(1.0_f32, brd));
                    }
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        label,
                        egui::FontId::proportional(11.5),
                        fg,
                    );
                    if resp.clicked() && !active {
                        picked = Some(val);
                    }
                }
            });
        });
    picked
}

pub fn draw_toast(ctx: &egui::Context, theme: &Theme, toast: &Option<Toast>) {
    let Some(t) = toast else {
        return;
    };
    if t.created_at.elapsed().as_secs_f32() > 3.2 {
        return;
    }
    let bg = if t.is_error {
        theme.red_dot
    } else if theme.dark {
        Color32::from_rgba_unmultiplied(242, 242, 247, 242)
    } else {
        Color32::from_rgba_unmultiplied(29, 29, 31, 236)
    };
    let fg = if !t.is_error && theme.dark {
        Color32::from_rgb(29, 29, 31)
    } else {
        Color32::WHITE
    };

    egui::Area::new(egui::Id::new("nrg_toast"))
        .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -22.0))
        .interactable(false)
        .show(ctx, |ui| {
            Frame::none()
                .fill(bg)
                .rounding(Rounding::same(18.0))
                .inner_margin(Margin::symmetric(16.0, 7.0))
                .show(ui, |ui| {
                    ui.label(theme::body_text(&t.msg, 12.0, fg));
                });
        });
    ctx.request_repaint_after(std::time::Duration::from_millis(200));
}

pub fn mac_button_icon(
    ui: &mut egui::Ui,
    theme: &Theme,
    icon: crate::icons::Icon,
    label: &str,
    full_width: bool,
) -> egui::Response {
    let font_size = 11.5;
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(font_size),
        theme.text_primary,
    );
    let icon_sz = 12.5;
    let gap = 5.0;
    let content_w = icon_sz + gap + galley.size().x;
    let width = if full_width {
        ui.available_width().max(content_w + 16.0)
    } else {
        content_w + 20.0
    };
    let height = if full_width { 26.0 } else { 24.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let fill = if resp.hovered() { theme.hover_bg } else { theme.card };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), fill);
    p.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, theme.card_border));
    let start_x = rect.center().x - content_w * 0.5;
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(start_x + icon_sz * 0.5, rect.center().y),
        Vec2::splat(icon_sz),
    );
    crate::icons::draw_icon(p, icon_rect, icon, theme.text_primary);
    p.text(
        egui::pos2(start_x + icon_sz + gap, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(font_size),
        theme.text_primary,
    );
    resp
}

/// Custom macOS HTML-style dropdown select (blue-tinted for active subscription column!).
pub fn mac_select_box(
    ui: &mut egui::Ui,
    theme: &Theme,
    id: impl std::hash::Hash,
    width: f32,
    selected: &str,
    options: &[String],
    active_tint: bool,
) -> Option<String> {
    let mut picked = None;
    let height = 28.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width.max(80.0), height), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let popup_id = ui.make_persistent_id(id);
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(popup_id));
    }
    let bg = if active_tint {
        theme.blue_soft
    } else if resp.hovered() {
        theme.hover_bg
    } else {
        theme.card
    };
    let accent_fg = if theme.dark {
        Color32::from_rgb(110, 185, 255)
    } else {
        theme.blue
    };
    let fg = if active_tint {
        accent_fg
    } else {
        theme.text_primary
    };
    let border = if active_tint {
        if theme.dark {
            Color32::from_rgb(46, 98, 160)
        } else {
            Color32::from_rgba_unmultiplied(0, 122, 255, 68)
        }
    } else if resp.hovered() {
        theme.blue
    } else {
        theme.card_border
    };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(7.0), bg);
    p.rect_stroke(rect, Rounding::same(7.0), Stroke::new(1.0_f32, border));

    let text_rect = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 9.0, rect.top()),
        egui::pos2(rect.right() - 24.0, rect.bottom()),
    );
    let shown = ellipsize_text(selected, ((text_rect.width() / 8.0).max(6.0)) as usize);
    p.with_clip_rect(text_rect).text(
        egui::pos2(text_rect.left(), rect.center().y),
        egui::Align2::LEFT_CENTER,
        shown,
        egui::FontId::proportional(12.0),
        fg,
    );
    let chev_rect = egui::Rect::from_center_size(
        egui::pos2(rect.right() - 12.0, rect.center().y),
        Vec2::splat(12.0),
    );
    crate::icons::draw_icon(p, chev_rect, crate::icons::Icon::ChevronDown, if active_tint { accent_fg } else { theme.text_secondary });

    egui::popup::popup_below_widget(
        ui,
        popup_id,
        &resp,
        egui::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_min_width(width.max(150.0));
            egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                for opt in options {
                    let is_sel = opt == selected;
                    if ui.selectable_label(is_sel, opt).clicked() {
                        if !is_sel {
                            picked = Some(opt.clone());
                        }
                        ui.memory_mut(|m| m.close_popup());
                    }
                }
            });
        },
    );
    picked
}

pub fn mac_button_full(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    kind: BtnKind,
) -> egui::Response {
    let width = ui.available_width().max(60.0);
    let height = 26.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let (fill, stroke, text_color) = match kind {
        BtnKind::Primary => {
            let f = if resp.hovered() {
                Color32::from_rgb(0, 102, 214)
            } else {
                theme.blue
            };
            (f, Stroke::new(1.0_f32, f), Color32::WHITE)
        }
        _ => {
            let f = if resp.hovered() {
                theme.hover_bg
            } else {
                theme.card
            };
            (f, Stroke::new(1.0_f32, theme.card_border), theme.text_primary)
        }
    };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), fill);
    p.rect_stroke(rect, Rounding::same(6.0), stroke);
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        text_color,
    );
    resp
}

pub fn ellipsize_text(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars <= 3 {
        s.to_string()
    } else {
        let head: String = chars[..max_chars - 1].iter().collect();
        format!("{head}…")
    }
}

pub fn glyph_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(6.0), bg);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::new(10.5, theme::bold_family()),
        fg,
    );
}

pub fn mac_input(
    ui: &mut egui::Ui,
    theme: &Theme,
    text: &mut String,
    hint: &str,
    width: f32,
    password: bool,
) -> egui::Response {
    let id = ui.next_auto_id().with("mac_in");
    let had_focus = ui.memory(|m| m.has_focus(id));
    let stroke_color = if had_focus {
        theme.blue
    } else if theme.dark {
        Color32::from_rgba_unmultiplied(255, 255, 255, 38)
    } else {
        Color32::from_rgba_unmultiplied(0, 0, 0, 34)
    };
    let mut inner_resp: Option<egui::Response> = None;
    Frame::none()
        .fill(theme.card)
        .stroke(Stroke::new(1.0_f32, stroke_color))
        .rounding(Rounding::same(7.0))
        .inner_margin(Margin::symmetric(9.0, 5.0))
        .show(ui, |ui| {
            let te = egui::TextEdit::singleline(text)
                .id(id)
                .frame(false)
                .password(password)
                .hint_text(hint)
                .desired_width((width - 18.0).max(40.0));
            inner_resp = Some(ui.add(te));
        });
    inner_resp.expect("mac_input inner response")
}
