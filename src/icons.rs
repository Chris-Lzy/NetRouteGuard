use eframe::egui::{self, epaint::PathShape, Color32, Painter, Pos2, Rect, Rounding, Sense, Stroke, Vec2};
use std::f32::consts::PI;

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    ShieldCheck,
    Globe,
    AppGrid,
    Activity,
    Sliders,
    Bolt,
    Paperplane,
    Sparkles,
    Search,
    Refresh,
    Plus,
    Trash,
    Folder,
    Restart,
    Shortcut,
    ClockBackup,
    CheckCircle,
    Warning,
    XCircle,
    Sun,
    Moon,
    Help,
    Wifi,
    Terminal,
    ChevronRight,
    Close,
}

fn arc_points(center: Pos2, radius: f32, start_deg: f32, end_deg: f32, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let rad = (start_deg + (end_deg - start_deg) * t) * PI / 180.0;
            Pos2::new(center.x + radius * rad.cos(), center.y + radius * rad.sin())
        })
        .collect()
}

pub fn draw_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let sw = (s * 0.095).clamp(1.3, 2.6);
    let stroke = Stroke::new(sw, color);
    let p = |dx: f32, dy: f32| Pos2::new(c.x + dx * s, c.y + dy * s);

    match icon {
        Icon::ShieldCheck => {
            let pts = vec![
                p(0.0, -0.40),
                p(0.34, -0.26),
                p(0.32, 0.06),
                p(0.20, 0.27),
                p(0.0, 0.41),
                p(-0.20, 0.27),
                p(-0.32, 0.06),
                p(-0.34, -0.26),
            ];
            painter.add(PathShape::closed_line(pts, stroke));
            let check = vec![p(-0.14, 0.01), p(-0.03, 0.12), p(0.16, -0.10)];
            painter.add(PathShape::line(check, stroke));
        }
        Icon::Globe => {
            let r = s * 0.37;
            painter.circle_stroke(c, r, stroke);
            painter.line_segment([p(-0.37, 0.0), p(0.37, 0.0)], stroke);
            // Curved vertical meridians
            let mut left_m = Vec::with_capacity(13);
            let mut right_m = Vec::with_capacity(13);
            for i in 0..=12 {
                let a = -PI / 2.0 + PI * (i as f32 / 12.0);
                let y = a.sin() * 0.37;
                let x = a.cos() * 0.18;
                left_m.push(p(-x, y));
                right_m.push(p(x, y));
            }
            painter.add(PathShape::line(left_m, Stroke::new(sw * 0.85, color)));
            painter.add(PathShape::line(right_m, Stroke::new(sw * 0.85, color)));
        }
        Icon::AppGrid => {
            let gap = s * 0.06;
            let cell = s * 0.29;
            let rr = Rounding::same(cell * 0.28);
            let offsets = [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)];
            for (ox, oy) in offsets {
                let x = c.x + if ox < 0.0 { -(gap * 0.5 + cell) } else { gap * 0.5 };
                let y = c.y + if oy < 0.0 { -(gap * 0.5 + cell) } else { gap * 0.5 };
                let r = Rect::from_min_size(Pos2::new(x, y), Vec2::splat(cell));
                painter.rect_stroke(r, rr, stroke);
            }
        }
        Icon::Activity => {
            let pts = vec![
                p(-0.40, 0.04),
                p(-0.22, 0.04),
                p(-0.12, -0.26),
                p(0.02, 0.28),
                p(0.16, -0.14),
                p(0.24, 0.04),
                p(0.40, 0.04),
            ];
            painter.add(PathShape::line(pts, stroke));
        }
        Icon::Sliders => {
            let ys = [-0.24, 0.0, 0.24];
            let knobs = [-0.14, 0.16, -0.04];
            for (&y, &kx) in ys.iter().zip(knobs.iter()) {
                painter.line_segment([p(-0.38, y), p(0.38, y)], Stroke::new(sw * 0.85, color));
                painter.circle_filled(p(kx, y), s * 0.078, color);
            }
        }
        Icon::Bolt => {
            let pts = vec![
                p(0.06, -0.40),
                p(-0.26, 0.05),
                p(-0.02, 0.05),
                p(-0.08, 0.40),
                p(0.26, -0.05),
                p(0.02, -0.05),
            ];
            painter.add(PathShape::convex_polygon(pts, color, Stroke::NONE));
        }
        Icon::Paperplane => {
            let pts = vec![
                p(0.36, -0.34),
                p(-0.38, -0.04),
                p(-0.06, 0.08),
                p(0.06, 0.38),
            ];
            painter.add(PathShape::closed_line(pts, stroke));
            painter.line_segment([p(-0.06, 0.08), p(0.34, -0.32)], Stroke::new(sw * 0.85, color));
        }
        Icon::Sparkles => {
            let star = vec![
                p(-0.06, -0.38),
                p(0.02, -0.12),
                p(0.28, -0.04),
                p(0.02, 0.04),
                p(-0.06, 0.30),
                p(-0.14, 0.04),
                p(-0.40, -0.04),
                p(-0.14, -0.12),
            ];
            painter.add(PathShape::closed_line(star, stroke));
            painter.line_segment([p(0.26, 0.16), p(0.26, 0.36)], Stroke::new(sw * 0.85, color));
            painter.line_segment([p(0.16, 0.26), p(0.36, 0.26)], Stroke::new(sw * 0.85, color));
        }
        Icon::Search => {
            painter.circle_stroke(p(-0.07, -0.07), s * 0.24, stroke);
            painter.line_segment([p(0.10, 0.10), p(0.34, 0.34)], stroke);
        }
        Icon::Refresh => {
            let pts = arc_points(c, s * 0.31, -40.0, 260.0, 20);
            painter.add(PathShape::line(pts, stroke));
            let tip = p(0.24, -0.20);
            painter.line_segment([tip, p(0.26, -0.36)], stroke);
            painter.line_segment([tip, p(0.08, -0.22)], stroke);
        }
        Icon::Plus => {
            painter.line_segment([p(-0.28, 0.0), p(0.28, 0.0)], stroke);
            painter.line_segment([p(0.0, -0.28), p(0.0, 0.28)], stroke);
        }
        Icon::Trash => {
            painter.line_segment([p(-0.30, -0.20), p(0.30, -0.20)], stroke);
            painter.line_segment([p(-0.12, -0.20), p(-0.10, -0.32)], stroke);
            painter.line_segment([p(-0.10, -0.32), p(0.10, -0.32)], stroke);
            painter.line_segment([p(0.10, -0.32), p(0.12, -0.20)], stroke);
            let body = vec![
                p(-0.22, -0.20),
                p(-0.18, 0.34),
                p(0.18, 0.34),
                p(0.22, -0.20),
            ];
            painter.add(PathShape::line(body, stroke));
            painter.line_segment([p(-0.07, -0.06), p(-0.06, 0.20)], Stroke::new(sw * 0.85, color));
            painter.line_segment([p(0.07, -0.06), p(0.06, 0.20)], Stroke::new(sw * 0.85, color));
        }
        Icon::Folder => {
            let pts = vec![
                p(-0.36, -0.26),
                p(-0.10, -0.26),
                p(-0.02, -0.16),
                p(0.36, -0.16),
                p(0.36, 0.28),
                p(-0.36, 0.28),
            ];
            painter.add(PathShape::closed_line(pts, stroke));
        }
        Icon::Restart => {
            let pts = arc_points(c, s * 0.31, 30.0, 315.0, 20);
            painter.add(PathShape::line(pts, stroke));
            let tip = p(0.23, -0.21);
            painter.line_segment([tip, p(0.28, -0.04)], stroke);
            painter.line_segment([tip, p(0.08, -0.19)], stroke);
            painter.circle_filled(c, s * 0.065, color);
        }
        Icon::Shortcut => {
            let box_pts = vec![
                p(0.04, -0.28),
                p(-0.30, -0.28),
                p(-0.30, 0.30),
                p(0.28, 0.30),
                p(0.28, -0.04),
            ];
            painter.add(PathShape::line(box_pts, stroke));
            painter.line_segment([p(-0.04, 0.04), p(0.32, -0.32)], stroke);
            painter.line_segment([p(0.14, -0.32), p(0.32, -0.32)], stroke);
            painter.line_segment([p(0.32, -0.32), p(0.32, -0.14)], stroke);
        }
        Icon::ClockBackup => {
            let pts = arc_points(c, s * 0.33, -155.0, 145.0, 22);
            painter.add(PathShape::line(pts, stroke));
            let tip = p(-0.30, -0.14);
            painter.line_segment([tip, p(-0.34, -0.30)], stroke);
            painter.line_segment([tip, p(-0.14, -0.18)], stroke);
            painter.line_segment([p(0.0, -0.16), p(0.0, 0.02)], stroke);
            painter.line_segment([p(0.0, 0.02), p(0.14, 0.10)], stroke);
        }
        Icon::CheckCircle => {
            painter.circle_stroke(c, s * 0.36, stroke);
            let check = vec![p(-0.15, 0.01), p(-0.03, 0.13), p(0.17, -0.11)];
            painter.add(PathShape::line(check, stroke));
        }
        Icon::Warning => {
            let tri = vec![p(0.0, -0.36), p(0.37, 0.32), p(-0.37, 0.32)];
            painter.add(PathShape::closed_line(tri, stroke));
            painter.line_segment([p(0.0, -0.12), p(0.0, 0.10)], stroke);
            painter.circle_filled(p(0.0, 0.21), s * 0.042, color);
        }
        Icon::XCircle => {
            painter.circle_stroke(c, s * 0.36, stroke);
            painter.line_segment([p(-0.14, -0.14), p(0.14, 0.14)], stroke);
            painter.line_segment([p(0.14, -0.14), p(-0.14, 0.14)], stroke);
        }
        Icon::Sun => {
            painter.circle_stroke(c, s * 0.17, stroke);
            for i in 0..8 {
                let rad = (i as f32) * PI / 4.0;
                let a = Pos2::new(c.x + rad.cos() * s * 0.27, c.y + rad.sin() * s * 0.27);
                let b = Pos2::new(c.x + rad.cos() * s * 0.39, c.y + rad.sin() * s * 0.39);
                painter.line_segment([a, b], stroke);
            }
        }
        Icon::Moon => {
            let outer = arc_points(c, s * 0.34, -55.0, 215.0, 18);
            let inner = arc_points(p(0.12, -0.10), s * 0.26, 175.0, -35.0, 14);
            let mut pts = outer;
            pts.extend(inner);
            painter.add(PathShape::closed_line(pts, stroke));
        }
        Icon::Help => {
            painter.circle_stroke(c, s * 0.37, stroke);
            let mut q_arc = arc_points(p(0.0, -0.09), s * 0.11, -170.0, 50.0, 10);
            q_arc.push(p(0.0, 0.08));
            painter.add(PathShape::line(q_arc, stroke));
            painter.circle_filled(p(0.0, 0.20), s * 0.042, color);
        }
        Icon::Wifi => {
            let origin = p(0.0, 0.26);
            for r_fac in [0.56, 0.37, 0.19] {
                let pts = arc_points(origin, s * r_fac, -135.0, -45.0, 12);
                painter.add(PathShape::line(pts, stroke));
            }
            painter.circle_filled(p(0.0, 0.27), s * 0.055, color);
        }
        Icon::Terminal => {
            let r = Rect::from_center_size(c, Vec2::new(s * 0.74, s * 0.60));
            painter.rect_stroke(r, Rounding::same(s * 0.12), stroke);
            let chev = vec![p(-0.22, -0.11), p(-0.08, 0.0), p(-0.22, 0.11)];
            painter.add(PathShape::line(chev, stroke));
            painter.line_segment([p(0.0, 0.12), p(0.20, 0.12)], stroke);
        }
        Icon::ChevronRight => {
            let pts = vec![p(-0.12, -0.24), p(0.14, 0.0), p(-0.12, 0.24)];
            painter.add(PathShape::line(pts, stroke));
        }
        Icon::Close => {
            painter.line_segment([p(-0.22, -0.22), p(0.22, 0.22)], stroke);
            painter.line_segment([p(0.22, -0.22), p(-0.22, 0.22)], stroke);
        }
    }
}

pub fn paint_icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        draw_icon(ui.painter(), rect, icon, color);
    }
    resp
}

pub fn draw_squircle_badge(ui: &mut egui::Ui, icon: Icon, bg: Color32, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let rounding = Rounding::same(size * 0.26);
        painter.rect_filled(rect, rounding, bg);
        // Subtle Apple top sheen
        let top_half = Rect::from_min_max(rect.min, Pos2::new(rect.max.x, rect.center().y));
        painter.rect_filled(
            top_half,
            Rounding {
                nw: size * 0.26,
                ne: size * 0.26,
                sw: 0.0,
                se: 0.0,
            },
            Color32::from_rgba_unmultiplied(255, 255, 255, 24),
        );
        let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(size * 0.58));
        draw_icon(painter, icon_rect, icon, Color32::WHITE);
    }
    resp
}
