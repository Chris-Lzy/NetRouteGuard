use eframe::egui::{self, epaint::PathShape, Color32, Painter, Pos2, Rect, Rounding, Stroke, Vec2};

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    ShieldCheck,
    CompareArrows,
    ListRules,
    TableGrid,
    CloudUpload,
    Sparkles,
    InfoCircle,
    Search,
    Refresh,
    Plus,
    Trash,
    Sun,
    Moon,
    Copy,
    ExternalLink,
    ChevronDown,
    Lock,
}

pub fn draw_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let sw = (s * 0.095).clamp(1.25, 2.4);
    let stroke = Stroke::new(sw, color);
    let p = |dx: f32, dy: f32| Pos2::new(c.x + dx * s, c.y + dy * s);

    match icon {
        Icon::ShieldCheck => {
            let pts = vec![
                p(0.0, -0.40),
                p(0.34, -0.25),
                p(0.32, 0.06),
                p(0.18, 0.28),
                p(0.0, 0.41),
                p(-0.18, 0.28),
                p(-0.32, 0.06),
                p(-0.34, -0.25),
            ];
            painter.add(PathShape::closed_line(pts, stroke));
            painter.add(PathShape::line(
                vec![p(-0.15, 0.01), p(-0.03, 0.13), p(0.17, -0.10)],
                stroke,
            ));
        }
        Icon::CompareArrows => {
            // Crossing / aligned compare arrows
            painter.line_segment([p(-0.34, -0.18), p(0.32, -0.18)], stroke);
            painter.add(PathShape::line(
                vec![p(0.16, -0.32), p(0.34, -0.18), p(0.16, -0.04)],
                stroke,
            ));
            painter.line_segment([p(0.34, 0.18), p(-0.32, 0.18)], stroke);
            painter.add(PathShape::line(
                vec![p(-0.16, 0.04), p(-0.34, 0.18), p(-0.16, 0.32)],
                stroke,
            ));
        }
        Icon::ListRules => {
            for dy in [-0.24, 0.0, 0.24] {
                painter.circle_filled(p(-0.30, dy), s * 0.055, color);
                painter.line_segment([p(-0.14, dy), p(0.36, dy)], stroke);
            }
        }
        Icon::TableGrid => {
            let r = Rect::from_center_size(c, Vec2::new(s * 0.76, s * 0.66));
            painter.rect_stroke(r, Rounding::same(s * 0.10), stroke);
            painter.line_segment([p(-0.38, -0.08), p(0.38, -0.08)], stroke);
            painter.line_segment([p(-0.11, -0.08), p(-0.11, 0.33)], stroke);
            painter.line_segment([p(0.14, -0.08), p(0.14, 0.33)], stroke);
        }
        Icon::CloudUpload => {
            let pts = vec![
                p(-0.24, 0.22),
                p(-0.34, 0.18),
                p(-0.36, 0.06),
                p(-0.26, -0.04),
                p(-0.18, -0.04),
                p(-0.10, -0.22),
                p(0.08, -0.26),
                p(0.20, -0.14),
                p(0.22, -0.02),
                p(0.34, 0.03),
                p(0.35, 0.16),
                p(0.24, 0.22),
            ];
            painter.add(PathShape::line(pts, stroke));
            painter.line_segment([p(0.0, 0.34), p(0.0, 0.04)], stroke);
            painter.add(PathShape::line(
                vec![p(-0.11, 0.14), p(0.0, 0.03), p(0.11, 0.14)],
                stroke,
            ));
        }
        Icon::Sparkles => {
            let star = vec![
                p(-0.04, -0.36),
                p(0.05, -0.08),
                p(0.32, 0.0),
                p(0.05, 0.08),
                p(-0.04, 0.36),
                p(-0.13, 0.08),
                p(-0.40, 0.0),
                p(-0.13, -0.08),
            ];
            painter.add(PathShape::closed_line(star, stroke));
            painter.line_segment([p(0.26, -0.26), p(0.38, -0.26)], stroke);
            painter.line_segment([p(0.32, -0.32), p(0.32, -0.20)], stroke);
        }
        Icon::InfoCircle => {
            painter.circle_stroke(c, s * 0.38, stroke);
            painter.circle_filled(p(0.0, -0.16), s * 0.052, color);
            painter.line_segment([p(0.0, -0.01), p(0.0, 0.22)], stroke);
        }
        Icon::Search => {
            painter.circle_stroke(p(-0.06, -0.06), s * 0.26, stroke);
            painter.line_segment([p(0.13, 0.13), p(0.34, 0.34)], stroke);
        }
        Icon::Refresh => {
            let mut pts = Vec::new();
            for i in 0..=18 {
                let a = (-40.0 + 290.0 * (i as f32 / 18.0)).to_radians();
                pts.push(Pos2::new(c.x + s * 0.30 * a.cos(), c.y + s * 0.30 * a.sin()));
            }
            painter.add(PathShape::line(pts, stroke));
            painter.add(PathShape::line(
                vec![p(0.16, -0.33), p(0.26, -0.18), p(0.38, -0.28)],
                stroke,
            ));
        }
        Icon::Plus => {
            painter.line_segment([p(-0.30, 0.0), p(0.30, 0.0)], stroke);
            painter.line_segment([p(0.0, -0.30), p(0.0, 0.30)], stroke);
        }
        Icon::Trash => {
            painter.line_segment([p(-0.30, -0.20), p(0.30, -0.20)], stroke);
            painter.line_segment([p(-0.12, -0.32), p(0.12, -0.32)], stroke);
            painter.add(PathShape::closed_line(
                vec![
                    p(-0.22, -0.20),
                    p(0.22, -0.20),
                    p(0.18, 0.34),
                    p(-0.18, 0.34),
                ],
                stroke,
            ));
        }
        Icon::Sun => {
            painter.circle_stroke(c, s * 0.18, stroke);
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let p1 = Pos2::new(c.x + s * 0.27 * a.cos(), c.y + s * 0.27 * a.sin());
                let p2 = Pos2::new(c.x + s * 0.38 * a.cos(), c.y + s * 0.38 * a.sin());
                painter.line_segment([p1, p2], stroke);
            }
        }
        Icon::Moon => {
            // Exact circle-circle crescent moon opening toward upper-right
            let r_outer = s * 0.34;
            let dx = s * 0.14;
            let dy = -s * 0.14;
            let ic = Pos2::new(c.x + dx, c.y + dy);
            let r_inner = s * 0.27;
            let d = (dx * dx + dy * dy).sqrt();
            let dir = dy.atan2(dx);
            let alpha = ((r_outer * r_outer + d * d - r_inner * r_inner) / (2.0 * r_outer * d))
                .clamp(-1.0, 1.0)
                .acos();
            let a1 = dir + alpha; // lower-right tip
            let a2 = dir - alpha + std::f32::consts::TAU; // upper tip (going around bottom-left)
            let mut pts = Vec::new();
            for i in 0..=16 {
                let t = i as f32 / 16.0;
                let a = a1 + (a2 - a1) * t;
                pts.push(Pos2::new(c.x + r_outer * a.cos(), c.y + r_outer * a.sin()));
            }
            let p_top = pts[pts.len() - 1];
            let p_bot = pts[0];
            let mut ia_top = (p_top.y - ic.y).atan2(p_top.x - ic.x);
            let mut ia_bot = (p_bot.y - ic.y).atan2(p_bot.x - ic.x);
            let dir_to_c = (-dy).atan2(-dx);
            // Sweep inner arc decreasing so it passes through dir_to_c (the concave bite)
            while ia_top < dir_to_c {
                ia_top += std::f32::consts::TAU;
            }
            while ia_bot > dir_to_c {
                ia_bot -= std::f32::consts::TAU;
            }
            for i in 1..12 {
                let t = i as f32 / 12.0;
                let a = ia_top + (ia_bot - ia_top) * t;
                pts.push(Pos2::new(ic.x + r_inner * a.cos(), ic.y + r_inner * a.sin()));
            }
            painter.add(PathShape::closed_line(pts, stroke));
        }
        Icon::Copy => {
            let back = Rect::from_center_size(p(-0.08, -0.08), Vec2::splat(s * 0.44));
            let front = Rect::from_center_size(p(0.10, 0.10), Vec2::splat(s * 0.44));
            painter.rect_stroke(back, Rounding::same(2.0), stroke);
            painter.rect_stroke(front, Rounding::same(2.0), stroke);
        }
        Icon::ExternalLink => {
            painter.add(PathShape::line(
                vec![p(0.10, -0.34), p(0.34, -0.34), p(0.34, -0.10)],
                stroke,
            ));
            painter.line_segment([p(-0.04, 0.04), p(0.33, -0.33)], stroke);
            painter.add(PathShape::line(
                vec![
                    p(0.34, 0.08),
                    p(0.34, 0.28),
                    p(0.28, 0.34),
                    p(-0.28, 0.34),
                    p(-0.34, 0.28),
                    p(-0.34, -0.28),
                    p(-0.28, -0.34),
                    p(-0.08, -0.34),
                ],
                stroke,
            ));
        }
        Icon::ChevronDown => {
            painter.add(PathShape::line(
                vec![p(-0.26, -0.10), p(0.0, 0.16), p(0.26, -0.10)],
                stroke,
            ));
        }
        Icon::Lock => {
            let body = Rect::from_center_size(p(0.0, 0.14), Vec2::new(s * 0.52, s * 0.42));
            painter.rect_stroke(body, Rounding::same(3.0), stroke);
            painter.add(PathShape::line(
                vec![
                    p(-0.15, -0.06),
                    p(-0.15, -0.24),
                    p(0.0, -0.34),
                    p(0.15, -0.24),
                    p(0.15, -0.06),
                ],
                stroke,
            ));
        }
    }
}

pub fn icon_widget(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    draw_icon(ui.painter(), rect, icon, color);
}

pub fn app_badge(ui: &mut egui::Ui, size: f32, accent: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(size * 0.25), accent);
    let inner = rect.shrink(size * 0.19);
    draw_icon(p, inner, Icon::ShieldCheck, Color32::WHITE);
}
