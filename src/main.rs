#![windows_subsystem = "windows"]

mod cn_cidrs;
mod config_v3;
mod core;
mod geo;
mod icons;
mod llm;
mod mihomo;
mod secrets;
mod single_instance;
mod sync;
mod theme;
mod widgets;

use config_v3::{AiAdvice, ConfigV3, RouteRule, SyncPayload};
use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Layout, Margin, Rect, Rounding, Sense,
    Shape, Stroke, UiBuilder, Vec2,
};
use icons::Icon;
use mihomo::{ClashSubscription, MihomoStatus, TrafficCompareRow};
use secrets::{SecretStore, KEY_LLM_API, KEY_SYNC_PASSPHRASE, KEY_SYNC_TOKEN};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use sync::SyncDiffRow;
use theme::Theme;
use widgets::{BtnKind, Toast};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Compare,
    Rules,
    Groups,
    Sync,
    Llm,
    About,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DockMode {
    Both,
    ProxyOnly,
    DirectOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompareFilter {
    All,
    Same,
    Diff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleKindFilter {
    All,
    App,
    Domain,
}

struct NetRouteGuardV3App {
    tab: Tab,
    cfg: ConfigV3,
    secrets: SecretStore,
    dark_applied: bool,

    // Live Clash / Mihomo state
    mihomo_status: MihomoStatus,
    sys_proxy_enabled: bool,
    subs: Vec<ClashSubscription>,
    last_conns: Vec<mihomo::RawConnection>,
    compare_rows: Vec<TrafficCompareRow>,
    geo_cache: HashMap<String, geo::GeoEntry>,
    geo_inflight: HashSet<String>,
    geo_rx: Option<Receiver<Vec<geo::GeoEntry>>>,
    last_refresh: Instant,
    poll_rx: Option<Receiver<(MihomoStatus, bool, Vec<mihomo::RawConnection>)>>,
    reload_rx: Option<Receiver<Result<String, String>>>,
    tun_toggle_rx: Option<Receiver<Result<(bool, String), String>>>,
    tun_busy: bool,

    // Page 1: Traffic Comparison (Dual Docks)
    compare_dock_mode: DockMode,
    compare_filter: CompareFilter,
    hide_idle: bool,
    compare_search: String,
    expanded_compare: HashSet<String>,

    // Page 2: Rules (Dual Docks)
    rule_dock_mode: DockMode,
    rule_kind_filter: RuleKindFilter,
    rule_search: String,
    show_add_rule: bool,
    new_rule_kind: String,
    new_rule_pattern: String,
    new_rule_desc: String,
    new_rule_mode: String,
    new_rule_slot: String,

    // Page 3: Subscription Proxy Groups Table
    show_add_slot: bool,
    new_slot_name: String,
    new_slot_desc: String,

    // Page 4: loncoo.com E2EE Sync
    sync_token_input: String,
    sync_password_input: String,
    sync_passphrase_input: String,
    remote_payload: Option<SyncPayload>,
    sync_rx: Option<Receiver<Result<(String, Option<SyncPayload>, u64), String>>>,
    auth_rx: Option<Receiver<Result<(String, String, String), String>>>,
    sync_busy: bool,

    // Page 5: LLM (default Xiaomi MiMo)
    llm_key_input: String,
    llm_demo_app: String,
    llm_last_result: Option<(String, AiAdvice)>,
    llm_test_rx: Option<Receiver<Result<String, String>>>,
    llm_analyze_rx: Option<Receiver<Result<(String, AiAdvice), String>>>,
    llm_busy: bool,

    // Self-update & About
    update_rx: Option<Receiver<Result<core::RemoteVersionInfo, String>>>,
    update_apply_rx: Option<Receiver<Result<String, String>>>,
    latest_remote: Option<core::RemoteVersionInfo>,
    update_status: String,
    update_last_checked: String,
    update_banner_dismissed: bool,
    update_checking: bool,
    update_downloading: bool,

    toast: Option<Toast>,
}

fn row_dock_key(r: &TrafficCompareRow) -> &'static str {
    match r.cfg_mode.as_str() {
        "proxy" => "proxy",
        "direct" => "direct",
        _ => {
            if r.live_mode == "proxy" || r.geo_region == "overseas" {
                "proxy"
            } else {
                "direct"
            }
        }
    }
}

/// Strictly aligned 3-column row renderer: left_w | mid_w | right_w with zero overflow.
fn render_aligned_3col_row(
    ui: &mut egui::Ui,
    theme: &Theme,
    is_same: bool,
    left_w: f32,
    mid_w: f32,
    right_w: f32,
    row_bg: Color32,
    sep_color: Color32,
    draw_left: impl FnOnce(&mut egui::Ui),
    draw_right: impl FnOnce(&mut egui::Ui),
) -> Rect {
    let total_w = left_w + mid_w + right_w;
    let start_pos = ui.cursor().left_top();
    let pad_x = 14.0_f32;
    let pad_y = 10.0_f32;

    // Reserve background shape index so bg & dividers paint strictly BEHIND content
    let bg_idx = ui.painter().add(Shape::Noop);
    let div_l_idx = ui.painter().add(Shape::Noop);
    let div_r_idx = ui.painter().add(Shape::Noop);
    let accent_idx = ui.painter().add(Shape::Noop);
    let sym_idx = ui.painter().add(Shape::Noop);

    let left_rect = Rect::from_min_size(
        egui::pos2(start_pos.x + pad_x, start_pos.y + pad_y),
        Vec2::new((left_w - pad_x * 2.0).max(60.0), 400.0),
    );
    let mut left_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(left_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    left_ui.set_clip_rect(left_rect.intersect(ui.clip_rect()));
    left_ui.spacing_mut().item_spacing.y = 4.0;
    draw_left(&mut left_ui);
    let left_h = left_ui.min_rect().height();

    let right_rect = Rect::from_min_size(
        egui::pos2(start_pos.x + left_w + mid_w + pad_x, start_pos.y + pad_y),
        Vec2::new((right_w - pad_x * 2.0).max(60.0), 400.0),
    );
    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(right_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    right_ui.set_clip_rect(right_rect.intersect(ui.clip_rect()));
    right_ui.spacing_mut().item_spacing.y = 4.0;
    draw_right(&mut right_ui);
    let right_h = right_ui.min_rect().height();

    let row_h = (left_h.max(right_h) + pad_y * 2.0).max(58.0);
    let full_rect = Rect::from_min_size(start_pos, Vec2::new(total_w, row_h));
    ui.advance_cursor_after_rect(full_rect);

    let mid_left_x = start_pos.x + left_w;
    let mid_right_x = mid_left_x + mid_w;

    ui.painter().set(
        bg_idx,
        Shape::rect_filled(full_rect, Rounding::ZERO, row_bg),
    );
    ui.painter().set(
        div_l_idx,
        Shape::line_segment(
            [
                egui::pos2(mid_left_x, full_rect.top()),
                egui::pos2(mid_left_x, full_rect.bottom()),
            ],
            Stroke::new(1.0_f32, sep_color),
        ),
    );
    ui.painter().set(
        div_r_idx,
        Shape::line_segment(
            [
                egui::pos2(mid_right_x, full_rect.top()),
                egui::pos2(mid_right_x, full_rect.bottom()),
            ],
            Stroke::new(1.0_f32, sep_color),
        ),
    );
    if !is_same {
        ui.painter().set(
            accent_idx,
            Shape::rect_filled(
                Rect::from_min_max(
                    full_rect.left_top(),
                    egui::pos2(full_rect.left() + 3.0, full_rect.bottom()),
                ),
                Rounding::ZERO,
                theme.red_dot,
            ),
        );
    }

    let galley = ui.painter().layout_no_wrap(
        if is_same { "=" } else { "≠" }.to_string(),
        egui::FontId::new(16.0, theme::bold_family()),
        if is_same { theme.green } else { theme.red },
    );
    let sym_pos = egui::pos2(
        mid_left_x + (mid_w - galley.size().x) * 0.5,
        full_rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().set(
        sym_idx,
        Shape::galley(sym_pos, galley, if is_same { theme.green } else { theme.red }),
    );
    full_rect
}

fn render_aligned_header(
    ui: &mut egui::Ui,
    theme: &Theme,
    left_w: f32,
    mid_w: f32,
    right_w: f32,
    left_text: &str,
    mid_text: &str,
    right_text: &str,
) {
    let total_w = left_w + mid_w + right_w;
    let h = 28.0_f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, h), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::ZERO, theme.table_head);
    p.line_segment(
        [egui::pos2(rect.left() + left_w, rect.top()), egui::pos2(rect.left() + left_w, rect.bottom())],
        Stroke::new(1.0_f32, theme.divider),
    );
    p.line_segment(
        [egui::pos2(rect.left() + left_w + mid_w, rect.top()), egui::pos2(rect.left() + left_w + mid_w, rect.bottom())],
        Stroke::new(1.0_f32, theme.divider),
    );
    p.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0_f32, theme.divider),
    );
    p.text(
        egui::pos2(rect.left() + 14.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        left_text,
        egui::FontId::new(11.5, theme::bold_family()),
        theme.text_secondary,
    );
    p.text(
        egui::pos2(rect.left() + left_w + mid_w * 0.5, rect.center().y),
        egui::Align2::CENTER_CENTER,
        mid_text,
        egui::FontId::new(11.5, theme::bold_family()),
        theme.text_secondary,
    );
    p.text(
        egui::pos2(rect.left() + left_w + mid_w + 14.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        right_text,
        egui::FontId::new(11.5, theme::bold_family()),
        theme.text_secondary,
    );
}

impl NetRouteGuardV3App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut cfg = ConfigV3::load();
        let secrets = SecretStore::load();
        let subs = mihomo::load_subscriptions();
        mihomo::ensure_default_mappings(&mut cfg, &subs);
        let _ = cfg.save();

        theme::setup_fonts_and_style(&cc.egui_ctx, cfg.dark_mode);

        let llm_key_input = secrets.get(KEY_LLM_API);
        let sync_token_input = secrets.get(KEY_SYNC_TOKEN);
        let sync_passphrase_input = secrets.get(KEY_SYNC_PASSPHRASE);
        let remote_payload = if !sync_passphrase_input.is_empty() {
            sync::load_local_encrypted_cache()
                .and_then(|env| sync::decrypt_envelope(&env, &sync_passphrase_input).ok())
        } else {
            None
        };

        let mut app = Self {
            tab: Tab::Compare,
            dark_applied: cfg.dark_mode,
            cfg,
            secrets,
            mihomo_status: MihomoStatus {
                connected: false,
                endpoint_label: "检测中...".to_string(),
                version: String::new(),
                tun_enabled: false,
                mode: String::new(),
                error: String::new(),
            },
            sys_proxy_enabled: mihomo::get_system_proxy_enabled(),
            subs,
            last_conns: Vec::new(),
            compare_rows: Vec::new(),
            geo_cache: geo::load_cache(),
            geo_inflight: HashSet::new(),
            geo_rx: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            poll_rx: None,
            reload_rx: None,
            tun_toggle_rx: None,
            tun_busy: false,

            compare_dock_mode: DockMode::Both,
            compare_filter: CompareFilter::All,
            hide_idle: true,
            compare_search: String::new(),
            expanded_compare: HashSet::new(),

            rule_dock_mode: DockMode::Both,
            rule_kind_filter: RuleKindFilter::All,
            rule_search: String::new(),
            show_add_rule: false,
            new_rule_kind: "app".to_string(),
            new_rule_pattern: String::new(),
            new_rule_desc: String::new(),
            new_rule_mode: "proxy".to_string(),
            new_rule_slot: "ai".to_string(),

            show_add_slot: false,
            new_slot_name: String::new(),
            new_slot_desc: String::new(),

            sync_token_input,
            sync_password_input: String::new(),
            sync_passphrase_input,
            remote_payload,
            sync_rx: None,
            auth_rx: None,
            sync_busy: false,

            llm_key_input,
            llm_demo_app: "codex.exe".to_string(),
            llm_last_result: None,
            llm_test_rx: None,
            llm_analyze_rx: None,
            llm_busy: false,

            update_rx: None,
            update_apply_rx: None,
            latest_remote: None,
            update_status: "尚未检查".to_string(),
            update_last_checked: "尚未检查".to_string(),
            update_banner_dismissed: false,
            update_checking: false,
            update_downloading: false,
            toast: None,
        };

        app.rebuild_compare();
        app.trigger_poll();
        if app.cfg.auto_check_update {
            app.trigger_update_check(true);
        }
        app
    }

    fn active_sub(&self) -> Option<&ClashSubscription> {
        self.subs.iter().find(|s| s.is_current).or_else(|| self.subs.first())
    }
    fn active_sub_uid(&self) -> &str {
        self.active_sub().map(|s| s.uid.as_str()).unwrap_or("")
    }
    fn active_sub_name(&self) -> &str {
        self.active_sub().map(|s| s.name.as_str()).unwrap_or("未检测到订阅")
    }
    fn show_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            msg: msg.into(),
            is_error,
            created_at: Instant::now(),
        });
    }
    fn rebuild_compare(&mut self) {
        let uid = self.active_sub_uid().to_string();
        self.compare_rows =
            mihomo::build_traffic_compare(&self.cfg, &self.last_conns, &uid, &self.geo_cache);
    }

    fn enqueue_unknown_geo(&mut self) {
        if self.geo_rx.is_some() {
            return;
        }
        let mut todo = Vec::new();
        for row in &self.compare_rows {
            for target in row.domains.iter().chain(row.ips.iter()) {
                let k = target.trim().trim_end_matches('.').to_lowercase();
                if k.is_empty()
                    || geo::is_lan_target(&k)
                    || self.geo_cache.contains_key(&k)
                    || self.geo_inflight.contains(&k)
                {
                    continue;
                }
                if !todo.contains(&k) {
                    todo.push(k);
                }
                if todo.len() >= 8 {
                    break;
                }
            }
            if todo.len() >= 8 {
                break;
            }
        }
        if !self.geo_cache.contains_key("loncoo.com") && !self.geo_inflight.contains("loncoo.com") {
            todo.push("loncoo.com".to_string());
        }
        if todo.is_empty() {
            return;
        }
        for k in &todo {
            self.geo_inflight.insert(k.clone());
        }
        let (tx, rx) = mpsc::channel();
        self.geo_rx = Some(rx);
        thread::spawn(move || {
            let results: Vec<_> = todo.into_iter().map(|i| geo::lookup_geo(&i)).collect();
            let _ = tx.send(results);
        });
    }

    fn register_auto_direct_domains(&mut self, entries: &[geo::GeoEntry]) {
        if !self.cfg.auto_direct_lan_and_cn {
            return;
        }
        let mut added = false;
        for e in entries {
            if !e.is_default_direct() || e.key.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            if self
                .cfg
                .rules
                .iter()
                .any(|r| r.kind == "domain" && r.pattern.eq_ignore_ascii_case(&e.key))
            {
                continue;
            }
            self.cfg.rules.push(RouteRule {
                id: config_v3::next_id("r_geo"),
                kind: "domain".to_string(),
                pattern: e.key.clone(),
                desc: format!("自动识别属地：{} · 默认直连", e.location),
                mode: "direct".to_string(),
                slot: "direct".to_string(),
                enabled: true,
                ai: None,
            });
            added = true;
        }
        if added {
            self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
            let _ = self.cfg.save();
        }
    }

    fn trigger_poll(&mut self) {
        if self.poll_rx.is_some() {
            return;
        }
        self.last_refresh = Instant::now();
        let (tx, rx) = mpsc::channel();
        self.poll_rx = Some(rx);
        thread::spawn(move || {
            let status = mihomo::fetch_status();
            let sys_proxy = mihomo::get_system_proxy_enabled();
            let conns = if status.connected {
                mihomo::fetch_connections().unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = tx.send((status, sys_proxy, conns));
        });
    }

    fn trigger_tun_toggle(&mut self, enable: bool) {
        if self.tun_busy {
            return;
        }
        self.tun_busy = true;
        let (tx, rx) = mpsc::channel();
        self.tun_toggle_rx = Some(rx);
        thread::spawn(move || {
            let res = mihomo::set_linked_tun_and_proxy(enable).map(|msg| (enable, msg));
            let _ = tx.send(res);
        });
    }

    fn trigger_sync_reload(&mut self) {
        if self.reload_rx.is_some() {
            return;
        }
        let cfg = self.cfg.clone();
        let subs = self.subs.clone();
        let (tx, rx) = mpsc::channel();
        self.reload_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(mihomo::sync_rules_and_reload(&cfg, &subs));
        });
    }

    fn trigger_update_check(&mut self, silent: bool) {
        if self.update_checking {
            return;
        }
        self.update_checking = true;
        self.update_status = "正在检查官网更新...".to_string();
        let (tx, rx) = mpsc::channel();
        self.update_rx = Some(rx);
        if !silent {
            self.show_toast("正在请求 loncoo.com 检查最新版...", false);
        }
        thread::spawn(move || {
            let _ = tx.send(core::check_latest_version());
        });
    }

    fn trigger_update_apply(&mut self) {
        let Some(info) = self.latest_remote.clone() else {
            return;
        };
        if self.update_downloading {
            return;
        }
        self.update_downloading = true;
        self.show_toast(format!("正在下载 v{} 并校验 SHA-256...", info.version), false);
        let (tx, rx) = mpsc::channel();
        self.update_apply_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(core::download_and_apply_update(&info));
        });
    }

    fn trigger_llm_analyze(&mut self, app_name: String, domains: Vec<String>, ips: Vec<String>, hint: String) {
        if self.llm_busy {
            return;
        }
        self.llm_busy = true;
        let cfg = self.cfg.llm.clone();
        let key = self.llm_key_input.clone();
        let (tx, rx) = mpsc::channel();
        self.llm_analyze_rx = Some(rx);
        thread::spawn(move || {
            let res = llm::analyze_app(&cfg, &key, &app_name, &domains, &ips, &hint)
                .map(|adv| (app_name, adv));
            let _ = tx.send(res);
        });
    }

    fn upsert_app_rule(&mut self, app: &str, mode: &str, slot: &str) {
        let lower = app.trim().to_lowercase();
        let target_slot = if mode == "direct" { "direct" } else { slot };
        if let Some(existing) = self
            .cfg
            .rules
            .iter_mut()
            .find(|r| r.kind == "app" && r.pattern.trim().to_lowercase() == lower)
        {
            existing.mode = mode.to_string();
            existing.slot = target_slot.to_string();
            existing.enabled = true;
        } else {
            self.cfg.rules.insert(
                0,
                RouteRule {
                    id: config_v3::next_id("r"),
                    kind: "app".to_string(),
                    pattern: app.trim().to_string(),
                    desc: "由流量对比修正加入".to_string(),
                    mode: mode.to_string(),
                    slot: target_slot.to_string(),
                    enabled: true,
                    ai: None,
                },
            );
        }
        self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
        let _ = self.cfg.save();
        self.rebuild_compare();
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.poll_rx {
            if let Ok((st, sys_proxy, conns)) = rx.try_recv() {
                self.mihomo_status = st;
                self.sys_proxy_enabled = sys_proxy;
                self.last_conns = conns;
                self.rebuild_compare();
                self.enqueue_unknown_geo();
                self.poll_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.geo_rx {
            if let Ok(entries) = rx.try_recv() {
                for e in &entries {
                    self.geo_inflight.remove(&e.key);
                    self.geo_cache.insert(e.key.clone(), e.clone());
                }
                geo::save_cache(&self.geo_cache);
                self.register_auto_direct_domains(&entries);
                self.rebuild_compare();
                self.geo_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.tun_toggle_rx {
            if let Ok(res) = rx.try_recv() {
                self.tun_busy = false;
                match res {
                    Ok((en, msg)) => {
                        self.mihomo_status.tun_enabled = en;
                        self.sys_proxy_enabled = en;
                        self.show_toast(msg, false);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.tun_toggle_rx = None;
                self.trigger_poll();
            }
        }
        if let Some(rx) = &self.reload_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok(msg) => self.show_toast(msg, false),
                    Err(e) => self.show_toast(e, true),
                }
                self.reload_rx = None;
                self.trigger_poll();
            }
        }
        if let Some(rx) = &self.auth_rx {
            if let Ok(res) = rx.try_recv() {
                self.sync_busy = false;
                match res {
                    Ok((msg, token, email)) => {
                        self.sync_token_input = token.clone();
                        let _ = self.secrets.set(KEY_SYNC_TOKEN, &token);
                        self.cfg.sync.email = email;
                        let _ = self.cfg.save();
                        self.show_toast(msg, false);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.auth_rx = None;
            }
        }
        if let Some(rx) = &self.sync_rx {
            if let Ok(res) = rx.try_recv() {
                self.sync_busy = false;
                match res {
                    Ok((msg, maybe_remote, ver)) => {
                        if let Some(p) = maybe_remote {
                            self.remote_payload = Some(p);
                            self.cfg.sync.cloud_version = ver;
                        }
                        self.cfg.sync.last_sync_at = "刚刚".to_string();
                        let _ = self.cfg.save();
                        self.show_toast(msg, false);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.sync_rx = None;
            }
        }
        if let Some(rx) = &self.llm_test_rx {
            if let Ok(res) = rx.try_recv() {
                self.llm_busy = false;
                match res {
                    Ok(msg) => self.show_toast(msg, false),
                    Err(e) => self.show_toast(e, true),
                }
                self.llm_test_rx = None;
            }
        }
        if let Some(rx) = &self.llm_analyze_rx {
            if let Ok(res) = rx.try_recv() {
                self.llm_busy = false;
                match res {
                    Ok((app, adv)) => {
                        if let Some(r) = self
                            .cfg
                            .rules
                            .iter_mut()
                            .find(|x| x.kind == "app" && x.pattern.eq_ignore_ascii_case(&app))
                        {
                            r.ai = Some(adv.clone());
                            let _ = self.cfg.save();
                        }
                        self.llm_last_result = Some((app.clone(), adv));
                        self.show_toast(format!("MiMo 已完成 {app} 的分析"), false);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.llm_analyze_rx = None;
            }
        }
        if let Some(rx) = &self.update_rx {
            if let Ok(res) = rx.try_recv() {
                self.update_checking = false;
                self.update_last_checked = "刚刚".to_string();
                match res {
                    Ok(info) => {
                        if core::is_newer_version(&info.version, core::APP_VERSION) {
                            self.update_status = format!("发现新版本 v{}", info.version);
                            self.update_banner_dismissed = false;
                            self.show_toast(format!("官网发现新版本 v{}", info.version), false);
                            self.latest_remote = Some(info);
                        } else {
                            self.update_status = format!("已是最新版 (v{})", core::APP_VERSION);
                            self.latest_remote = None;
                        }
                    }
                    Err(_) => {
                        self.update_status = "检查更新失败".to_string();
                        self.latest_remote = None;
                    }
                }
                self.update_rx = None;
            }
        }
        if let Some(rx) = &self.update_apply_rx {
            if let Ok(res) = rx.try_recv() {
                self.update_downloading = false;
                match res {
                    Ok(msg) => {
                        self.show_toast(msg, false);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.update_apply_rx = None;
            }
        }

        if self.last_refresh.elapsed() >= Duration::from_secs(4) && self.poll_rx.is_none() {
            self.trigger_poll();
        }
        ctx.request_repaint_after(Duration::from_millis(600));
    }

    fn tab_meta(&self) -> (&'static str, &'static str) {
        match self.tab {
            Tab::Compare => (
                "流量对比",
                "代理与直连双 Dock 分区 · 中轴严格对齐 · 相同置顶，不同下方红色高亮",
            ),
            Tab::Rules => (
                "分流规则",
                "代理规则与直连规则分成两个 Dock，支持一键跨 Dock 迁移",
            ),
            Tab::Groups => (
                "订阅代理组",
                "表格维护不同订阅代理组映射，支持内联新增（防重）与删除",
            ),
            Tab::Sync => (
                "账号同步",
                "loncoo.com 账号登录 + Argon2id / AES-256-GCM 端到端加密同步",
            ),
            Tab::Llm => (
                "大模型设置",
                "默认接入小米 MiMo（OpenAI 兼容接口）",
            ),
            Tab::About => (
                "关于与更新",
                "版本信息、启动自动检查官网自更新与开源说明",
            ),
        }
    }

    // ==================== SIDEBAR (Footer mathematically pinned flush bottom!) ====================
    fn render_sidebar(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let diff_count = self.compare_rows.iter().filter(|r| !r.matched).count();
        let rule_count = self.cfg.rules.len();
        let has_update = self.latest_remote.is_some();

        // Top nav inside sidebar
        egui::TopBottomPanel::top("sidebar_top")
            .frame(Frame::none())
            .show_separator_line(false)
            .show_inside(ui, |ui| {
                // macOS traffic lights + version chip
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    for c in [
                        Color32::from_rgb(255, 95, 87),
                        Color32::from_rgb(254, 188, 46),
                        Color32::from_rgb(40, 200, 64),
                    ] {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(11.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 5.5, c);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(theme::body_text(
                            format!("v{}", core::APP_VERSION),
                            11.0,
                            theme.text_muted,
                        ));
                    });
                });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    icons::app_badge(ui, 28.0, theme.blue);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(theme::bold_text("NetRouteGuard", 13.0, theme.text_primary));
                        ui.label(theme::body_text("TUN 双 Dock 分流管理", 11.0, theme.text_secondary));
                    });
                });

                ui.add_space(12.0);
                let nav_items: [(Tab, Icon, &str, Option<(String, Color32, Color32)>); 6] = [
                    (
                        Tab::Compare,
                        Icon::CompareArrows,
                        "流量对比",
                        if diff_count > 0 {
                            Some((diff_count.to_string(), theme.red_dot, Color32::WHITE))
                        } else {
                            None
                        },
                    ),
                    (
                        Tab::Rules,
                        Icon::ListRules,
                        "分流规则",
                        Some((rule_count.to_string(), theme.seg_bg, theme.text_secondary)),
                    ),
                    (Tab::Groups, Icon::TableGrid, "订阅代理组", None),
                    (Tab::Sync, Icon::CloudUpload, "账号同步", None),
                    (Tab::Llm, Icon::Sparkles, "大模型设置", None),
                    (
                        Tab::About,
                        Icon::InfoCircle,
                        "关于与更新",
                        if has_update {
                            Some(("新".to_string(), theme.blue, Color32::WHITE))
                        } else {
                            None
                        },
                    ),
                ];

                for (t, icon, label, badge) in nav_items {
                    let active = self.tab == t;
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    let bg = if active {
                        theme.blue_soft
                    } else if resp.hovered() {
                        theme.seg_bg
                    } else {
                        Color32::TRANSPARENT
                    };
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(rect, Rounding::same(8.0), bg);
                    }
                    let fg = if active { theme.blue } else { theme.text_primary };
                    icons::draw_icon(
                        ui.painter(),
                        Rect::from_center_size(egui::pos2(rect.left() + 18.0, rect.center().y), Vec2::splat(16.0)),
                        icon,
                        fg,
                    );
                    ui.painter().text(
                        egui::pos2(rect.left() + 34.0, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        label,
                        if active {
                            egui::FontId::new(13.0, theme::bold_family())
                        } else {
                            egui::FontId::proportional(13.0)
                        },
                        fg,
                    );
                    if let Some((btxt, bbg, bfg)) = badge {
                        let g = ui.painter().layout_no_wrap(btxt.clone(), egui::FontId::proportional(10.5), bfg);
                        let bw = (g.size().x + 11.0).max(20.0);
                        let brect = Rect::from_center_size(
                            egui::pos2(rect.right() - bw * 0.5 - 8.0, rect.center().y),
                            Vec2::new(bw, 17.0),
                        );
                        ui.painter().rect_filled(brect, Rounding::same(9.0), bbg);
                        ui.painter().text(brect.center(), egui::Align2::CENTER_CENTER, btxt, egui::FontId::proportional(10.5), bfg);
                    }
                    if resp.clicked() {
                        self.tab = t;
                    }
                    ui.add_space(2.0);
                }
            });

        // Bottom-pinned Footer Panel (strictly flush bottom, BOTH cards visible!)
        egui::TopBottomPanel::bottom("sidebar_footer")
            .frame(Frame::none())
            .show_separator_line(false)
            .show_inside(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;

                // Card 1: One-click TUN + System Proxy + Open Clash Verge
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::same(10.0))
                    .show(ui, |ui| {
                        let inner_w = ui.available_width();
                        ui.set_width(inner_w);
                        ui.spacing_mut().item_spacing.y = 6.0;

                        // Row 1: Dot + 一键 TUN + Toggle Switch (exact width allocation!)
                        let mut tun_on = self.mihomo_status.tun_enabled && self.sys_proxy_enabled;
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner_w, 20.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                let dot_c = if tun_on {
                                    Color32::from_rgb(48, 209, 88)
                                } else if self.mihomo_status.connected {
                                    theme.orange
                                } else {
                                    theme.red_dot
                                };
                                ui.painter().circle_filled(r.center(), 3.5, dot_c);
                                ui.label(theme::bold_text("一键 TUN", 12.0, theme.text_primary));
                                let rem = (ui.available_width() - 32.0).max(0.0);
                                ui.add_space(rem);
                                if widgets::mac_switch(ui, &mut tun_on, theme.blue, theme.seg_bg).changed() {
                                    self.trigger_tun_toggle(tun_on);
                                }
                            },
                        );

                        // Row 2: Dual status pills
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let (tfg, tbg, tbrd) = if self.mihomo_status.tun_enabled {
                                (theme.green, theme.green_soft, theme.green_border)
                            } else {
                                (theme.amber, theme.amber_soft, theme.amber_soft)
                            };
                            widgets::pill(
                                ui,
                                if self.mihomo_status.tun_enabled { "TUN：开启" } else { "TUN：关闭" },
                                tfg,
                                tbg,
                                tbrd,
                            );
                            let (sfg, sbg, sbrd) = if self.sys_proxy_enabled {
                                (theme.green, theme.green_soft, theme.green_border)
                            } else {
                                (theme.amber, theme.amber_soft, theme.amber_soft)
                            };
                            widgets::pill(
                                ui,
                                if self.sys_proxy_enabled { "系统代理：开" } else { "系统代理：关" },
                                sfg,
                                sbg,
                                sbrd,
                            );
                        });

                        let port = mihomo::get_mixed_port();
                        ui.label(theme::body_text(
                            if tun_on {
                                format!("已联动：TUN + 127.0.0.1:{port}")
                            } else {
                                "已关闭：TUN 与系统代理未全开".to_string()
                            },
                            10.5,
                            theme.text_secondary,
                        ));
                        let ep_short = widgets::ellipsize_text(&self.mihomo_status.endpoint_label, 22);
                        ui.label(theme::body_text(format!("管道：{ep_short}"), 10.5, theme.text_secondary));
                        ui.label(theme::body_text(
                            format!("订阅：{}", widgets::ellipsize_text(self.active_sub_name(), 18)),
                            10.5,
                            theme.text_secondary,
                        ));

                        let (div_r, _) = ui.allocate_exact_size(Vec2::new(inner_w, 1.0), Sense::hover());
                        ui.painter().rect_filled(div_r, Rounding::ZERO, theme.divider);

                        // Exit auto-off row
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner_w, 18.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(theme::body_text("退出自动关代理和 TUN", 10.8, theme.text_primary));
                                let rem = (ui.available_width() - 32.0).max(0.0);
                                ui.add_space(rem);
                                if widgets::mac_switch(ui, &mut self.cfg.auto_off_on_exit, theme.blue, theme.seg_bg).changed() {
                                    let _ = self.cfg.save();
                                }
                            },
                        );

                        // Full-width Open Clash Verge button with external-link icon matching HTML
                        if widgets::mac_button_icon(ui, theme, Icon::ExternalLink, "打开 Clash Verge", true).clicked() {
                            match mihomo::open_clash_verge() {
                                Ok(msg) => self.show_toast(msg, false),
                                Err(e) => self.show_toast(e, true),
                            }
                        }
                    });

                // Card 2: loncoo.com E2EE Sync status (always visible below Card 1!)
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        let inner_w = ui.available_width();
                        ui.set_width(inner_w);
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner_w, 18.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                let dot_c = if self.cfg.sync.cloud_version > 0
                                    && self.cfg.sync.cloud_version == self.cfg.sync.local_version
                                {
                                    theme.green
                                } else {
                                    theme.orange
                                };
                                ui.painter().circle_filled(r.center(), 3.5, dot_c);
                                ui.label(theme::bold_text("loncoo.com 同步", 11.5, theme.text_primary));
                                let rem = (ui.available_width() - 30.0).max(0.0);
                                ui.add_space(rem);
                                ui.label(theme::body_text("E2EE", 10.5, theme.text_muted));
                            },
                        );
                        ui.label(theme::body_text(
                            format!("本地 v{} · 云端 v{}", self.cfg.sync.local_version, self.cfg.sync.cloud_version),
                            10.8,
                            theme.text_secondary,
                        ));
                    });
            });
    }

    fn render_tun_off_banner(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        if self.mihomo_status.tun_enabled && self.sys_proxy_enabled {
            return;
        }
        Frame::none()
            .fill(theme.amber_soft)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 149, 0, 76)))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 9.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    widgets::pill(
                        ui,
                        "代理与 TUN 已关闭",
                        theme.amber,
                        theme.card,
                        Color32::from_rgba_unmultiplied(255, 149, 0, 76),
                    );
                    ui.label(theme::body_text(
                        "未开启 TUN 与系统代理，海外应用（如 Codex / ChatGPT）可能连接超时",
                        12.0,
                        theme.text_primary,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "打开 Clash Verge", BtnKind::Default, true).clicked() {
                            match mihomo::open_clash_verge() {
                                Ok(msg) => self.show_toast(msg, false),
                                Err(e) => self.show_toast(e, true),
                            }
                        }
                        if widgets::mac_button(
                            ui,
                            theme,
                            if self.tun_busy { "开启中..." } else { "一键开启 TUN + 系统代理" },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_tun_toggle(true);
                        }
                    });
                });
            });
        ui.add_space(12.0);
    }

    fn render_update_banner(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        if self.update_banner_dismissed {
            return;
        }
        let Some(info) = self.latest_remote.clone() else {
            return;
        };
        Frame::none()
            .fill(theme.blue_soft)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 122, 255, 70)))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 9.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    widgets::pill(ui, "发现新版本", theme.blue, theme.card, Color32::from_rgba_unmultiplied(0, 122, 255, 70));
                    ui.label(theme::body_text(format!("启动检查官网发现 v{}（SHA-256 校验）", info.version), 12.0, theme.text_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "忽略", BtnKind::Ghost, true).clicked() {
                            self.update_banner_dismissed = true;
                        }
                        if widgets::mac_button(ui, theme, "查看详情", BtnKind::Ghost, true).clicked() {
                            self.tab = Tab::About;
                        }
                        if widgets::mac_button(
                            ui,
                            theme,
                            if self.update_downloading { "下载中..." } else { "立即更新" },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_update_apply();
                        }
                    });
                });
            });
        ui.add_space(12.0);
    }

    // ==================== VIEW 1: 流量对比（双 Dock：代理 Dock + 直连 Dock） ====================
    fn render_compare_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.compare_dock_mode,
                &[
                    (DockMode::Both, "双 Dock 同屏"),
                    (DockMode::ProxyOnly, "仅代理 Dock"),
                    (DockMode::DirectOnly, "仅直连 Dock"),
                ],
                false,
            );
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.compare_filter,
                &[
                    (CompareFilter::All, "全部"),
                    (CompareFilter::Same, "仅一致"),
                    (CompareFilter::Diff, "仅差异"),
                ],
                false,
            );
            ui.add_space(4.0);
            widgets::mac_switch(ui, &mut self.hide_idle, theme.blue, theme.seg_bg);
            ui.label(theme::body_text("隐藏无活跃连接", 12.0, theme.text_secondary));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "一键修复全部差异", BtnKind::Default, false).clicked() {
                    let to_fix: Vec<_> = self
                        .compare_rows
                        .iter()
                        .filter(|r| !r.matched)
                        .map(|r| (r.app.clone(), r.recommended_fix_mode.clone(), r.recommended_fix_slot.clone(), r.conn_ids.clone()))
                        .collect();
                    let n = to_fix.len();
                    if n == 0 {
                        self.show_toast("当前无差异项", false);
                    } else {
                        let mut close_ids = Vec::new();
                        for (app, mode, slot, ids) in to_fix {
                            self.upsert_app_rule(&app, &mode, &slot);
                            close_ids.extend(ids);
                        }
                        if !close_ids.is_empty() {
                            thread::spawn(move || { mihomo::close_connections(&close_ids); });
                        }
                        self.trigger_sync_reload();
                        self.show_toast(format!("已修复 {n} 项差异，正在重载 Mihomo"), false);
                    }
                }
                widgets::mac_input(ui, theme, &mut self.compare_search, "搜索应用或域名...", 165.0, false);
            });
        });

        ui.add_space(12.0);
        let q = self.compare_search.trim().to_lowercase();
        let all_rows = self.compare_rows.clone();

        let mut pending_fix: Option<(String, String, String, Vec<String>)> = None;
        let mut pending_fix_dock: Option<&'static str> = None;
        let mut pending_ai: Option<(String, Vec<String>, Vec<String>, String)> = None;

        let hide_idle = self.hide_idle;
        let compare_filter = self.compare_filter;
        let filter_fn = |r: &&TrafficCompareRow| -> bool {
            if hide_idle && r.live_mode == "idle" && r.matched {
                return false;
            }
            match compare_filter {
                CompareFilter::Same if !r.matched => return false,
                CompareFilter::Diff if r.matched => return false,
                _ => {}
            }
            if q.is_empty() {
                return true;
            }
            r.app.to_lowercase().contains(&q) || r.domains.iter().any(|d| d.to_lowercase().contains(&q))
        };

        if matches!(self.compare_dock_mode, DockMode::Both | DockMode::ProxyOnly) {
            let items: Vec<&TrafficCompareRow> = all_rows
                .iter()
                .filter(|r| row_dock_key(r) == "proxy")
                .filter(filter_fn)
                .collect();
            self.render_compare_dock(
                ui,
                theme,
                true,
                "代理 Dock（Proxy）",
                "海外服务 / AI 工具 / 需经代理节点转发的应用",
                &items,
                &mut pending_fix,
                &mut pending_fix_dock,
                &mut pending_ai,
            );
            ui.add_space(14.0);
        }

        if matches!(self.compare_dock_mode, DockMode::Both | DockMode::DirectOnly) {
            let items: Vec<&TrafficCompareRow> = all_rows
                .iter()
                .filter(|r| row_dock_key(r) == "direct")
                .filter(filter_fn)
                .collect();
            self.render_compare_dock(
                ui,
                theme,
                false,
                "直连 Dock（Direct）",
                "国内服务 / 局域网 NAS / 许可服务（属地默认直连）",
                &items,
                &mut pending_fix,
                &mut pending_fix_dock,
                &mut pending_ai,
            );
        }

        if let Some(dock_key) = pending_fix_dock {
            let list: Vec<_> = self
                .compare_rows
                .iter()
                .filter(|r| row_dock_key(r) == dock_key && !r.matched)
                .map(|r| (r.app.clone(), r.recommended_fix_mode.clone(), r.recommended_fix_slot.clone(), r.conn_ids.clone()))
                .collect();
            let mut close_ids = Vec::new();
            for (app, mode, slot, ids) in list {
                self.upsert_app_rule(&app, &mode, &slot);
                close_ids.extend(ids);
            }
            if !close_ids.is_empty() {
                thread::spawn(move || { mihomo::close_connections(&close_ids); });
            }
            self.trigger_sync_reload();
            self.show_toast(format!("已修复「{}」全部差异", if dock_key == "proxy" { "代理 Dock" } else { "直连 Dock" }), false);
        }
        if let Some((app, mode, slot, ids)) = pending_fix {
            self.upsert_app_rule(&app, &mode, &slot);
            if !ids.is_empty() {
                thread::spawn(move || { mihomo::close_connections(&ids); });
            }
            self.trigger_sync_reload();
            self.show_toast(format!("已更新 {app} 并触发断连重连"), false);
        }
        if let Some((app, doms, ips, hint)) = pending_ai {
            self.tab = Tab::Llm;
            self.llm_demo_app = app.clone();
            self.trigger_llm_analyze(app, doms, ips, hint);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_compare_dock(
        &mut self,
        ui: &mut egui::Ui,
        theme: &Theme,
        is_proxy_dock: bool,
        title: &str,
        sub: &str,
        items: &[&TrafficCompareRow],
        pending_fix: &mut Option<(String, String, String, Vec<String>)>,
        pending_fix_dock: &mut Option<&'static str>,
        pending_ai: &mut Option<(String, Vec<String>, Vec<String>, String)>,
    ) {
        let same_rows: Vec<&TrafficCompareRow> = items.iter().copied().filter(|r| r.matched).collect();
        let diff_rows: Vec<&TrafficCompareRow> = items.iter().copied().filter(|r| !r.matched).collect();

        let accent = if is_proxy_dock { theme.blue } else { Color32::from_rgb(48, 209, 88) };
        let head_bg = if is_proxy_dock { theme.blue_soft } else { theme.green_soft };

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;

                // Top 3px colored Dock bar
                let (top_bar, _) = ui.allocate_exact_size(Vec2::new(w, 3.0), Sense::hover());
                ui.painter().rect_filled(
                    top_bar,
                    Rounding { nw: 12.0, ne: 12.0, sw: 0.0, se: 0.0 },
                    accent,
                );

                // Dock Header
                Frame::none()
                    .fill(head_bg)
                    .inner_margin(Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (irec, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                            ui.painter().rect_filled(irec, Rounding::same(7.0), accent);
                            ui.painter().text(
                                irec.center(),
                                egui::Align2::CENTER_CENTER,
                                if is_proxy_dock { "P" } else { "D" },
                                egui::FontId::new(12.5, theme::bold_family()),
                                Color32::WHITE,
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(theme::bold_text(title, 13.5, theme.text_primary));
                                ui.label(theme::body_text(sub, 11.5, theme.text_secondary));
                            });
                            widgets::pill(ui, &format!("一致 {}", same_rows.len()), theme.green, theme.green_soft, theme.green_border);
                            if !diff_rows.is_empty() {
                                widgets::pill(ui, &format!("差异 {}", diff_rows.len()), theme.red, theme.red_soft_strong, theme.red_border);
                            } else {
                                widgets::pill(ui, "全部对齐", theme.text_secondary, theme.seg_bg, Color32::TRANSPARENT);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if !diff_rows.is_empty()
                                    && widgets::mac_button(ui, theme, "修复本组差异", BtnKind::Danger, true).clicked()
                                {
                                    *pending_fix_dock = Some(if is_proxy_dock { "proxy" } else { "direct" });
                                }
                            });
                        });
                    });

                let mid_w = 48.0_f32;
                let left_w = ((w - mid_w) * 0.5).floor();
                let right_w = w - mid_w - left_w;

                render_aligned_header(
                    ui,
                    theme,
                    left_w,
                    mid_w,
                    right_w,
                    "配置规则（预期走向）",
                    "对齐",
                    "实时流量走向（Mihomo TUN 实际命中）",
                );

                // Helper to draw a subsection inside the Dock
                let mut draw_section = |ui: &mut egui::Ui, is_same: bool, bar_title: &str, bar_sub: &str, rows: &[&TrafficCompareRow]| {
                    if rows.is_empty() {
                        return;
                    }
                    let (bar_bg, bar_fg, bar_brd) = if is_same {
                        (theme.green_soft, theme.green, theme.green_border)
                    } else {
                        (theme.red_soft_strong, theme.red, theme.red_border)
                    };
                    Frame::none()
                        .fill(bar_bg)
                        .inner_margin(Margin::symmetric(14.0, 5.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(theme::bold_text(bar_title, 11.0, bar_fg));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(theme::body_text(bar_sub, 11.0, bar_fg));
                                });
                            });
                        });
                    let (hline, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                    ui.painter().rect_filled(hline, Rounding::ZERO, bar_brd);

                    for (i, row) in rows.iter().enumerate() {
                        let is_open = self.expanded_compare.contains(&row.key);
                        let row_bg = if is_same { theme.card } else { theme.red_soft };
                        let sep_c = if is_same { theme.divider } else { theme.red_border };

                        render_aligned_3col_row(
                            ui,
                            theme,
                            is_same,
                            left_w,
                            mid_w,
                            right_w,
                            row_bg,
                            sep_c,
                            |ui| {
                                ui.horizontal(|ui| {
                                    let (gfg, gbg) = if !is_same {
                                        (theme.red, theme.red_soft_strong)
                                    } else if is_proxy_dock {
                                        (theme.blue, theme.blue_soft)
                                    } else {
                                        (theme.green, theme.green_soft)
                                    };
                                    widgets::glyph_badge(ui, &row.glyph, gfg, gbg);
                                    let shown_name = widgets::ellipsize_text(&row.app, 28);
                                    ui.label(theme::bold_text(shown_name, 12.8, theme.text_primary))
                                        .on_hover_text(&row.app);
                                    let (pfg, pbg, pbrd) = if row.cfg_mode == "proxy" {
                                        (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 60))
                                    } else if is_same {
                                        (theme.green, theme.green_soft, theme.green_border)
                                    } else {
                                        (theme.text_secondary, theme.seg_bg, theme.card_border)
                                    };
                                    widgets::pill(ui, &widgets::ellipsize_text(&row.cfg_label, 18), pfg, pbg, pbrd);
                                });
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(theme::body_text(widgets::ellipsize_text(&row.note, 26), 11.2, theme.text_secondary))
                                        .on_hover_text(&row.note);
                                    if !row.geo_label.is_empty() {
                                        let (gfg, gbg, gbrd) = match row.geo_region.as_str() {
                                            "lan" | "china" => (theme.green, theme.green_soft, theme.green_border),
                                            "overseas" => (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 55)),
                                            _ => (theme.text_muted, theme.seg_bg, Color32::TRANSPARENT),
                                        };
                                        widgets::pill(ui, &format!("属地：{}", widgets::ellipsize_text(&row.geo_label, 16)), gfg, gbg, gbrd);
                                    }
                                });
                            },
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    let (pfg, pbg, pbrd) = if !is_same {
                                        (theme.red, theme.red_soft_strong, theme.red_border)
                                    } else if row.live_mode == "proxy" {
                                        (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 60))
                                    } else {
                                        (theme.green, theme.green_soft, theme.green_border)
                                    };
                                    widgets::pill(ui, &widgets::ellipsize_text(&row.live_label, 18), pfg, pbg, pbrd);
                                    ui.label(theme::body_text(
                                        &row.live_meta,
                                        11.2,
                                        if is_same { theme.text_secondary } else { theme.red },
                                    ));
                                });
                                ui.horizontal_wrapped(|ui| {
                                    if !is_same {
                                        if widgets::mac_button(ui, theme, "一键修正", BtnKind::Danger, true).clicked() {
                                            *pending_fix = Some((
                                                row.app.clone(),
                                                row.recommended_fix_mode.clone(),
                                                row.recommended_fix_slot.clone(),
                                                row.conn_ids.clone(),
                                            ));
                                        }
                                        let move_lbl = if is_proxy_dock { "移至直连 Dock" } else { "移至代理 Dock" };
                                        if widgets::mac_button(ui, theme, move_lbl, BtnKind::Default, true).clicked() {
                                            let (m, s) = if is_proxy_dock { ("direct", "direct") } else { ("proxy", "default") };
                                            *pending_fix = Some((row.app.clone(), m.to_string(), s.to_string(), row.conn_ids.clone()));
                                        }
                                        if widgets::mac_button(ui, theme, "MiMo 分析", BtnKind::Default, true).clicked() {
                                            *pending_ai = Some((row.app.clone(), row.domains.clone(), row.ips.clone(), row.live_meta.clone()));
                                        }
                                    }
                                    if widgets::mac_button(
                                        ui,
                                        theme,
                                        if is_open { "收起明细" } else { "查看明细" },
                                        BtnKind::Ghost,
                                        true,
                                    )
                                    .clicked()
                                    {
                                        if is_open {
                                            self.expanded_compare.remove(&row.key);
                                        } else {
                                            self.expanded_compare.insert(row.key.clone());
                                        }
                                    }
                                });
                            },
                        );

                        if is_open {
                            Frame::none()
                                .fill(if is_same { theme.subtle_bg } else { theme.tint(theme.red_dot) })
                                .inner_margin(Margin::symmetric(44.0, 8.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        let dom = if row.domains.is_empty() { "无".to_string() } else { row.domains.join(", ") };
                                        ui.label(theme::body_text("域名/IP：", 11.2, theme.text_secondary));
                                        ui.label(theme::mono_text(dom, 11.2, theme.text_primary));
                                        ui.add_space(10.0);
                                        ui.label(theme::body_text(format!("流量：{}", row.bytes_text), 11.2, theme.text_secondary));
                                        ui.add_space(10.0);
                                        ui.label(theme::body_text("命中：", 11.2, theme.text_secondary));
                                        ui.label(theme::mono_text(&row.rule_hit, 11.2, theme.text_primary));
                                    });
                                });
                        }

                        if i + 1 < rows.len() {
                            let (r, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::ZERO, sep_c);
                        }
                    }
                };

                draw_section(ui, true, &format!("一致项 · 已置顶（{}）", same_rows.len()), "配置与实际严格对齐", &same_rows);
                draw_section(ui, false, &format!("差异项 · 下方红色高亮（{}）", diff_rows.len()), "请修正或移至对应 Dock", &diff_rows);

                if items.is_empty() {
                    Frame::none().inner_margin(Margin::same(18.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(theme::body_text("当前筛选条件下无记录（可关闭「隐藏无活跃连接」查看全部）", 12.0, theme.text_muted));
                        });
                    });
                }
            });
    }

    // ==================== VIEW 2: 分流规则（双 Dock：代理规则 Dock + 直连规则 Dock） ====================
    fn render_rules_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.rule_dock_mode,
                &[
                    (DockMode::Both, "双 Dock 同屏"),
                    (DockMode::ProxyOnly, "仅代理 Dock"),
                    (DockMode::DirectOnly, "仅直连 Dock"),
                ],
                false,
            );
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.rule_kind_filter,
                &[
                    (RuleKindFilter::All, "全部类型"),
                    (RuleKindFilter::App, "进程"),
                    (RuleKindFilter::Domain, "域名"),
                ],
                false,
            );
            ui.add_space(4.0);
            if widgets::mac_switch(ui, &mut self.cfg.auto_direct_lan_and_cn, theme.blue, theme.seg_bg).changed() {
                let _ = self.cfg.save();
                self.rebuild_compare();
            }
            ui.label(theme::body_text("局域网/国内属地默认直连", 12.0, theme.text_secondary));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "+ 新增规则", BtnKind::Primary, false).clicked() {
                    self.show_add_rule = !self.show_add_rule;
                }
                widgets::mac_input(ui, theme, &mut self.rule_search, "筛选规则...", 160.0, false);
            });
        });

        if self.show_add_rule {
            ui.add_space(10.0);
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 122, 255, 90)))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        egui::ComboBox::from_id_salt("nr_kind")
                            .width(74.0)
                            .selected_text(if self.new_rule_kind == "app" { "进程" } else { "域名" })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.new_rule_kind, "app".to_string(), "进程");
                                ui.selectable_value(&mut self.new_rule_kind, "domain".to_string(), "域名");
                            });
                        widgets::mac_input(ui, theme, &mut self.new_rule_pattern, "例如 Code.exe 或 openai.com", 190.0, false);
                        widgets::mac_input(ui, theme, &mut self.new_rule_desc, "备注（可选）", 140.0, false);
                        if let Some(p) = widgets::mode_segmented(ui, theme, self.new_rule_mode == "proxy") {
                            self.new_rule_mode = if p { "proxy" } else { "direct" }.to_string();
                        }
                        if self.new_rule_mode == "proxy" {
                            let sn = self.cfg.slot_name(&self.new_rule_slot);
                            egui::ComboBox::from_id_salt("nr_slot")
                                .width(136.0)
                                .selected_text(sn)
                                .show_ui(ui, |ui| {
                                    for s in &self.cfg.policy_slots {
                                        if s.id != "direct" {
                                            ui.selectable_value(&mut self.new_rule_slot, s.id.clone(), &s.name);
                                        }
                                    }
                                });
                        }
                        if widgets::mac_button(ui, theme, "确定添加", BtnKind::Primary, true).clicked() {
                            let pat = self.new_rule_pattern.trim().to_string();
                            if pat.is_empty() {
                                self.show_toast("请填写进程名或域名", true);
                            } else {
                                let slot = if self.new_rule_mode == "direct" { "direct".to_string() } else { self.new_rule_slot.clone() };
                                self.cfg.rules.insert(0, RouteRule {
                                    id: config_v3::next_id("r"),
                                    kind: self.new_rule_kind.clone(),
                                    pattern: pat.clone(),
                                    desc: self.new_rule_desc.trim().to_string(),
                                    mode: self.new_rule_mode.clone(),
                                    slot,
                                    enabled: true,
                                    ai: None,
                                });
                                self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
                                let _ = self.cfg.save();
                                self.new_rule_pattern.clear();
                                self.new_rule_desc.clear();
                                self.show_add_rule = false;
                                self.rebuild_compare();
                                self.show_toast(format!("已新增规则 {pat}"), false);
                            }
                        }
                        if widgets::mac_button(ui, theme, "取消", BtnKind::Default, true).clicked() {
                            self.show_add_rule = false;
                        }
                    });
                });
        }

        ui.add_space(12.0);
        let mut changed = false;
        let mut swap_id: Option<String> = None;
        let mut delete_id: Option<String> = None;
        let mut add_mode_req: Option<&'static str> = None;

        if matches!(self.rule_dock_mode, DockMode::Both | DockMode::ProxyOnly) {
            self.render_rule_dock(ui, theme, true, &mut changed, &mut swap_id, &mut delete_id, &mut add_mode_req);
            ui.add_space(14.0);
        }
        if matches!(self.rule_dock_mode, DockMode::Both | DockMode::DirectOnly) {
            self.render_rule_dock(ui, theme, false, &mut changed, &mut swap_id, &mut delete_id, &mut add_mode_req);
        }

        if let Some(m) = add_mode_req {
            self.new_rule_mode = m.to_string();
            if m == "proxy" && self.new_rule_slot == "direct" {
                self.new_rule_slot = "default".to_string();
            }
            self.show_add_rule = true;
        }
        if let Some(id) = swap_id {
            if let Some(r) = self.cfg.rules.iter_mut().find(|x| x.id == id) {
                if r.mode == "proxy" {
                    r.mode = "direct".to_string();
                    r.slot = "direct".to_string();
                } else {
                    r.mode = "proxy".to_string();
                    r.slot = "default".to_string();
                }
                let msg = format!("已将 {} 移入「{}」", r.pattern, if r.mode == "proxy" { "代理规则 Dock" } else { "直连规则 Dock" });
                changed = true;
                self.show_toast(msg, false);
            }
        }
        if let Some(id) = delete_id {
            self.cfg.rules.retain(|x| x.id != id);
            changed = true;
            self.show_toast("已删除规则", false);
        }
        if changed {
            self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
            let _ = self.cfg.save();
            self.rebuild_compare();
        }

        // YAML preview box
        ui.add_space(14.0);
        let preview = mihomo::build_yaml_preview(&self.cfg, self.active_sub_uid());
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let fname = self.active_sub().and_then(|s| s.rules_uid.as_deref()).unwrap_or("override");
                    ui.label(theme::bold_text(format!("预览生成的 Mihomo 覆写片段（{fname}.yaml · prepend）"), 12.5, theme.text_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "复制 YAML", BtnKind::Default, true).clicked() {
                            ui.ctx().copy_text(preview.clone());
                            self.show_toast("已复制 YAML 片段", false);
                        }
                    });
                });
                ui.add_space(6.0);
                Frame::none()
                    .fill(theme.subtle_bg)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(7.0))
                    .inner_margin(Margin::symmetric(12.0, 9.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme::mono_text(&preview, 11.2, theme.text_secondary));
                    });
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn render_rule_dock(
        &mut self,
        ui: &mut egui::Ui,
        theme: &Theme,
        is_proxy: bool,
        changed: &mut bool,
        swap_id: &mut Option<String>,
        delete_id: &mut Option<String>,
        add_mode_req: &mut Option<&'static str>,
    ) {
        let target_mode = if is_proxy { "proxy" } else { "direct" };
        let q = self.rule_search.trim().to_lowercase();
        let indices: Vec<usize> = self
            .cfg
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if r.mode != target_mode {
                    return false;
                }
                match self.rule_kind_filter {
                    RuleKindFilter::App if r.kind != "app" => return false,
                    RuleKindFilter::Domain if r.kind != "domain" => return false,
                    _ => {}
                }
                q.is_empty() || r.pattern.to_lowercase().contains(&q) || r.desc.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        let accent = if is_proxy { theme.blue } else { Color32::from_rgb(48, 209, 88) };
        let head_bg = if is_proxy { theme.blue_soft } else { theme.green_soft };
        let slots_snap = self.cfg.policy_slots.clone();

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;

                let (top_bar, _) = ui.allocate_exact_size(Vec2::new(w, 3.0), Sense::hover());
                ui.painter().rect_filled(top_bar, Rounding { nw: 12.0, ne: 12.0, sw: 0.0, se: 0.0 }, accent);

                Frame::none()
                    .fill(head_bg)
                    .inner_margin(Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (irec, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                            ui.painter().rect_filled(irec, Rounding::same(7.0), accent);
                            ui.painter().text(
                                irec.center(),
                                egui::Align2::CENTER_CENTER,
                                if is_proxy { "P" } else { "D" },
                                egui::FontId::new(12.5, theme::bold_family()),
                                Color32::WHITE,
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(theme::bold_text(if is_proxy { "代理规则 Dock" } else { "直连规则 Dock" }, 13.5, theme.text_primary));
                                ui.label(theme::body_text(
                                    if is_proxy { "经由策略槽位转发到当前订阅对应代理组" } else { "固定 DIRECT（内网 / 国内属地默认进入本 Dock）" },
                                    11.5,
                                    theme.text_secondary,
                                ));
                            });
                            widgets::pill(
                                ui,
                                &format!("{} 条", indices.len()),
                                if is_proxy { theme.blue } else { theme.green },
                                if is_proxy { theme.blue_soft } else { theme.green_soft },
                                if is_proxy { Color32::from_rgba_unmultiplied(0, 122, 255, 65) } else { theme.green_border },
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::mac_button(ui, theme, "+ 新增到本 Dock", BtnKind::Default, true).clicked() {
                                    *add_mode_req = Some(target_mode);
                                }
                            });
                        });
                    });

                if indices.is_empty() {
                    Frame::none().inner_margin(Margin::same(16.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(theme::body_text("暂无匹配规则", 12.0, theme.text_muted));
                        });
                    });
                }

                for (pos, idx) in indices.iter().enumerate() {
                    let rule = &mut self.cfg.rules[*idx];
                    let pad_x = 14.0_f32;
                    let pad_y = 9.0_f32;
                    let sw_w = 40.0_f32;
                    let slot_w = 156.0_f32;
                    let swap_w = 108.0_f32;
                    let del_w = 48.0_f32;
                    let gaps = 12.0_f32 * 4.0;
                    let info_w = (w - pad_x * 2.0 - sw_w - slot_w - swap_w - del_w - gaps).max(120.0);

                    let start = ui.cursor().left_top();
                    let bg_idx = ui.painter().add(Shape::Noop);

                    // Measure Col 2 (Info) height dynamically first so wrapped descriptions never clip
                    let info_x = start.x + pad_x + sw_w + 12.0;
                    let info_rect = Rect::from_min_size(egui::pos2(info_x, start.y + pad_y), Vec2::new(info_w, 120.0));
                    let mut info_ui = ui.new_child(UiBuilder::new().max_rect(info_rect).layout(Layout::top_down(Align::Min)));
                    info_ui.set_clip_rect(info_rect.intersect(ui.clip_rect()));
                    info_ui.spacing_mut().item_spacing.y = 3.0;
                    info_ui.horizontal(|ui| {
                        let max_ch = ((info_w - 58.0) / 7.5).max(12.0) as usize;
                        ui.label(theme::mono_text(widgets::ellipsize_text(&rule.pattern, max_ch), 12.0, theme.text_primary))
                            .on_hover_text(&rule.pattern);
                        widgets::pill(ui, if rule.kind == "app" { "进程" } else { "域名" }, theme.text_secondary, theme.seg_bg, Color32::TRANSPARENT);
                    });
                    let desc = if rule.desc.trim().is_empty() { "自定义规则" } else { rule.desc.as_str() };
                    let desc_ch = (info_w / 7.0).max(14.0) as usize;
                    info_ui.label(theme::body_text(widgets::ellipsize_text(desc, desc_ch), 11.2, theme.text_secondary))
                        .on_hover_text(desc);

                    let row_h = (info_ui.min_rect().height() + pad_y * 2.0).max(58.0);
                    let row_rect = Rect::from_min_size(start, Vec2::new(w, row_h));
                    let mid_y = row_rect.center().y;
                    ui.painter().set(bg_idx, Shape::rect_filled(row_rect, Rounding::ZERO, theme.card));

                    // Col 1: Switch
                    let sw_rect = Rect::from_min_size(egui::pos2(start.x + pad_x, mid_y - 9.0), Vec2::new(sw_w, 18.0));
                    let mut sw_ui = ui.new_child(UiBuilder::new().max_rect(sw_rect).layout(Layout::left_to_right(Align::Center)));
                    if widgets::mac_switch(&mut sw_ui, &mut rule.enabled, theme.blue, theme.seg_bg).changed() {
                        *changed = true;
                    }
                    let mut x = info_x + info_w + 12.0;

                    // Col 3: Slot select box matching HTML
                    let slot_rect = Rect::from_min_size(egui::pos2(x, mid_y - 14.0), Vec2::new(slot_w, 28.0));
                    let mut slot_ui = ui.new_child(UiBuilder::new().max_rect(slot_rect).layout(Layout::left_to_right(Align::Center)));
                    if is_proxy {
                        let slot_names: Vec<String> = slots_snap.iter().filter(|s| s.id != "direct").map(|s| s.name.clone()).collect();
                        let cur_name = slots_snap.iter().find(|s| s.id == rule.slot).map(|s| s.name.clone()).unwrap_or_else(|| rule.slot.clone());
                        if let Some(picked) = widgets::mac_select_box(&mut slot_ui, theme, format!("rd_slot_{}", rule.id), slot_w, &cur_name, &slot_names, true) {
                            if let Some(found) = slots_snap.iter().find(|s| s.name == picked) {
                                rule.slot = found.id.clone();
                                *changed = true;
                            }
                        }
                    } else {
                        let disabled = vec!["DIRECT（直连）".to_string()];
                        slot_ui.add_enabled_ui(false, |ui| {
                            let _ = widgets::mac_select_box(ui, theme, format!("rd_slot_{}", rule.id), slot_w, "DIRECT（直连）", &disabled, false);
                        });
                    }
                    x += slot_w + 12.0;

                    // Col 4: Move to opposite Dock
                    let swap_rect = Rect::from_min_size(egui::pos2(x, mid_y - 12.0), Vec2::new(swap_w, 24.0));
                    let mut swap_ui = ui.new_child(UiBuilder::new().max_rect(swap_rect).layout(Layout::centered_and_justified(egui::Direction::LeftToRight)));
                    let swap_lbl = if is_proxy { "移至直连 Dock" } else { "移至代理 Dock" };
                    if widgets::mac_button(&mut swap_ui, theme, swap_lbl, BtnKind::Default, true).clicked() {
                        *swap_id = Some(rule.id.clone());
                    }
                    x += swap_w + 12.0;

                    // Col 5: Delete
                    let del_rect = Rect::from_min_size(egui::pos2(x, mid_y - 12.0), Vec2::new(del_w, 24.0));
                    let mut del_ui = ui.new_child(UiBuilder::new().max_rect(del_rect).layout(Layout::centered_and_justified(egui::Direction::LeftToRight)));
                    if widgets::mac_text_button_colored(&mut del_ui, theme, "删除", theme.red).clicked() {
                        *delete_id = Some(rule.id.clone());
                    }

                    ui.advance_cursor_after_rect(row_rect);

                    if pos + 1 < indices.len() {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                        ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                    }
                }
            });
    }

    // ==================== VIEW 3: 订阅代理组（表格） ====================
    fn render_groups_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            widgets::pill(
                ui,
                &format!("当前激活：{}", self.active_sub_name()),
                theme.blue,
                theme.blue_soft,
                Color32::from_rgba_unmultiplied(0, 122, 255, 65),
            );
            ui.label(theme::body_text("不同订阅组名不一致时，按「策略槽位」自动映射", 12.0, theme.text_secondary));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "+ 新增策略槽位", BtnKind::Primary, false).clicked() {
                    self.show_add_slot = !self.show_add_slot;
                }
                ui.label(theme::body_text("同步全部订阅", 12.0, theme.text_secondary));
                if widgets::mac_switch(ui, &mut self.cfg.sync_all_subs, theme.blue, theme.seg_bg).changed() {
                    let _ = self.cfg.save();
                }
            });
        });

        ui.add_space(10.0);
        let subs_snap = self.subs.clone();
        let mut del_slot_id: Option<String> = None;
        let mut map_changed = false;

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;

                let pad_x = 12.0_f32;
                let slot_w = 172.0_f32;
                let status_w = 88.0_f32;
                let op_w = 72.0_f32;
                let gap = 12.0_f32;
                let sc = subs_snap.len().max(1) as f32;
                let fixed = pad_x * 2.0 + slot_w + status_w + op_w + gap * (sc + 2.0);
                let sub_w = ((w - fixed) / sc).max(140.0);
                let table_w = fixed + sub_w * sc;

                egui::ScrollArea::horizontal().show(ui, |ui| {
                    // Header row (exact pixel positions matching HTML table!)
                    let h_start = ui.cursor().left_top();
                    let h_rect = Rect::from_min_size(h_start, Vec2::new(table_w.max(w), 38.0));
                    ui.painter().rect_filled(
                        h_rect,
                        Rounding { nw: 10.0, ne: 10.0, sw: 0.0, se: 0.0 },
                        theme.table_head,
                    );
                    let mut hx = h_start.x + pad_x;
                    let hy = h_rect.center().y;
                    ui.painter().text(egui::pos2(hx, hy), egui::Align2::LEFT_CENTER, "策略槽位", egui::FontId::new(12.0, theme::bold_family()), theme.text_secondary);
                    hx += slot_w + gap;
                    for sub in &subs_snap {
                        let hr = Rect::from_min_size(egui::pos2(hx, h_start.y), Vec2::new(sub_w, 38.0));
                        let mut hui = ui.new_child(UiBuilder::new().max_rect(hr).layout(Layout::left_to_right(Align::Center)));
                        hui.label(theme::bold_text(widgets::ellipsize_text(&sub.name, 16), 12.0, theme.text_secondary));
                        if sub.is_current {
                            widgets::pill(&mut hui, "当前", theme.blue, theme.blue_soft, Color32::TRANSPARENT);
                        }
                        hx += sub_w + gap;
                    }
                    ui.painter().text(egui::pos2(hx, hy), egui::Align2::LEFT_CENTER, "映射状态", egui::FontId::new(12.0, theme::bold_family()), theme.text_secondary);
                    hx += status_w + gap;
                    ui.painter().text(egui::pos2(hx + op_w * 0.5, hy), egui::Align2::CENTER_CENTER, "操作", egui::FontId::new(12.0, theme::bold_family()), theme.text_secondary);
                    ui.advance_cursor_after_rect(h_rect);
                    let (hl, _) = ui.allocate_exact_size(Vec2::new(table_w.max(w), 1.0), Sense::hover());
                    ui.painter().rect_filled(hl, Rounding::ZERO, theme.card_border);

                    let n = self.cfg.policy_slots.len();
                    for (i, slot) in self.cfg.policy_slots.iter_mut().enumerate() {
                        let ok = subs_snap.iter().all(|s| {
                            slot.sub_groups.get(&s.uid).map(|g| !g.is_empty() && s.groups.iter().any(|x| x == g)).unwrap_or(false)
                        });
                        let r_start = ui.cursor().left_top();
                        let bg_idx = ui.painter().add(Shape::Noop);
                        let pad_y = 10.0_f32;

                        // Measure Col 1 height dynamically so wrapped desc never clips!
                        let c1_rect = Rect::from_min_size(egui::pos2(r_start.x + pad_x, r_start.y + pad_y), Vec2::new(slot_w, 120.0));
                        let mut c1_ui = ui.new_child(UiBuilder::new().max_rect(c1_rect).layout(Layout::top_down(Align::Min)));
                        c1_ui.set_clip_rect(c1_rect.intersect(ui.clip_rect()));
                        c1_ui.spacing_mut().item_spacing.y = 2.0;
                        c1_ui.label(theme::bold_text(&slot.name, 12.8, theme.text_primary));
                        c1_ui.label(theme::body_text(&slot.desc, 11.2, theme.text_secondary));
                        let row_h = (c1_ui.min_rect().height() + pad_y * 2.0).max(52.0);
                        let row_rect = Rect::from_min_size(r_start, Vec2::new(table_w.max(w), row_h));
                        let mid_y = row_rect.center().y;

                        ui.painter().set(bg_idx, Shape::rect_filled(row_rect, Rounding::ZERO, theme.card));

                        let mut rx = r_start.x + pad_x + slot_w + gap;
                        for sub in &subs_snap {
                            let cur = slot.sub_groups.get(&sub.uid).cloned().unwrap_or_else(|| "DIRECT".to_string());
                            let sr = Rect::from_min_size(egui::pos2(rx, mid_y - 14.0), Vec2::new(sub_w, 28.0));
                            let mut sui = ui.new_child(UiBuilder::new().max_rect(sr).layout(Layout::left_to_right(Align::Center)));
                            if let Some(picked) = widgets::mac_select_box(
                                &mut sui,
                                theme,
                                format!("pg_{}_{}", slot.id, sub.uid),
                                sub_w,
                                &cur,
                                &sub.groups,
                                sub.is_current,
                            ) {
                                slot.sub_groups.insert(sub.uid.clone(), picked);
                                map_changed = true;
                            }
                            rx += sub_w + gap;
                        }

                        let st_rect = Rect::from_min_size(egui::pos2(rx, mid_y - 10.0), Vec2::new(status_w, 20.0));
                        let mut st_ui = ui.new_child(UiBuilder::new().max_rect(st_rect).layout(Layout::left_to_right(Align::Center)));
                        if ok {
                            widgets::pill(&mut st_ui, "已映射", theme.green, theme.green_soft, theme.green_border);
                        } else {
                            widgets::pill(&mut st_ui, "缺失组", theme.red, theme.red_soft_strong, theme.red_border);
                        }
                        rx += status_w + gap;

                        let op_rect = Rect::from_min_size(egui::pos2(rx, mid_y - 12.0), Vec2::new(op_w, 24.0));
                        let mut op_ui = ui.new_child(UiBuilder::new().max_rect(op_rect).layout(Layout::centered_and_justified(egui::Direction::LeftToRight)));
                        if slot.locked || slot.id == "direct" || slot.id == "default" {
                            op_ui.label(theme::body_text("锁定", 11.5, theme.text_muted));
                        } else if widgets::mac_text_button_colored(&mut op_ui, theme, "删除", theme.red).clicked() {
                            del_slot_id = Some(slot.id.clone());
                        }

                        ui.advance_cursor_after_rect(row_rect);
                        if i + 1 < n {
                            let (r, _) = ui.allocate_exact_size(Vec2::new(table_w.max(w), 1.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                        }
                    }
                });
            });

        if map_changed {
            self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
            let _ = self.cfg.save();
            self.show_toast("已更新代理组映射", false);
        }
        if let Some(id) = del_slot_id {
            match self.cfg.delete_slot(&id) {
                Ok((name, remapped)) => {
                    self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
                    let _ = self.cfg.save();
                    self.show_toast(
                        if remapped > 0 { format!("已删除「{name}」，{remapped} 条规则已切回默认槽位") } else { format!("已删除策略槽位「{name}」") },
                        false,
                    );
                }
                Err(e) => self.show_toast(e, true),
            }
        }

        if self.show_add_slot {
            ui.add_space(12.0);
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 122, 255, 90)))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 11.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("新增策略槽位", 12.5, theme.text_primary));
                            ui.label(theme::body_text("防重名校验，新增后自动出现在规则列表", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "取消", BtnKind::Default, true).clicked() {
                                self.show_add_slot = false;
                            }
                            if widgets::mac_button(ui, theme, "确定添加", BtnKind::Primary, true).clicked() {
                                match self.cfg.add_slot(self.new_slot_name.clone(), self.new_slot_desc.clone()) {
                                    Ok(_) => {
                                        mihomo::ensure_default_mappings(&mut self.cfg, &self.subs);
                                        self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
                                        let _ = self.cfg.save();
                                        let added = self.new_slot_name.trim().to_string();
                                        self.new_slot_name.clear();
                                        self.new_slot_desc.clear();
                                        self.show_add_slot = false;
                                        self.show_toast(format!("已新增策略槽位「{added}」"), false);
                                    }
                                    Err(e) => self.show_toast(e, true),
                                }
                            }
                            widgets::mac_input(ui, theme, &mut self.new_slot_desc, "说明（可选）", 165.0, false);
                            widgets::mac_input(ui, theme, &mut self.new_slot_name, "例如：开发 / GitHub", 165.0, false);
                        });
                    });
                });
        }
    }

    // ==================== VIEW 4: 账号同步（严格对齐 diff） ====================
    fn render_sync_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                let sep = |ui: &mut egui::Ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                };

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let st = if self.sync_token_input.trim().is_empty() { "未登录" } else if self.cfg.sync.email.is_empty() { "已登录" } else { self.cfg.sync.email.as_str() };
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("loncoo.com 账号同步", 13.0, theme.text_primary));
                            ui.label(theme::body_text(
                                format!("状态：{st} · 接口：{}/netrouteguard/api · 上次：{}", self.cfg.sync.server_url.trim_end_matches('/'), self.cfg.sync.last_sync_at),
                                11.2,
                                theme.text_secondary,
                            ));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, if self.sync_busy { "同步中..." } else { "加密推送本地" }, BtnKind::Primary, true).clicked() && !self.sync_busy {
                                let _ = self.secrets.set(KEY_SYNC_TOKEN, &self.sync_token_input);
                                let _ = self.secrets.set(KEY_SYNC_PASSPHRASE, &self.sync_passphrase_input);
                                let payload = self.cfg.to_sync_payload();
                                let pass = self.sync_passphrase_input.clone();
                                let token = self.sync_token_input.clone();
                                let server = self.cfg.sync.server_url.clone();
                                let base_ver = self.cfg.sync.cloud_version;
                                let next_ver = base_ver.saturating_add(1).max(self.cfg.sync.local_version);
                                self.sync_busy = true;
                                let (tx, rx) = mpsc::channel();
                                self.sync_rx = Some(rx);
                                thread::spawn(move || {
                                    let res = sync::encrypt_payload(&payload, &pass, next_ver).and_then(|env| {
                                        sync::push_to_cloud(&server, &token, base_ver, &env).map(|(v, m)| (m, Some(payload), v))
                                    });
                                    let _ = tx.send(res);
                                });
                            }
                            if widgets::mac_button(ui, theme, "拉取云端", BtnKind::Default, true).clicked() && !self.sync_busy {
                                let _ = self.secrets.set(KEY_SYNC_TOKEN, &self.sync_token_input);
                                let _ = self.secrets.set(KEY_SYNC_PASSPHRASE, &self.sync_passphrase_input);
                                let pass = self.sync_passphrase_input.clone();
                                let token = self.sync_token_input.clone();
                                let server = self.cfg.sync.server_url.clone();
                                self.sync_busy = true;
                                let (tx, rx) = mpsc::channel();
                                self.sync_rx = Some(rx);
                                thread::spawn(move || {
                                    let res = sync::pull_from_cloud(&server, &token).and_then(|(ver, opt)| {
                                        if let Some(env) = opt {
                                            Ok((format!("已拉取并解密云端 v{ver}"), Some(sync::decrypt_envelope(&env, &pass)?), ver))
                                        } else {
                                            Ok(("云端暂无备份数据".to_string(), None, 0))
                                        }
                                    });
                                    let _ = tx.send(res);
                                });
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 10.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("账号登录 / 注册", 12.5, theme.text_primary));
                            ui.label(theme::body_text("密码仅用于换取 90 天 Token（DPAPI 加密），不落盘", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !self.sync_token_input.trim().is_empty() {
                                if widgets::mac_button(ui, theme, "退出登录", BtnKind::Default, true).clicked() {
                                    let srv = self.cfg.sync.server_url.clone();
                                    let tok = self.sync_token_input.clone();
                                    thread::spawn(move || { let _ = sync::auth_logout(&srv, &tok); });
                                    self.sync_token_input.clear();
                                    let _ = self.secrets.set(KEY_SYNC_TOKEN, "");
                                    self.show_toast("已退出登录", false);
                                }
                            } else {
                                if widgets::mac_button(ui, theme, "注册", BtnKind::Default, true).clicked() && !self.sync_busy {
                                    let (s, e, p) = (self.cfg.sync.server_url.clone(), self.cfg.sync.email.clone(), self.sync_password_input.clone());
                                    self.sync_busy = true;
                                    let (tx, rx) = mpsc::channel();
                                    self.auth_rx = Some(rx);
                                    thread::spawn(move || {
                                        let _ = tx.send(sync::auth_register(&s, &e, &p).map(|a| (format!("注册并登录成功：{}", a.email), a.token, a.email)));
                                    });
                                }
                                if widgets::mac_button(ui, theme, "登录", BtnKind::Primary, true).clicked() && !self.sync_busy {
                                    let (s, e, p) = (self.cfg.sync.server_url.clone(), self.cfg.sync.email.clone(), self.sync_password_input.clone());
                                    self.sync_busy = true;
                                    let (tx, rx) = mpsc::channel();
                                    self.auth_rx = Some(rx);
                                    thread::spawn(move || {
                                        let _ = tx.send(sync::auth_login(&s, &e, &p).map(|a| (format!("登录成功：{}", a.email), a.token, a.email)));
                                    });
                                }
                                widgets::mac_input(ui, theme, &mut self.sync_password_input, "密码（≥8位）", 130.0, true);
                                if widgets::mac_input(ui, theme, &mut self.cfg.sync.email, "邮箱 / 用户名", 165.0, false).changed() {
                                    let _ = self.cfg.save();
                                }
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 10.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("端到端加密口令（E2EE）", 12.5, theme.text_primary));
                            ui.label(theme::body_text("Argon2id + AES-256-GCM 客户端加密，服务端零知识存储", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::pill(ui, "已启用", theme.green, theme.green_soft, theme.green_border);
                            widgets::mac_input(ui, theme, &mut self.sync_passphrase_input, "同步加密口令", 210.0, true);
                        });
                    });
                });
            });

        ui.add_space(12.0);
        let diff_rows = sync::diff_local_vs_remote(&self.cfg, self.remote_payload.as_ref());
        let same_rows: Vec<&SyncDiffRow> = diff_rows.iter().filter(|r| r.matched).collect();
        let diff_list: Vec<&SyncDiffRow> = diff_rows.iter().filter(|r| !r.matched).collect();

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;
                let mid_w = 48.0_f32;
                let left_w = ((w - mid_w) * 0.5).floor();
                let right_w = w - mid_w - left_w;

                render_aligned_header(
                    ui,
                    theme,
                    left_w,
                    mid_w,
                    right_w,
                    &format!("本地规则（v{}）", self.cfg.sync.local_version),
                    "对比",
                    &format!("loncoo.com 云端解密视图（v{}）", self.cfg.sync.cloud_version),
                );

                let draw_grp = |ui: &mut egui::Ui, is_same: bool, title: &str, items: &[&SyncDiffRow]| {
                    if items.is_empty() {
                        return;
                    }
                    let (bg, fg, brd) = if is_same { (theme.green_soft, theme.green, theme.green_border) } else { (theme.red_soft_strong, theme.red, theme.red_border) };
                    Frame::none().fill(bg).inner_margin(Margin::symmetric(14.0, 5.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme::bold_text(title, 11.0, fg));
                    });
                    let (l, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                    ui.painter().rect_filled(l, Rounding::ZERO, brd);
                    for (i, row) in items.iter().enumerate() {
                        render_aligned_3col_row(
                            ui,
                            theme,
                            is_same,
                            left_w,
                            mid_w,
                            right_w,
                            if is_same { theme.card } else { theme.red_soft },
                            if is_same { theme.divider } else { theme.red_border },
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(theme::mono_text(widgets::ellipsize_text(&row.name, 26), 11.5, theme.text_primary));
                                    widgets::pill(
                                        ui,
                                        &widgets::ellipsize_text(&row.left, 18),
                                        if is_same { theme.green } else { theme.blue },
                                        if is_same { theme.green_soft } else { theme.blue_soft },
                                        if is_same { theme.green_border } else { Color32::TRANSPARENT },
                                    );
                                });
                            },
                            |ui| {
                                widgets::pill(
                                    ui,
                                    &widgets::ellipsize_text(&row.right, 22),
                                    if is_same { theme.green } else { theme.red },
                                    if is_same { theme.green_soft } else { theme.red_soft_strong },
                                    if is_same { theme.green_border } else { theme.red_border },
                                );
                            },
                        );
                        if i + 1 < items.len() {
                            let (r, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::ZERO, if is_same { theme.divider } else { theme.red_border });
                        }
                    }
                };

                draw_grp(ui, true, &format!("一致项 · 置顶（{}）", same_rows.len()), &same_rows);
                draw_grp(ui, false, &format!("差异项 · 下方红色高亮（{}）", diff_list.len()), &diff_list);
            });
    }

    // ==================== VIEW 5: 大模型设置 ====================
    fn render_llm_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            for p in llm::PRESETS {
                let active = self.cfg.llm.preset == p.id;
                let g = ui.painter().layout_no_wrap(p.label.to_string(), egui::FontId::proportional(12.0), theme.text_primary);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 22.0, 28.0), Sense::click());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                ui.painter().rect_filled(rect, Rounding::same(14.0), if active { theme.blue_soft } else { theme.card });
                ui.painter().rect_stroke(rect, Rounding::same(14.0), Stroke::new(1.0_f32, if active { Color32::from_rgba_unmultiplied(0, 122, 255, 90) } else { theme.card_border }));
                ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, p.label, egui::FontId::proportional(12.0), if active { theme.blue } else { theme.text_secondary });
                if resp.clicked() {
                    self.cfg.llm.preset = p.id.to_string();
                    self.cfg.llm.base_url = p.base_url.to_string();
                    self.cfg.llm.model = p.models[0].to_string();
                    let _ = self.cfg.save();
                }
            }
        });
        ui.add_space(12.0);

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                let sep = |ui: &mut egui::Ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                };
                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("API Base URL", 13.0, theme.text_primary));
                            ui.label(theme::body_text("默认小米 MiMo（兼容 OpenAI 格式）", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_input(ui, theme, &mut self.cfg.llm.base_url, "https://api.xiaomimimo.com/v1", 280.0, false).changed() {
                                let _ = self.cfg.save();
                            }
                        });
                    });
                });
                sep(ui);
                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("API Key（DPAPI 加密存本机）", 13.0, theme.text_primary));
                            ui.label(theme::body_text("默认不同步至云端", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, if self.llm_busy { "测试中..." } else { "测试连接" }, BtnKind::Default, true).clicked() && !self.llm_busy {
                                let _ = self.secrets.set(KEY_LLM_API, &self.llm_key_input);
                                let (c, k) = (self.cfg.llm.clone(), self.llm_key_input.clone());
                                self.llm_busy = true;
                                let (tx, rx) = mpsc::channel();
                                self.llm_test_rx = Some(rx);
                                thread::spawn(move || { let _ = tx.send(llm::test_connection(&c, &k)); });
                            }
                            if widgets::mac_input(ui, theme, &mut self.llm_key_input, "sk-... 或 tp-...", 220.0, true).lost_focus() {
                                let _ = self.secrets.set(KEY_LLM_API, &self.llm_key_input);
                            }
                        });
                    });
                });
                sep(ui);
                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("默认模型", 13.0, theme.text_primary));
                            ui.label(theme::body_text("推荐快速轻量模型做分类推荐", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let models = llm::PRESETS.iter().find(|p| p.id == self.cfg.llm.preset).map(|p| p.models).unwrap_or(&["mimo-v2.6-flash", "mimo-v2.6-pro"]);
                            egui::ComboBox::from_id_salt("llm_mod")
                                .width(280.0)
                                .selected_text(self.cfg.llm.model.clone())
                                .show_ui(ui, |ui| {
                                    for m in models {
                                        if ui.selectable_value(&mut self.cfg.llm.model, (*m).to_string(), *m).changed() {
                                            let _ = self.cfg.save();
                                        }
                                    }
                                });
                        });
                    });
                });
            });

        ui.add_space(12.0);
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(16.0, 12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(theme::bold_text("试运行：识别应用流量并推荐配置", 13.0, theme.text_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, if self.llm_busy { "分析中..." } else { "调用 MiMo 分析" }, BtnKind::Primary, true).clicked() && !self.llm_busy {
                            let _ = self.secrets.set(KEY_LLM_API, &self.llm_key_input);
                            let matched = self.compare_rows.iter().find(|r| r.app.eq_ignore_ascii_case(&self.llm_demo_app)).cloned();
                            let (doms, ips, hint) = match matched { Some(m) => (m.domains, m.ips, m.live_meta), None => (vec![], vec![], String::new()) };
                            self.trigger_llm_analyze(self.llm_demo_app.clone(), doms, ips, hint);
                        }
                        let apps: Vec<String> = self.compare_rows.iter().map(|r| r.app.clone()).collect();
                        egui::ComboBox::from_id_salt("llm_demo")
                            .width(195.0)
                            .selected_text(self.llm_demo_app.clone())
                            .show_ui(ui, |ui| {
                                for a in apps {
                                    ui.selectable_value(&mut self.llm_demo_app, a.clone(), a);
                                }
                            });
                    });
                });
                if let Some((app, adv)) = self.llm_last_result.clone() {
                    ui.add_space(10.0);
                    Frame::none().fill(theme.subtle_bg).stroke(Stroke::new(1.0_f32, theme.card_border)).rounding(Rounding::same(8.0)).inner_margin(Margin::same(12.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            widgets::pill(ui, &format!("{app} · {}", adv.recommend), theme.blue, theme.blue_soft, Color32::TRANSPARENT);
                            ui.label(theme::body_text(format!("置信度 {:.0}%", adv.confidence * 100.0), 11.5, theme.text_secondary));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if adv.recommend != "mixed" && widgets::mac_button(ui, theme, "确认写入规则", BtnKind::Default, true).clicked() {
                                    self.upsert_app_rule(&app, &adv.recommend, &adv.policy_slot);
                                    self.show_toast(format!("已写入 {app} 推荐规则"), false);
                                }
                            });
                        });
                        ui.label(theme::body_text(&adv.reason, 12.0, theme.text_primary));
                        ui.label(theme::mono_text(serde_json::to_string_pretty(&adv).unwrap_or_default(), 11.0, theme.text_secondary));
                    });
                }
            });
    }

    // ==================== VIEW 6: 关于与更新 ====================
    fn render_about_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(20.0, 18.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::app_badge(ui, 48.0, theme.blue);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(theme::bold_text("NetRouteGuard", 17.5, theme.text_primary));
                            widgets::pill(ui, &format!("v{}", core::APP_VERSION), theme.text_secondary, theme.seg_bg, Color32::TRANSPARENT);
                        });
                        ui.label(theme::body_text("Windows TUN 双 Dock 智能分流与流量对比管理工具 · Loncoo", 12.0, theme.text_secondary));
                        ui.label(theme::body_text("© 2026 Loncoo · MIT 开源协议 · Rust / eframe", 11.0, theme.text_muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "GitHub", BtnKind::Default, true).clicked() {
                            core::open_url(core::GITHUB_URL);
                        }
                        if widgets::mac_button(ui, theme, "访问 loncoo.com", BtnKind::Default, true).clicked() {
                            core::open_url(core::WEBSITE_URL);
                        }
                    });
                });
            });

        ui.add_space(12.0);
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                Frame::none().inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("启动时自动检查官网自更新", 13.0, theme.text_primary));
                            ui.label(theme::mono_text(core::VERSION_MANIFEST_URL, 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.latest_remote.is_some()
                                && widgets::mac_button(ui, theme, if self.update_downloading { "下载中..." } else { "下载并更新" }, BtnKind::Primary, true).clicked()
                            {
                                self.trigger_update_apply();
                            }
                            if widgets::mac_button(ui, theme, if self.update_checking { "检查中..." } else { "立即检查" }, BtnKind::Default, true).clicked() {
                                self.trigger_update_check(false);
                            }
                            if widgets::mac_switch(ui, &mut self.cfg.auto_check_update, theme.blue, theme.seg_bg).changed() {
                                let _ = self.cfg.save();
                            }
                            widgets::pill(
                                ui,
                                &self.update_status,
                                if self.latest_remote.is_some() { theme.blue } else { theme.green },
                                if self.latest_remote.is_some() { theme.blue_soft } else { theme.green_soft },
                                if self.latest_remote.is_some() { Color32::from_rgba_unmultiplied(0, 122, 255, 65) } else { theme.green_border },
                            );
                        });
                    });
                });
                let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                Frame::none().inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(theme::body_text(
                        format!("上次检查：{} · 启用 SHA-256 完整性校验", self.update_last_checked),
                        11.5,
                        theme.text_secondary,
                    ));
                });
            });
    }
}

impl eframe::App for NetRouteGuardV3App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.dark_applied != self.cfg.dark_mode {
            theme::apply_theme(ctx, self.cfg.dark_mode);
            self.dark_applied = self.cfg.dark_mode;
        }
        self.poll_background(ctx);
        let theme = Theme::get(self.cfg.dark_mode);

        // Fixed 232px Sidebar matching HTML
        egui::SidePanel::left("sidebar")
            .exact_width(232.0)
            .resizable(false)
            .frame(Frame::none().fill(theme.sidebar).inner_margin(Margin::symmetric(10.0, 12.0)))
            .show(ctx, |ui| {
                self.render_sidebar(ui, &theme);
                let div = Rect::from_min_max(
                    egui::pos2(ui.max_rect().right() + 9.0, ui.max_rect().top() - 12.0),
                    egui::pos2(ui.max_rect().right() + 10.0, ui.max_rect().bottom() + 12.0),
                );
                ui.painter().rect_filled(div, Rounding::ZERO, theme.divider);
            });

        // Unified 54px Top Toolbar
        egui::TopBottomPanel::top("toolbar")
            .exact_height(54.0)
            .frame(Frame::none().fill(theme.toolbar).inner_margin(Margin::symmetric(20.0, 0.0)))
            .show(ctx, |ui| {
                let (title, sub) = self.tab_meta();
                ui.horizontal_centered(|ui| {
                    ui.label(theme::bold_text(title, 15.0, theme.text_primary));
                    ui.add_space(4.0);
                    ui.label(theme::body_text(sub, 12.0, theme.text_secondary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(
                            ui,
                            &theme,
                            if self.reload_rx.is_some() { "重载中..." } else { "同步并重载 Mihomo" },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_sync_reload();
                        }
                        let t_icon = if self.cfg.dark_mode { Icon::Moon } else { Icon::Sun };
                        let t_lbl = if self.cfg.dark_mode { "浅色" } else { "深色" };
                        if widgets::mac_button_icon(ui, &theme, t_icon, t_lbl, false).clicked() {
                            self.cfg.dark_mode = !self.cfg.dark_mode;
                            let _ = self.cfg.save();
                        }
                    });
                });
                let bottom_line = Rect::from_min_max(
                    egui::pos2(ui.max_rect().left() - 20.0, ui.max_rect().bottom() - 1.0),
                    egui::pos2(ui.max_rect().right() + 20.0, ui.max_rect().bottom()),
                );
                ui.painter().rect_filled(bottom_line, Rounding::ZERO, theme.divider);
            });

        // Main Canvas
        egui::CentralPanel::default()
            .frame(Frame::none().fill(theme.canvas).inner_margin(Margin::symmetric(20.0, 16.0)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.render_tun_off_banner(ui, &theme);
                    self.render_update_banner(ui, &theme);
                    match self.tab {
                        Tab::Compare => self.render_compare_view(ui, &theme),
                        Tab::Rules => self.render_rules_view(ui, &theme),
                        Tab::Groups => self.render_groups_view(ui, &theme),
                        Tab::Sync => self.render_sync_view(ui, &theme),
                        Tab::Llm => self.render_llm_view(ui, &theme),
                        Tab::About => self.render_about_view(ui, &theme),
                    }
                    ui.add_space(16.0);
                });
            });

        widgets::draw_toast(ctx, &theme, &self.toast);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.cfg.auto_off_on_exit {
            mihomo::shutdown_cleanup_sync();
        }
    }
}

fn main() -> eframe::Result<()> {
    // Enforce single running instance without running on_exit cleanup on duplicate launch
    let Some(_instance_guard) = single_instance::SingleInstanceGuard::acquire(single_instance::MUTEX_NAME) else {
        single_instance::focus_existing_window();
        return Ok(());
    };

    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1260.0, 820.0])
        .with_min_inner_size([980.0, 650.0]);
    if let Some(ic) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(ic));
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "NetRouteGuard v3.2 — TUN 双 Dock 分流管理",
        options,
        Box::new(|cc| Ok(Box::new(NetRouteGuardV3App::new(cc)))),
    )
}
