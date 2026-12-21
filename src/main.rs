#![windows_subsystem = "windows"]

mod cn_cidrs;
mod config_v3;
mod core;
mod geo;
mod icons;
mod llm;
mod mihomo;
mod secrets;
mod sync;
mod theme;
mod widgets;

use config_v3::{AiAdvice, ConfigV3, RouteRule, SyncPayload};
use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Layout, Margin, Rect, RichText, Rounding, Sense,
    Stroke, TextEdit, Vec2,
};
use icons::Icon;
use mihomo::{ClashSubscription, MihomoStatus, TrafficCompareRow};
use secrets::{SecretStore, KEY_LLM_API, KEY_SYNC_PASSPHRASE, KEY_SYNC_TOKEN};
use std::collections::HashSet;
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
enum CompareFilter {
    All,
    Same,
    Diff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleFilter {
    All,
    App,
    Domain,
    Ai,
}

struct NetRouteGuardV3App {
    tab: Tab,
    cfg: ConfigV3,
    secrets: SecretStore,
    dark_applied: bool,

    // Live Clash / Mihomo state
    mihomo_status: MihomoStatus,
    subs: Vec<ClashSubscription>,
    last_conns: Vec<mihomo::RawConnection>,
    compare_rows: Vec<TrafficCompareRow>,
    geo_cache: std::collections::HashMap<String, geo::GeoEntry>,
    geo_inflight: HashSet<String>,
    geo_rx: Option<Receiver<Vec<geo::GeoEntry>>>,
    last_refresh: Instant,
    poll_rx: Option<Receiver<(MihomoStatus, bool, Vec<mihomo::RawConnection>)>>,
    reload_rx: Option<Receiver<Result<String, String>>>,
    tun_toggle_rx: Option<Receiver<Result<(bool, String), String>>>,
    sys_proxy_enabled: bool,
    tun_busy: bool,

    // Page 1: Traffic Comparison
    compare_filter: CompareFilter,
    compare_search: String,
    expanded_compare: HashSet<String>,

    // Page 2: Rules List
    rule_filter: RuleFilter,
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

        // Try decrypting cached cloud snapshot if passphrase is stored
        let remote_payload = if !sync_passphrase_input.is_empty() {
            sync::load_local_encrypted_cache()
                .and_then(|env| sync::decrypt_envelope(&env, &sync_passphrase_input).ok())
        } else {
            None
        };

        let geo_cache = geo::load_cache();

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
            subs,
            last_conns: Vec::new(),
            compare_rows: Vec::new(),
            geo_cache,
            geo_inflight: HashSet::new(),
            geo_rx: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            poll_rx: None,
            reload_rx: None,
            tun_toggle_rx: None,
            sys_proxy_enabled: mihomo::get_system_proxy_enabled(),
            tun_busy: false,

            compare_filter: CompareFilter::All,
            compare_search: String::new(),
            expanded_compare: HashSet::new(),

            rule_filter: RuleFilter::All,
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

        app.refresh_compare_from_empty();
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

    fn refresh_compare_from_empty(&mut self) {
        let uid = self.active_sub_uid().to_string();
        self.compare_rows = mihomo::build_traffic_compare(&self.cfg, &self.last_conns, &uid, &self.geo_cache);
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
        // Always ensure loncoo.com geo is checked if not cached yet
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
            let mut results = Vec::new();
            for item in todo {
                results.push(geo::lookup_geo(&item));
            }
            let _ = tx.send(results);
        });
    }

    fn register_auto_direct_domains(&mut self, entries: &[geo::GeoEntry]) {
        if !self.cfg.auto_direct_lan_and_cn {
            return;
        }
        let mut added = false;
        for e in entries {
            if !e.is_default_direct() {
                continue;
            }
            // Register resolved domains (avoid cluttering rule list with raw ephemeral IPs)
            if e.key.parse::<std::net::IpAddr>().is_ok() {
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
            let res = mihomo::sync_rules_and_reload(&cfg, &subs);
            let _ = tx.send(res);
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
        if let Some(existing) = self
            .cfg
            .rules
            .iter_mut()
            .find(|r| r.kind == "app" && r.pattern.trim().to_lowercase() == lower)
        {
            existing.mode = mode.to_string();
            existing.slot = if mode == "direct" {
                "direct".to_string()
            } else {
                slot.to_string()
            };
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
                    slot: if mode == "direct" {
                        "direct".to_string()
                    } else {
                        slot.to_string()
                    },
                    enabled: true,
                    ai: None,
                },
            );
        }
        self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
        let _ = self.cfg.save();
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.poll_rx {
            if let Ok((st, sys_proxy, conns)) = rx.try_recv() {
                self.mihomo_status = st;
                self.sys_proxy_enabled = sys_proxy;
                self.last_conns = conns;
                let uid = self.active_sub_uid().to_string();
                self.compare_rows = mihomo::build_traffic_compare(&self.cfg, &self.last_conns, &uid, &self.geo_cache);
                self.enqueue_unknown_geo();
                self.poll_rx = None;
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
        if let Some(rx) = &self.geo_rx {
            if let Ok(entries) = rx.try_recv() {
                for e in &entries {
                    self.geo_inflight.remove(&e.key);
                    self.geo_cache.insert(e.key.clone(), e.clone());
                }
                geo::save_cache(&self.geo_cache);
                self.register_auto_direct_domains(&entries);
                let uid = self.active_sub_uid().to_string();
                self.compare_rows = mihomo::build_traffic_compare(&self.cfg, &self.last_conns, &uid, &self.geo_cache);
                self.geo_rx = None;
                ctx.request_repaint();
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
                            self.update_status = format!("已是最新版本 (v{})", core::APP_VERSION);
                            self.latest_remote = None;
                        }
                    }
                    Err(e) => {
                        self.update_status = "检查更新失败".to_string();
                        self.latest_remote = None;
                        let _ = e;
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
                "左侧为配置规则，右侧为 TUN 实时走向 · 相同置顶，不同下方红色高亮",
            ),
            Tab::Rules => (
                "分流规则",
                "简洁列表管理应用与域名规则，修改即同步至 Clash Verge 覆写文件",
            ),
            Tab::Groups => (
                "订阅代理组",
                "表格维护不同订阅的代理组映射，切换订阅时自动保持规则一致",
            ),
            Tab::Sync => (
                "账号同步",
                "通过 loncoo.com 进行端到端加密同步（Argon2id + AES-256-GCM）",
            ),
            Tab::Llm => (
                "大模型设置",
                "默认接入小米 MiMo（OpenAI 兼容接口），辅助识别流量并推荐配置",
            ),
            Tab::About => (
                "关于与更新",
                "版本信息、启动检查官网自更新（loncoo.com）与开源说明",
            ),
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let diff_count = self.compare_rows.iter().filter(|r| !r.matched).count();
        let rule_count = self.cfg.rules.len();
        let has_update = self.latest_remote.is_some();

        ui.vertical(|ui| {
            // macOS traffic-lights header row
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

            ui.add_space(12.0);
            // Brand
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                icons::app_badge(ui, 28.0, theme.blue);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.label(theme::bold_text("NetRouteGuard", 13.0, theme.text_primary));
                    ui.label(theme::body_text("TUN 智能分流管理", 11.0, theme.text_secondary));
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
                let icon_rect = Rect::from_center_size(
                    egui::pos2(rect.left() + 18.0, rect.center().y),
                    Vec2::splat(16.0),
                );
                icons::draw_icon(ui.painter(), icon_rect, icon, fg);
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
                    let g = ui.painter().layout_no_wrap(
                        btxt.clone(),
                        egui::FontId::proportional(10.5),
                        bfg,
                    );
                    let bw = (g.size().x + 11.0).max(20.0);
                    let brect = Rect::from_center_size(
                        egui::pos2(rect.right() - bw * 0.5 - 8.0, rect.center().y),
                        Vec2::new(bw, 17.0),
                    );
                    ui.painter().rect_filled(brect, Rounding::same(9.0), bbg);
                    ui.painter().text(
                        brect.center(),
                        egui::Align2::CENTER_CENTER,
                        btxt,
                        egui::FontId::proportional(10.5),
                        bfg,
                    );
                }
                if resp.clicked() {
                    self.tab = t;
                }
                ui.add_space(2.0);
            }

            // Bottom pinned status cards
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                // Card 2: loncoo sync status
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::symmetric(10.0, 9.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.horizontal(|ui| {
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
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(theme::body_text("E2EE", 10.5, theme.text_muted));
                                });
                            });
                            ui.label(theme::body_text(
                                format!(
                                    "本地 v{} · 云端 v{}",
                                    self.cfg.sync.local_version, self.cfg.sync.cloud_version
                                ),
                                11.0,
                                theme.text_secondary,
                            ));
                        });
                    });

                ui.add_space(8.0);

                // Card 1: One-click TUN + System Proxy + Open Clash Verge
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::symmetric(10.0, 9.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 5.0;
                            let mut tun_on = self.mihomo_status.tun_enabled && self.sys_proxy_enabled;
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                let dot_c = if tun_on {
                                    Color32::from_rgb(48, 209, 88)
                                } else if self.mihomo_status.connected {
                                    theme.orange
                                } else {
                                    theme.red_dot
                                };
                                ui.painter().circle_filled(r.center(), 3.5, dot_c);
                                ui.label(theme::bold_text("一键 TUN", 11.5, theme.text_primary));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::mac_switch(ui, &mut tun_on, theme.blue, theme.seg_bg).changed() {
                                        self.trigger_tun_toggle(tun_on);
                                    }
                                });
                            });
                            ui.horizontal_wrapped(|ui| {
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
                                    if self.sys_proxy_enabled { "系统代理：开启" } else { "系统代理：关闭" },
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
                            let ep_short: String = self.mihomo_status.endpoint_label.chars().take(24).collect();
                            ui.label(theme::body_text(format!("管道：{ep_short}"), 10.5, theme.text_secondary));
                            ui.label(theme::body_text(format!("订阅：{}", self.active_sub_name()), 10.5, theme.text_secondary));

                            let (div_r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                            ui.painter().rect_filled(div_r, Rounding::ZERO, theme.divider);

                            ui.horizontal(|ui| {
                                ui.label(theme::body_text("退出自动关代理和 TUN", 10.5, theme.text_primary));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::mac_switch(ui, &mut self.cfg.auto_off_on_exit, theme.blue, theme.seg_bg).changed() {
                                        let _ = self.cfg.save();
                                    }
                                });
                            });

                            if widgets::mac_button(ui, theme, "打开 Clash Verge", BtnKind::Default, true)
                                .clicked()
                            {
                                match mihomo::open_clash_verge() {
                                    Ok(msg) => self.show_toast(msg, false),
                                    Err(e) => self.show_toast(e, true),
                                }
                            }
                        });
                    });
            });
        });
    }

    fn render_tun_off_banner(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        if self.mihomo_status.tun_enabled && self.sys_proxy_enabled {
            return;
        }
        Frame::none()
            .fill(theme.amber_soft)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 149, 0, 72)))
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
                        Color32::from_rgba_unmultiplied(255, 149, 0, 72),
                    );
                    ui.label(theme::body_text(
                        "未开启 TUN 与系统代理，海外应用（如 Codex / ChatGPT）可能连接超时",
                        12.5,
                        theme.text_primary,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "打开 Clash Verge", BtnKind::Default, true)
                            .clicked()
                        {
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
                    widgets::pill(
                        ui,
                        "发现新版本",
                        theme.blue,
                        theme.card,
                        Color32::from_rgba_unmultiplied(0, 122, 255, 70),
                    );
                    ui.label(theme::body_text(
                        format!(
                            "启动检查官网发现 v{}（SHA-256 校验更新）",
                            info.version
                        ),
                        12.5,
                        theme.text_primary,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "忽略", BtnKind::Ghost, true).clicked() {
                            self.update_banner_dismissed = true;
                        }
                        if widgets::mac_button(ui, theme, "查看详情", BtnKind::Ghost, true).clicked()
                        {
                            self.tab = Tab::About;
                        }
                        let btn_lbl = if self.update_downloading {
                            "下载中..."
                        } else {
                            "立即更新"
                        };
                        if widgets::mac_button(ui, theme, btn_lbl, BtnKind::Primary, true).clicked() {
                            self.trigger_update_apply();
                        }
                    });
                });
            });
        ui.add_space(12.0);
    }

    // ==================== VIEW 1: 流量对比 ====================
    fn render_compare_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let same_total = self.compare_rows.iter().filter(|r| r.matched).count();
        let diff_total = self.compare_rows.iter().filter(|r| !r.matched).count();

        ui.horizontal_wrapped(|ui| {
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.compare_filter,
                &[
                    (CompareFilter::All, "全部显示"),
                    (CompareFilter::Same, "仅看一致"),
                    (CompareFilter::Diff, "仅看差异"),
                ],
                false,
            );
            widgets::pill(
                ui,
                &format!("一致 {same_total}（置顶）"),
                theme.green,
                theme.green_soft,
                theme.green_border,
            );
            widgets::pill(
                ui,
                &format!("差异 {diff_total}（下方高亮）"),
                theme.red,
                theme.red_soft_strong,
                theme.red_border,
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "一键修复全部差异", BtnKind::Default, false)
                    .clicked()
                {
                    let to_fix: Vec<(String, String, String, Vec<String>)> = self
                        .compare_rows
                        .iter()
                        .filter(|r| !r.matched)
                        .map(|r| {
                            (
                                r.app.clone(),
                                r.recommended_fix_mode.clone(),
                                r.recommended_fix_slot.clone(),
                                r.conn_ids.clone(),
                            )
                        })
                        .collect();
                    let count = to_fix.len();
                    if count == 0 {
                        self.show_toast("当前没有差异项", false);
                    } else {
                        let mut close_ids = Vec::new();
                        for (app, mode, slot, ids) in to_fix {
                            self.upsert_app_rule(&app, &mode, &slot);
                            close_ids.extend(ids);
                        }
                        if !close_ids.is_empty() {
                            thread::spawn(move || {
                                mihomo::close_connections(&close_ids);
                            });
                        }
                        self.trigger_sync_reload();
                        self.show_toast(format!("已修复 {count} 项差异，正在同步并重载 Mihomo"), false);
                    }
                }
                ui.add(
                    TextEdit::singleline(&mut self.compare_search)
                        .hint_text("搜索应用或域名...")
                        .desired_width(175.0),
                );
            });
        });

        ui.add_space(10.0);
        // Column Header aligned with rows
        let full_w = ui.available_width();
        let mid_w = 50.0;
        let col_w = ((full_w - mid_w - 28.0) * 0.5).max(160.0);
        Frame::none()
            .fill(theme.table_head)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 7.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 16.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(theme::bold_text("配置规则（预期流量走向）", 11.5, theme.text_secondary));
                        },
                    );
                    ui.allocate_ui_with_layout(
                        Vec2::new(mid_w, 16.0),
                        Layout::centered_and_justified(egui::Direction::LeftToRight),
                        |ui| {
                            ui.label(theme::bold_text("对齐", 11.5, theme.text_secondary));
                        },
                    );
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 16.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(theme::bold_text("实时流量走向（Mihomo TUN 实际命中）", 11.5, theme.text_secondary));
                        },
                    );
                });
            });

        ui.add_space(10.0);
        let q = self.compare_search.trim().to_lowercase();
        let filtered: Vec<TrafficCompareRow> = self
            .compare_rows
            .iter()
            .filter(|r| {
                match self.compare_filter {
                    CompareFilter::Same if !r.matched => return false,
                    CompareFilter::Diff if r.matched => return false,
                    _ => {}
                }
                if q.is_empty() {
                    return true;
                }
                r.app.to_lowercase().contains(&q)
                    || r.domains.iter().any(|d| d.to_lowercase().contains(&q))
            })
            .cloned()
            .collect();

        let same_rows: Vec<&TrafficCompareRow> = filtered.iter().filter(|r| r.matched).collect();
        let diff_rows: Vec<&TrafficCompareRow> = filtered.iter().filter(|r| !r.matched).collect();

        let mut action_fix: Option<(String, String, String, Vec<String>)> = None;
        let mut action_ai: Option<(String, Vec<String>, Vec<String>, String)> = None;

        // TOP: Same rows (pinned)
        if !same_rows.is_empty() {
            self.render_compare_group(
                ui,
                theme,
                true,
                &format!("一致项 · 已置顶（{}）", same_rows.len()),
                "配置与实际走向完全对齐",
                &same_rows,
                col_w,
                mid_w,
                &mut action_fix,
                &mut action_ai,
            );
            ui.add_space(12.0);
        }

        // BOTTOM: Diff rows (red highlighted!)
        if !diff_rows.is_empty() {
            self.render_compare_group(
                ui,
                theme,
                false,
                &format!("差异项 · 下方红色高亮（{}）", diff_rows.len()),
                "建议修正并断开旧连接，立即生效",
                &diff_rows,
                col_w,
                mid_w,
                &mut action_fix,
                &mut action_ai,
            );
        }

        if same_rows.is_empty() && diff_rows.is_empty() {
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, theme.card_border))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::same(28.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(theme::body_text(
                            "当前没有匹配的流量记录（请确认 Clash Verge 已开启 TUN）",
                            12.5,
                            theme.text_secondary,
                        ));
                    });
                });
        }

        if let Some((app, mode, slot, ids)) = action_fix {
            self.upsert_app_rule(&app, &mode, &slot);
            if !ids.is_empty() {
                thread::spawn(move || {
                    mihomo::close_connections(&ids);
                });
            }
            self.trigger_sync_reload();
            self.show_toast(format!("已修正 {app} 并触发断连重连"), false);
        }
        if let Some((app, domains, ips, hint)) = action_ai {
            self.tab = Tab::Llm;
            self.llm_demo_app = app.clone();
            self.trigger_llm_analyze(app, domains, ips, hint);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_compare_group(
        &mut self,
        ui: &mut egui::Ui,
        theme: &Theme,
        is_same: bool,
        title: &str,
        sub: &str,
        rows: &[&TrafficCompareRow],
        col_w: f32,
        mid_w: f32,
        action_fix: &mut Option<(String, String, String, Vec<String>)>,
        action_ai: &mut Option<(String, Vec<String>, Vec<String>, String)>,
    ) {
        let card_border = if is_same { theme.card_border } else { theme.red_border };
        let head_bg = if is_same { theme.green_soft } else { theme.red_soft_strong };
        let head_fg = if is_same { theme.green } else { theme.red };

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;

                // Group header
                Frame::none()
                    .fill(head_bg)
                    .rounding(Rounding { nw: 9.0, ne: 9.0, sw: 0.0, se: 0.0 })
                    .inner_margin(Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(theme::bold_text(title, 12.0, head_fg));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(theme::body_text(sub, 11.5, head_fg));
                            });
                        });
                    });

                for (idx, row) in rows.iter().enumerate() {
                    let row_bg = if is_same { theme.card } else { theme.red_soft };
                    let sep_color = if is_same { theme.divider } else { theme.red_border };
                    let is_open = self.expanded_compare.contains(&row.key);

                    let resp_frame = Frame::none()
                        .fill(row_bg)
                        .inner_margin(Margin::symmetric(14.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                // LEFT: Configured Rule
                                ui.allocate_ui_with_layout(
                                    Vec2::new(col_w, 46.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.horizontal(|ui| {
                                            let (g_fg, g_bg) = if !is_same {
                                                (theme.red, theme.red_soft_strong)
                                            } else if row.cfg_mode == "proxy" {
                                                (theme.blue, theme.blue_soft)
                                            } else {
                                                (theme.green, theme.green_soft)
                                            };
                                            widgets::glyph_badge(ui, &row.glyph, g_fg, g_bg);
                                            ui.label(theme::bold_text(&row.app, 13.0, theme.text_primary));
                                            let (p_fg, p_bg, p_b) = if row.cfg_mode == "proxy" {
                                                (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 60))
                                            } else if is_same {
                                                (theme.green, theme.green_soft, theme.green_border)
                                            } else {
                                                (theme.text_secondary, theme.seg_bg, theme.card_border)
                                            };
                                            widgets::pill(ui, &row.cfg_label, p_fg, p_bg, p_b);
                                        });
                                        ui.horizontal(|ui| {
                                            ui.label(theme::body_text(&row.note, 11.5, theme.text_secondary));
                                            if !row.geo_label.is_empty() {
                                                let (gfg, gbg, gbrd) = match row.geo_region.as_str() {
                                                    "lan" | "china" => (theme.green, theme.green_soft, theme.green_border),
                                                    "overseas" => (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 55)),
                                                    _ => (theme.text_muted, theme.seg_bg, Color32::TRANSPARENT),
                                                };
                                                widgets::pill(ui, &format!("属地：{}", row.geo_label), gfg, gbg, gbrd);
                                            }
                                        });
                                    },
                                );

                                // MIDDLE: Alignment indicator (= / ≠)
                                ui.allocate_ui_with_layout(
                                    Vec2::new(mid_w, 46.0),
                                    Layout::centered_and_justified(egui::Direction::LeftToRight),
                                    |ui| {
                                        ui.label(theme::bold_text(
                                            if is_same { "=" } else { "≠" },
                                            15.0,
                                            if is_same { theme.green } else { theme.red },
                                        ));
                                    },
                                );

                                // RIGHT: Live Actual Flow
                                ui.allocate_ui_with_layout(
                                    Vec2::new(col_w, 46.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.horizontal_wrapped(|ui| {
                                            let (p_fg, p_bg, p_b) = if !is_same {
                                                (theme.red, theme.red_soft_strong, theme.red_border)
                                            } else if row.live_mode == "proxy" {
                                                (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 60))
                                            } else {
                                                (theme.green, theme.green_soft, theme.green_border)
                                            };
                                            widgets::pill(ui, &row.live_label, p_fg, p_bg, p_b);
                                            ui.label(theme::body_text(
                                                &row.live_meta,
                                                11.5,
                                                if is_same { theme.text_secondary } else { theme.red },
                                            ));
                                        });
                                        ui.horizontal_wrapped(|ui| {
                                            if !is_same {
                                                if widgets::mac_button(
                                                    ui,
                                                    theme,
                                                    "一键修正并断连重连",
                                                    BtnKind::Danger,
                                                    true,
                                                )
                                                .clicked()
                                                {
                                                    *action_fix = Some((
                                                        row.app.clone(),
                                                        row.recommended_fix_mode.clone(),
                                                        row.recommended_fix_slot.clone(),
                                                        row.conn_ids.clone(),
                                                    ));
                                                }
                                                if widgets::mac_button(
                                                    ui,
                                                    theme,
                                                    "MiMo 分析",
                                                    BtnKind::Default,
                                                    true,
                                                )
                                                .clicked()
                                                {
                                                    *action_ai = Some((
                                                        row.app.clone(),
                                                        row.domains.clone(),
                                                        row.ips.clone(),
                                                        row.live_meta.clone(),
                                                    ));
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
                            });
                        });

                    // Left 3px red accent bar for diff rows matching the HTML!
                    if !is_same {
                        let bar = Rect::from_min_max(
                            resp_frame.response.rect.left_top(),
                            egui::pos2(resp_frame.response.rect.left() + 3.0, resp_frame.response.rect.bottom()),
                        );
                        ui.painter().rect_filled(bar, Rounding::ZERO, theme.red_dot);
                    }

                    if is_open {
                        Frame::none()
                            .fill(if is_same { theme.subtle_bg } else { theme.tint(theme.red_dot) })
                            .inner_margin(Margin::symmetric(44.0, 8.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let dom = if row.domains.is_empty() {
                                        "无域名记录".to_string()
                                    } else {
                                        row.domains.join(", ")
                                    };
                                    ui.label(theme::body_text("域名/IP：", 11.5, theme.text_secondary));
                                    ui.label(theme::mono_text(dom, 11.5, theme.text_primary));
                                    ui.add_space(12.0);
                                    ui.label(theme::body_text(format!("流量：{}", row.bytes_text), 11.5, theme.text_secondary));
                                    ui.add_space(12.0);
                                    ui.label(theme::body_text("命中规则：", 11.5, theme.text_secondary));
                                    ui.label(theme::mono_text(&row.rule_hit, 11.5, theme.text_primary));
                                });
                            });
                    }

                    if idx + 1 < rows.len() {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                        ui.painter().rect_filled(r, Rounding::ZERO, sep_color);
                    }
                }
            });
    }

    // ==================== VIEW 2: 分流规则（列表显示） ====================
    fn render_rules_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            widgets::mac_segmented(
                ui,
                theme,
                &mut self.rule_filter,
                &[
                    (RuleFilter::All, "全部"),
                    (RuleFilter::App, "应用进程"),
                    (RuleFilter::Domain, "域名规则"),
                    (RuleFilter::Ai, "有 AI 建议"),
                ],
                false,
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "+ 新增规则", BtnKind::Primary, false).clicked() {
                    self.show_add_rule = !self.show_add_rule;
                }
                if widgets::mac_button(ui, theme, "MiMo 识别推荐", BtnKind::Default, false).clicked() {
                    self.tab = Tab::Llm;
                }
                ui.add(
                    TextEdit::singleline(&mut self.rule_search)
                        .hint_text("筛选规则...")
                        .desired_width(175.0),
                );
            });
        });

        if self.show_add_rule {
            ui.add_space(8.0);
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 122, 255, 90)))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        egui::ComboBox::from_id_salt("new_rule_kind")
                            .width(76.0)
                            .selected_text(if self.new_rule_kind == "app" { "进程" } else { "域名" })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.new_rule_kind, "app".to_string(), "进程");
                                ui.selectable_value(&mut self.new_rule_kind, "domain".to_string(), "域名");
                            });
                        ui.add(
                            TextEdit::singleline(&mut self.new_rule_pattern)
                                .hint_text("例如 Code.exe 或 openai.com")
                                .desired_width(190.0),
                        );
                        ui.add(
                            TextEdit::singleline(&mut self.new_rule_desc)
                                .hint_text("备注（可选）")
                                .desired_width(140.0),
                        );
                        let is_proxy = self.new_rule_mode == "proxy";
                        if let Some(p) = widgets::mode_segmented(ui, theme, is_proxy) {
                            self.new_rule_mode = if p { "proxy" } else { "direct" }.to_string();
                        }
                        if self.new_rule_mode == "proxy" {
                            let cur_name = self.cfg.slot_name(&self.new_rule_slot);
                            egui::ComboBox::from_id_salt("new_rule_slot")
                                .width(135.0)
                                .selected_text(cur_name)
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
                                let slot = if self.new_rule_mode == "direct" {
                                    "direct".to_string()
                                } else {
                                    self.new_rule_slot.clone()
                                };
                                self.cfg.rules.insert(
                                    0,
                                    RouteRule {
                                        id: config_v3::next_id("r"),
                                        kind: self.new_rule_kind.clone(),
                                        pattern: pat.clone(),
                                        desc: self.new_rule_desc.trim().to_string(),
                                        mode: self.new_rule_mode.clone(),
                                        slot,
                                        enabled: true,
                                        ai: None,
                                    },
                                );
                                self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
                                let _ = self.cfg.save();
                                self.new_rule_pattern.clear();
                                self.new_rule_desc.clear();
                                self.show_add_rule = false;
                                self.show_toast(format!("已新增规则 {pat}"), false);
                            }
                        }
                        if widgets::mac_button(ui, theme, "取消", BtnKind::Default, true).clicked() {
                            self.show_add_rule = false;
                        }
                    });
                });
        }

        ui.add_space(10.0);
        let q = self.rule_search.trim().to_lowercase();
        let slots_snapshot = self.cfg.policy_slots.clone();
        let mut changed = false;
        let mut delete_id: Option<String> = None;

        let visible_indices: Vec<usize> = self
            .cfg
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                match self.rule_filter {
                    RuleFilter::App if r.kind != "app" => return false,
                    RuleFilter::Domain if r.kind != "domain" => return false,
                    RuleFilter::Ai if r.ai.is_none() => return false,
                    _ => {}
                }
                if q.is_empty() {
                    return true;
                }
                r.pattern.to_lowercase().contains(&q) || r.desc.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;

                Frame::none()
                    .fill(theme.table_head)
                    .rounding(Rounding { nw: 9.0, ne: 9.0, sw: 0.0, se: 0.0 })
                    .inner_margin(Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(theme::bold_text(
                                "规则列表（修改后直接同步至 Clash Verge 覆写文件，按顺序匹配）",
                                12.0,
                                theme.text_secondary,
                            ));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(theme::body_text(
                                    format!("显示 {} / 共 {} 条", visible_indices.len(), self.cfg.rules.len()),
                                    11.5,
                                    theme.text_muted,
                                ));
                                ui.add_space(10.0);
                                if widgets::mac_switch(
                                    ui,
                                    &mut self.cfg.auto_direct_lan_and_cn,
                                    theme.blue,
                                    theme.seg_bg,
                                )
                                .changed()
                                {
                                    let _ = self.cfg.save();
                                    self.refresh_compare_from_empty();
                                }
                                ui.label(theme::body_text("局域网/国内属地默认直连", 11.5, theme.text_secondary));
                            });
                        });
                    });

                for (pos, idx) in visible_indices.iter().enumerate() {
                    let rule = &mut self.cfg.rules[*idx];
                    Frame::none()
                        .fill(theme.card)
                        .inner_margin(Margin::symmetric(14.0, 9.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                if widgets::mac_switch(ui, &mut rule.enabled, theme.blue, theme.seg_bg)
                                    .changed()
                                {
                                    changed = true;
                                }
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.horizontal(|ui| {
                                        ui.label(theme::mono_text(&rule.pattern, 12.5, theme.text_primary));
                                        widgets::pill(
                                            ui,
                                            if rule.kind == "app" { "进程" } else { "域名" },
                                            theme.text_secondary,
                                            theme.seg_bg,
                                            Color32::TRANSPARENT,
                                        );
                                        if let Some(ref ai) = rule.ai {
                                            let (afg, abg, abrd) = if ai.recommend == "proxy" {
                                                (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 60))
                                            } else if ai.recommend == "direct" {
                                                (theme.green, theme.green_soft, theme.green_border)
                                            } else {
                                                (theme.amber, theme.amber_soft, theme.amber_soft)
                                            };
                                            widgets::pill(
                                                ui,
                                                &format!("MiMo: {} {:.0}%", ai.recommend, ai.confidence * 100.0),
                                                afg,
                                                abg,
                                                abrd,
                                            );
                                        }
                                    });
                                    let desc = if rule.desc.trim().is_empty() {
                                        "自定义规则"
                                    } else {
                                        rule.desc.as_str()
                                    };
                                    ui.label(theme::body_text(desc, 11.5, theme.text_secondary));
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::mac_text_button_colored(ui, theme, "删除", theme.red)
                                        .clicked()
                                    {
                                        delete_id = Some(rule.id.clone());
                                    }
                                    let is_proxy = rule.mode == "proxy";
                                    if let Some(new_p) = widgets::mode_segmented(ui, theme, is_proxy) {
                                        rule.mode = if new_p { "proxy" } else { "direct" }.to_string();
                                        rule.slot = if new_p {
                                            if rule.slot == "direct" {
                                                "default".to_string()
                                            } else {
                                                rule.slot.clone()
                                            }
                                        } else {
                                            "direct".to_string()
                                        };
                                        changed = true;
                                    }
                                    let slot_label = if rule.mode == "direct" {
                                        "DIRECT（直连）".to_string()
                                    } else {
                                        slots_snapshot
                                            .iter()
                                            .find(|s| s.id == rule.slot)
                                            .map(|s| s.name.clone())
                                            .unwrap_or_else(|| rule.slot.clone())
                                    };
                                    ui.add_enabled_ui(rule.mode == "proxy", |ui| {
                                        egui::ComboBox::from_id_salt(format!("slot_{}", rule.id))
                                            .width(136.0)
                                            .selected_text(slot_label)
                                            .show_ui(ui, |ui| {
                                                for s in &slots_snapshot {
                                                    if s.id != "direct"
                                                        && ui
                                                            .selectable_value(&mut rule.slot, s.id.clone(), &s.name)
                                                            .changed()
                                                    {
                                                        changed = true;
                                                    }
                                                }
                                            });
                                    });
                                });
                            });
                        });

                    if pos + 1 < visible_indices.len() {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                        ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                    }
                }
            });

        if let Some(id) = delete_id {
            self.cfg.rules.retain(|r| r.id != id);
            changed = true;
            self.show_toast("已删除规则", false);
        }
        if changed {
            self.cfg.sync.local_version = self.cfg.sync.local_version.saturating_add(1);
            let _ = self.cfg.save();
        }

        // Bottom YAML preview box
        ui.add_space(12.0);
        let preview = mihomo::build_yaml_preview(&self.cfg, self.active_sub_uid());
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let fname = self
                        .active_sub()
                        .and_then(|s| s.rules_uid.as_deref())
                        .unwrap_or("override");
                    ui.label(theme::bold_text(
                        format!("预览生成的 Mihomo 覆写片段（{fname}.yaml · prepend）"),
                        12.5,
                        theme.text_primary,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "复制 YAML", BtnKind::Default, true)
                            .clicked()
                        {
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
                        ui.label(theme::mono_text(&preview, 11.5, theme.text_secondary));
                    });
            });
    }

    // ==================== VIEW 3: 订阅代理组（表格 + 删除 + 新增表单） ====================
    fn render_groups_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            widgets::pill(
                ui,
                &format!("当前激活：{}", self.active_sub_name()),
                theme.blue,
                theme.blue_soft,
                Color32::from_rgba_unmultiplied(0, 122, 255, 65),
            );
            ui.label(theme::body_text(
                "不同订阅组名不一致时，按「策略槽位」自动映射生成对应规则",
                12.0,
                theme.text_secondary,
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(ui, theme, "+ 新增策略槽位", BtnKind::Primary, false).clicked()
                {
                    self.show_add_slot = !self.show_add_slot;
                }
                ui.label(theme::body_text("同步写入全部订阅", 12.0, theme.text_secondary));
                if widgets::mac_switch(ui, &mut self.cfg.sync_all_subs, theme.blue, theme.seg_bg)
                    .changed()
                {
                    let _ = self.cfg.save();
                }
            });
        });

        ui.add_space(10.0);
        let subs_snap = self.subs.clone();
        let mut del_slot_id: Option<String> = None;
        let mut map_changed = false;

        // Table Container
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;

                egui::ScrollArea::horizontal().show(ui, |ui| {
                    let slot_col_w = 172.0;
                    let status_col_w = 78.0;
                    let op_col_w = 68.0;
                    let sub_count = subs_snap.len().max(1) as f32;
                    let avail = (ui.available_width() - slot_col_w - status_col_w - op_col_w - 48.0).max(160.0 * sub_count);
                    let sub_col_w = (avail / sub_count).clamp(155.0, 260.0);

                    // Header
                    Frame::none()
                        .fill(theme.table_head)
                        .rounding(Rounding { nw: 9.0, ne: 9.0, sw: 0.0, se: 0.0 })
                        .inner_margin(Margin::symmetric(12.0, 9.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.allocate_ui_with_layout(Vec2::new(slot_col_w, 20.0), Layout::left_to_right(Align::Center), |ui| {
                                    ui.label(theme::bold_text("策略槽位", 12.0, theme.text_secondary));
                                });
                                for sub in &subs_snap {
                                    ui.allocate_ui_with_layout(Vec2::new(sub_col_w, 20.0), Layout::left_to_right(Align::Center), |ui| {
                                        ui.label(theme::bold_text(&sub.name, 12.0, theme.text_secondary));
                                        if sub.is_current {
                                            widgets::pill(ui, "当前", theme.blue, theme.blue_soft, Color32::TRANSPARENT);
                                        }
                                    });
                                }
                                ui.allocate_ui_with_layout(Vec2::new(status_col_w, 20.0), Layout::left_to_right(Align::Center), |ui| {
                                    ui.label(theme::bold_text("映射状态", 12.0, theme.text_secondary));
                                });
                                ui.allocate_ui_with_layout(Vec2::new(op_col_w, 20.0), Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
                                    ui.label(theme::bold_text("操作", 12.0, theme.text_secondary));
                                });
                            });
                        });

                    let slots_len = self.cfg.policy_slots.len();
                    for (i, slot) in self.cfg.policy_slots.iter_mut().enumerate() {
                        let all_mapped = subs_snap.iter().all(|sub| {
                            slot.sub_groups
                                .get(&sub.uid)
                                .map(|g| !g.is_empty() && sub.groups.iter().any(|x| x == g))
                                .unwrap_or(false)
                        });
                        Frame::none()
                            .fill(theme.card)
                            .inner_margin(Margin::symmetric(12.0, 9.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.allocate_ui_with_layout(Vec2::new(slot_col_w, 36.0), Layout::top_down(Align::Min), |ui| {
                                        ui.spacing_mut().item_spacing.y = 1.0;
                                        ui.label(theme::bold_text(&slot.name, 12.5, theme.text_primary));
                                        ui.label(theme::body_text(&slot.desc, 11.0, theme.text_secondary));
                                    });

                                    for sub in &subs_snap {
                                        let cur_val = slot
                                            .sub_groups
                                            .get(&sub.uid)
                                            .cloned()
                                            .unwrap_or_else(|| "DIRECT".to_string());
                                        ui.allocate_ui_with_layout(Vec2::new(sub_col_w, 36.0), Layout::left_to_right(Align::Center), |ui| {
                                            egui::ComboBox::from_id_salt(format!("pg_{}_{}", slot.id, sub.uid))
                                                .width((sub_col_w - 14.0).max(120.0))
                                                .selected_text(RichText::new(&cur_val).color(if sub.is_current {
                                                    theme.blue
                                                } else {
                                                    theme.text_primary
                                                }))
                                                .show_ui(ui, |ui| {
                                                    for g in &sub.groups {
                                                        let selected = g == &cur_val;
                                                        if ui.selectable_label(selected, g).clicked() && !selected {
                                                            slot.sub_groups.insert(sub.uid.clone(), g.clone());
                                                            map_changed = true;
                                                        }
                                                    }
                                                });
                                        });
                                    }

                                    ui.allocate_ui_with_layout(Vec2::new(status_col_w, 36.0), Layout::left_to_right(Align::Center), |ui| {
                                        if all_mapped {
                                            widgets::pill(ui, "已映射", theme.green, theme.green_soft, theme.green_border);
                                        } else {
                                            widgets::pill(ui, "缺失组", theme.red, theme.red_soft_strong, theme.red_border);
                                        }
                                    });

                                    ui.allocate_ui_with_layout(Vec2::new(op_col_w, 36.0), Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
                                        if slot.locked || slot.id == "direct" || slot.id == "default" {
                                            ui.label(theme::body_text("锁定", 11.5, theme.text_muted));
                                        } else if widgets::mac_text_button_colored(ui, theme, "删除", theme.red)
                                            .clicked()
                                        {
                                            del_slot_id = Some(slot.id.clone());
                                        }
                                    });
                                });
                            });
                        if i + 1 < slots_len {
                            let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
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
                    if remapped > 0 {
                        self.show_toast(
                            format!("已删除「{name}」，{remapped} 条关联规则已切回「默认代理 / 兜底」"),
                            false,
                        );
                    } else {
                        self.show_toast(format!("已删除策略槽位「{name}」"), false);
                    }
                }
                Err(e) => self.show_toast(e, true),
            }
        }

        // Inline Add Slot Panel (prevents accidental duplicate spam!)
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
                            ui.label(theme::body_text("填写名称与用途说明，自动出现在规则列表下拉中", 11.0, theme.text_secondary));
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
                            ui.add(
                                TextEdit::singleline(&mut self.new_slot_desc)
                                    .hint_text("用途说明（可选）")
                                    .desired_width(175.0),
                            );
                            ui.add(
                                TextEdit::singleline(&mut self.new_slot_name)
                                    .hint_text("例如：开发 / GitHub")
                                    .desired_width(165.0),
                            );
                        });
                    });
                });
        }

        ui.add_space(12.0);
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("防回环与内网置顶保护", 13.0, theme.text_primary));
                            ui.label(theme::body_text("生成覆写时自动保留局域网 CIDR 与 clash-verge / verge-mihomo 为 DIRECT。", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::pill(ui, "已锁定开启", theme.green, theme.green_soft, theme.green_border);
                        });
                    });
                });
                let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("代理组自动刷新", 13.0, theme.text_primary));
                            ui.label(theme::body_text("从 Clash Verge profiles.yaml 与 Mihomo 管道重新读取各订阅真实代理组。", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "立即刷新组名", BtnKind::Default, true).clicked() {
                                self.subs = mihomo::load_subscriptions();
                                mihomo::ensure_default_mappings(&mut self.cfg, &self.subs);
                                let _ = self.cfg.save();
                                self.show_toast(format!("已刷新 {} 个订阅的代理组", self.subs.len()), false);
                            }
                        });
                    });
                });
            });
    }

    // ==================== VIEW 4: 账号同步（loncoo.com E2EE） ====================
    fn render_sync_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(0.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("loncoo.com 账号同步", 13.0, theme.text_primary));
                            let status = if self.sync_token_input.trim().is_empty() {
                                "未登录"
                            } else if self.cfg.sync.email.is_empty() {
                                "已登录（Token）"
                            } else {
                                self.cfg.sync.email.as_str()
                            };
                            ui.label(theme::body_text(
                                format!(
                                    "状态：{status} · 接口：{}/netrouteguard/api · 上次同步：{}",
                                    self.cfg.sync.server_url.trim_end_matches('/'),
                                    self.cfg.sync.last_sync_at
                                ),
                                11.5,
                                theme.text_secondary,
                            ));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.sync_busy { "同步中..." } else { "加密推送本地" },
                                BtnKind::Primary,
                                true,
                            )
                            .clicked()
                                && !self.sync_busy
                            {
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
                                        sync::push_to_cloud(&server, &token, base_ver, &env)
                                            .map(|(new_ver, msg)| (msg, Some(payload), new_ver))
                                    });
                                    let _ = tx.send(res);
                                });
                            }
                            if widgets::mac_button(ui, theme, "拉取云端", BtnKind::Default, true)
                                .clicked()
                                && !self.sync_busy
                            {
                                let _ = self.secrets.set(KEY_SYNC_TOKEN, &self.sync_token_input);
                                let _ = self.secrets.set(KEY_SYNC_PASSPHRASE, &self.sync_passphrase_input);
                                let pass = self.sync_passphrase_input.clone();
                                let token = self.sync_token_input.clone();
                                let server = self.cfg.sync.server_url.clone();
                                self.sync_busy = true;
                                let (tx, rx) = mpsc::channel();
                                self.sync_rx = Some(rx);
                                thread::spawn(move || {
                                    let res = sync::pull_from_cloud(&server, &token).and_then(|(ver, opt_env)| {
                                        if let Some(env) = opt_env {
                                            let p = sync::decrypt_envelope(&env, &pass)?;
                                            Ok((format!("已拉取并解密云端 v{ver}"), Some(p), ver))
                                        } else {
                                            Ok(("云端暂无备份数据，可先点击「加密推送本地」".to_string(), None, 0))
                                        }
                                    });
                                    let _ = tx.send(res);
                                });
                            }
                        });
                    });
                });

                let sep = |ui: &mut egui::Ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                };
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 10.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("loncoo.com 账号登录 / 注册", 12.5, theme.text_primary));
                            ui.label(theme::body_text("密码仅用于换取 90 天会话 Token（DPAPI 加密），不落盘", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !self.sync_token_input.trim().is_empty() {
                                if widgets::mac_button(ui, theme, "退出登录", BtnKind::Default, true)
                                    .clicked()
                                {
                                    let srv = self.cfg.sync.server_url.clone();
                                    let tok = self.sync_token_input.clone();
                                    thread::spawn(move || { let _ = sync::auth_logout(&srv, &tok); });
                                    self.sync_token_input.clear();
                                    let _ = self.secrets.set(KEY_SYNC_TOKEN, "");
                                    self.show_toast("已退出 loncoo.com 账号", false);
                                }
                            } else {
                                if widgets::mac_button(ui, theme, "注册", BtnKind::Default, true)
                                    .clicked()
                                    && !self.sync_busy
                                {
                                    let srv = self.cfg.sync.server_url.clone();
                                    let email = self.cfg.sync.email.clone();
                                    let pw = self.sync_password_input.clone();
                                    self.sync_busy = true;
                                    let (tx, rx) = mpsc::channel();
                                    self.auth_rx = Some(rx);
                                    thread::spawn(move || {
                                        let res = sync::auth_register(&srv, &email, &pw)
                                            .map(|a| (format!("注册并登录成功：{}", a.email), a.token, a.email));
                                        let _ = tx.send(res);
                                    });
                                }
                                if widgets::mac_button(ui, theme, "登录", BtnKind::Primary, true)
                                    .clicked()
                                    && !self.sync_busy
                                {
                                    let srv = self.cfg.sync.server_url.clone();
                                    let email = self.cfg.sync.email.clone();
                                    let pw = self.sync_password_input.clone();
                                    self.sync_busy = true;
                                    let (tx, rx) = mpsc::channel();
                                    self.auth_rx = Some(rx);
                                    thread::spawn(move || {
                                        let res = sync::auth_login(&srv, &email, &pw)
                                            .map(|a| (format!("登录成功：{}", a.email), a.token, a.email));
                                        let _ = tx.send(res);
                                    });
                                }
                                ui.add(
                                    TextEdit::singleline(&mut self.sync_password_input)
                                        .password(true)
                                        .hint_text("密码（≥8位）")
                                        .desired_width(130.0),
                                );
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut self.cfg.sync.email)
                                            .hint_text("邮箱 / 用户名")
                                            .desired_width(160.0),
                                    )
                                    .changed()
                                {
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
                            ui.label(theme::body_text("客户端 Argon2id + AES-256-GCM 加密上传，服务端零知识存储", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::pill(ui, "已启用", theme.green, theme.green_soft, theme.green_border);
                            ui.add(
                                TextEdit::singleline(&mut self.sync_passphrase_input)
                                    .password(true)
                                    .hint_text("输入同步加密口令")
                                    .desired_width(220.0),
                            );
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 10.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("敏感密钥隔离", 12.5, theme.text_primary));
                            ui.label(theme::body_text("默认不同步大模型 API Key 与登录 Token，仅同步策略槽位与分流规则", 11.0, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_switch(ui, &mut self.cfg.sync.isolate_secrets, theme.blue, theme.seg_bg).changed() {
                                let _ = self.cfg.save();
                            }
                        });
                    });
                });
            });

        ui.add_space(12.0);
        let diff_rows = sync::diff_local_vs_remote(&self.cfg, self.remote_payload.as_ref());
        let same_rows: Vec<&SyncDiffRow> = diff_rows.iter().filter(|r| r.matched).collect();
        let diff_list: Vec<&SyncDiffRow> = diff_rows.iter().filter(|r| !r.matched).collect();

        let full_w = ui.available_width();
        let mid_w = 50.0;
        let col_w = ((full_w - mid_w - 28.0) * 0.5).max(150.0);

        Frame::none()
            .fill(theme.table_head)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 7.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(Vec2::new(col_w, 16.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.label(theme::bold_text(format!("本地规则（v{}）", self.cfg.sync.local_version), 11.5, theme.text_secondary));
                    });
                    ui.allocate_ui_with_layout(Vec2::new(mid_w, 16.0), Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
                        ui.label(theme::bold_text("对比", 11.5, theme.text_secondary));
                    });
                    ui.allocate_ui_with_layout(Vec2::new(col_w, 16.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.label(theme::bold_text(format!("loncoo.com 云端密文解密视图（v{}）", self.cfg.sync.cloud_version), 11.5, theme.text_secondary));
                    });
                });
            });

        ui.add_space(10.0);
        let draw_sync_group = |ui: &mut egui::Ui, is_same: bool, title: &str, sub: &str, items: &[&SyncDiffRow]| {
            if items.is_empty() {
                return;
            }
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, if is_same { theme.card_border } else { theme.red_border }))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::same(0.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 0.0;
                    Frame::none()
                        .fill(if is_same { theme.green_soft } else { theme.red_soft_strong })
                        .rounding(Rounding { nw: 9.0, ne: 9.0, sw: 0.0, se: 0.0 })
                        .inner_margin(Margin::symmetric(14.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(theme::bold_text(title, 12.0, if is_same { theme.green } else { theme.red }));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(theme::body_text(sub, 11.5, if is_same { theme.green } else { theme.red }));
                                });
                            });
                        });
                    for (i, row) in items.iter().enumerate() {
                        let rf = Frame::none()
                            .fill(if is_same { theme.card } else { theme.red_soft })
                            .inner_margin(Margin::symmetric(14.0, 9.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.allocate_ui_with_layout(Vec2::new(col_w, 24.0), Layout::left_to_right(Align::Center), |ui| {
                                        ui.label(theme::mono_text(&row.name, 11.5, theme.text_primary));
                                        widgets::pill(
                                            ui,
                                            &row.left,
                                            if is_same { theme.green } else { theme.blue },
                                            if is_same { theme.green_soft } else { theme.blue_soft },
                                            if is_same { theme.green_border } else { Color32::TRANSPARENT },
                                        );
                                    });
                                    ui.allocate_ui_with_layout(Vec2::new(mid_w, 24.0), Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
                                        ui.label(theme::bold_text(if is_same { "=" } else { "≠" }, 14.0, if is_same { theme.green } else { theme.red }));
                                    });
                                    ui.allocate_ui_with_layout(Vec2::new(col_w, 24.0), Layout::left_to_right(Align::Center), |ui| {
                                        widgets::pill(
                                            ui,
                                            &row.right,
                                            if is_same { theme.green } else { theme.red },
                                            if is_same { theme.green_soft } else { theme.red_soft_strong },
                                            if is_same { theme.green_border } else { theme.red_border },
                                        );
                                    });
                                });
                            });
                        if !is_same {
                            let bar = Rect::from_min_max(rf.response.rect.left_top(), egui::pos2(rf.response.rect.left() + 3.0, rf.response.rect.bottom()));
                            ui.painter().rect_filled(bar, Rounding::ZERO, theme.red_dot);
                        }
                        if i + 1 < items.len() {
                            let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::ZERO, if is_same { theme.divider } else { theme.red_border });
                        }
                    }
                });
        };

        draw_sync_group(ui, true, &format!("一致项 · 置顶（{}）", same_rows.len()), "两端哈希相同", &same_rows);
        if !same_rows.is_empty() && !diff_list.is_empty() {
            ui.add_space(10.0);
        }
        draw_sync_group(ui, false, &format!("差异项 · 下方红色高亮（{}）", diff_list.len()), "待同步或未拉取", &diff_list);

        if self.remote_payload.is_some() {
            ui.add_space(10.0);
            if widgets::mac_button(ui, theme, "使用云端覆盖本地规则", BtnKind::Default, false).clicked() {
                if let Some(rem) = self.remote_payload.clone() {
                    self.cfg.apply_sync_payload(rem);
                    let _ = self.cfg.save();
                    self.show_toast("已应用云端规则到本地", false);
                }
            }
        }
    }

    // ==================== VIEW 5: 大模型设置（默认小米 MiMo） ====================
    fn render_llm_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            for p in llm::PRESETS {
                let active = self.cfg.llm.preset == p.id;
                let g = ui.painter().layout_no_wrap(p.label.to_string(), egui::FontId::proportional(12.0), theme.text_primary);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 22.0, 28.0), Sense::click());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                ui.painter().rect_filled(
                    rect,
                    Rounding::same(14.0),
                    if active { theme.blue_soft } else { theme.card },
                );
                ui.painter().rect_stroke(
                    rect,
                    Rounding::same(14.0),
                    Stroke::new(
                        1.0,
                        if active {
                            Color32::from_rgba_unmultiplied(0, 122, 255, 90)
                        } else {
                            theme.card_border
                        },
                    ),
                );
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    p.label,
                    egui::FontId::proportional(12.0),
                    if active { theme.blue } else { theme.text_secondary },
                );
                if resp.clicked() {
                    self.cfg.llm.preset = p.id.to_string();
                    self.cfg.llm.base_url = p.base_url.to_string();
                    self.cfg.llm.model = p.models[0].to_string();
                    let _ = self.cfg.save();
                    self.show_toast(format!("已切换模板：{}", p.label), false);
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
                            ui.label(theme::body_text("兼容 OpenAI Chat Completions 协议", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(TextEdit::singleline(&mut self.cfg.llm.base_url).desired_width(290.0))
                                .changed()
                            {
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
                            ui.label(theme::bold_text("API Key", 13.0, theme.text_primary));
                            ui.label(theme::body_text("经 Windows DPAPI 加密存于本机，默认不上传云端", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.llm_busy { "测试中..." } else { "测试连接" },
                                BtnKind::Default,
                                true,
                            )
                            .clicked()
                                && !self.llm_busy
                            {
                                let _ = self.secrets.set(KEY_LLM_API, &self.llm_key_input);
                                let cfg = self.cfg.llm.clone();
                                let key = self.llm_key_input.clone();
                                self.llm_busy = true;
                                let (tx, rx) = mpsc::channel();
                                self.llm_test_rx = Some(rx);
                                thread::spawn(move || {
                                    let _ = tx.send(llm::test_connection(&cfg, &key));
                                });
                            }
                            if ui
                                .add(
                                    TextEdit::singleline(&mut self.llm_key_input)
                                        .password(true)
                                        .hint_text("sk-... 或 tp-...")
                                        .desired_width(235.0),
                                )
                                .lost_focus()
                            {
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
                            ui.label(theme::body_text("推荐使用快速轻量模型做应用分类与推荐", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let models = llm::PRESETS
                                .iter()
                                .find(|p| p.id == self.cfg.llm.preset)
                                .map(|p| p.models)
                                .unwrap_or(&["mimo-v2.6-flash", "mimo-v2.6-pro"]);
                            egui::ComboBox::from_id_salt("llm_model_sel")
                                .width(290.0)
                                .selected_text(self.cfg.llm.model.clone())
                                .show_ui(ui, |ui| {
                                    for m in models {
                                        if ui
                                            .selectable_value(&mut self.cfg.llm.model, (*m).to_string(), *m)
                                            .changed()
                                        {
                                            let _ = self.cfg.save();
                                        }
                                    }
                                });
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("隐私与安全护栏", 13.0, theme.text_primary));
                            ui.label(theme::body_text("仅发送进程名与脱敏域名摘要；仅推荐，人工确认后写入规则", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_switch(ui, &mut self.cfg.llm.privacy_guard, theme.blue, theme.seg_bg).changed() {
                                let _ = self.cfg.save();
                            }
                        });
                    });
                });
            });

        // Analyze card
        ui.add_space(12.0);
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(16.0, 12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(theme::bold_text("试运行：识别应用流量并推荐配置", 13.0, theme.text_primary));
                        ui.label(theme::body_text("结合 Mihomo 实时连接域名与大模型推理输出结构化 JSON 建议", 11.5, theme.text_secondary));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(
                            ui,
                            theme,
                            if self.llm_busy { "分析中..." } else { "调用 MiMo 分析" },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                            && !self.llm_busy
                        {
                            let _ = self.secrets.set(KEY_LLM_API, &self.llm_key_input);
                            let matched = self
                                .compare_rows
                                .iter()
                                .find(|r| r.app.eq_ignore_ascii_case(&self.llm_demo_app))
                                .cloned();
                            let (doms, ips, hint) = match matched {
                                Some(m) => (m.domains, m.ips, m.live_meta),
                                None => (vec![], vec![], "用户手动选择".to_string()),
                            };
                            self.trigger_llm_analyze(self.llm_demo_app.clone(), doms, ips, hint);
                        }
                        let app_choices: Vec<String> = self
                            .compare_rows
                            .iter()
                            .map(|r| r.app.clone())
                            .collect();
                        egui::ComboBox::from_id_salt("llm_demo_sel")
                            .width(200.0)
                            .selected_text(self.llm_demo_app.clone())
                            .show_ui(ui, |ui| {
                                for a in app_choices {
                                    ui.selectable_value(&mut self.llm_demo_app, a.clone(), a);
                                }
                            });
                    });
                });

                if let Some((app, adv)) = self.llm_last_result.clone() {
                    ui.add_space(10.0);
                    Frame::none()
                        .fill(theme.subtle_bg)
                        .stroke(Stroke::new(1.0_f32, theme.card_border))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(12.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (fg, bg, brd, lbl) = if adv.recommend == "proxy" {
                                    (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 65), "推荐走代理")
                                } else if adv.recommend == "direct" {
                                    (theme.green, theme.green_soft, theme.green_border, "推荐直连")
                                } else {
                                    (theme.amber, theme.amber_soft, theme.amber_soft, "建议混合分流")
                                };
                                widgets::pill(ui, &format!("{app} · {lbl}"), fg, bg, brd);
                                ui.label(theme::body_text(
                                    format!("置信度 {:.0}%", adv.confidence * 100.0),
                                    11.5,
                                    theme.text_secondary,
                                ));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if adv.recommend != "mixed"
                                        && widgets::mac_button(ui, theme, "确认写入规则", BtnKind::Default, true)
                                            .clicked()
                                    {
                                        self.upsert_app_rule(&app, &adv.recommend, &adv.policy_slot);
                                        self.show_toast(format!("已将 {app} 的 MiMo 建议写入规则"), false);
                                    }
                                });
                            });
                            ui.add_space(4.0);
                            ui.label(theme::body_text(&adv.reason, 12.0, theme.text_primary));
                            ui.add_space(4.0);
                            let pretty = serde_json::to_string_pretty(&adv).unwrap_or_default();
                            ui.label(theme::mono_text(pretty, 11.0, theme.text_secondary));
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
            .inner_margin(Margin::symmetric(22.0, 20.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::app_badge(ui, 52.0, theme.blue);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(theme::bold_text("NetRouteGuard", 18.0, theme.text_primary));
                            widgets::pill(
                                ui,
                                &format!("v{}", core::APP_VERSION),
                                theme.text_secondary,
                                theme.seg_bg,
                                Color32::TRANSPARENT,
                            );
                        });
                        ui.label(theme::body_text(
                            "Windows 网络分流与流量对比管理工具 · Loncoo 出品",
                            12.5,
                            theme.text_secondary,
                        ));
                        ui.label(theme::body_text(
                            "© 2026 Loncoo · MIT 开源协议 · 构建内核：Rust / eframe",
                            11.5,
                            theme.text_muted,
                        ));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::mac_button(ui, theme, "GitHub 仓库", BtnKind::Default, true)
                            .clicked()
                        {
                            core::open_url(core::GITHUB_URL);
                        }
                        if widgets::mac_button(ui, theme, "访问官网 loncoo.com", BtnKind::Default, true)
                            .clicked()
                        {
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
                let sep = |ui: &mut egui::Ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
                };

                Frame::none().inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("启动时自动检查官网自更新", 13.0, theme.text_primary));
                            ui.label(theme::body_text("每次打开软件后台静默请求官网版本清单，仅提示不强制重启", 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_switch(ui, &mut self.cfg.auto_check_update, theme.blue, theme.seg_bg).changed() {
                                let _ = self.cfg.save();
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("官网更新清单地址", 13.0, theme.text_primary));
                            ui.label(theme::mono_text(core::VERSION_MANIFEST_URL, 11.5, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.latest_remote.is_some()
                                && widgets::mac_button(
                                    ui,
                                    theme,
                                    if self.update_downloading { "下载中..." } else { "下载并更新" },
                                    BtnKind::Primary,
                                    true,
                                )
                                .clicked()
                            {
                                self.trigger_update_apply();
                            }
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.update_checking { "检查中..." } else { "立即检查更新" },
                                BtnKind::Default,
                                true,
                            )
                            .clicked()
                            {
                                self.trigger_update_check(false);
                            }
                            let (pfg, pbg, pbrd) = if self.latest_remote.is_some() {
                                (theme.blue, theme.blue_soft, Color32::from_rgba_unmultiplied(0, 122, 255, 65))
                            } else {
                                (theme.green, theme.green_soft, theme.green_border)
                            };
                            widgets::pill(ui, &self.update_status, pfg, pbg, pbrd);
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 12.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("上次检查与更新日志", 13.0, theme.text_primary));
                            ui.label(theme::body_text(
                                format!("上次检查：{} · SHA-256 校验已启用", self.update_last_checked),
                                11.5,
                                theme.text_secondary,
                            ));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let log = self
                                .latest_remote
                                .as_ref()
                                .map(|r| {
                                    if r.changelog.trim().is_empty() {
                                        format!("发现新版本 v{}", r.version)
                                    } else {
                                        r.changelog.clone()
                                    }
                                })
                                .unwrap_or_else(|| "当前已是最新版或尚未检测到远端新版本。".to_string());
                            ui.label(theme::body_text(log, 12.0, theme.text_secondary));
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
                    ui.vertical(|ui| {
                        ui.label(theme::bold_text("开源组件与协议", 13.0, theme.text_primary));
                        ui.label(theme::body_text("eframe / egui、serde、serde_yaml_ng、aes-gcm、argon2、windows-sys", 11.5, theme.text_secondary));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        widgets::pill(ui, "MIT License", theme.text_secondary, theme.seg_bg, Color32::TRANSPARENT);
                    });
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

        // Left Sidebar (224px matching HTML!)
        egui::SidePanel::left("sidebar")
            .exact_width(224.0)
            .resizable(false)
            .frame(
                Frame::none()
                    .fill(theme.sidebar)
                    .inner_margin(Margin::symmetric(10.0, 12.0)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui, &theme);
                let div = Rect::from_min_max(
                    egui::pos2(ui.max_rect().right() + 9.0, ui.max_rect().top() - 12.0),
                    egui::pos2(ui.max_rect().right() + 10.0, ui.max_rect().bottom() + 12.0),
                );
                ui.painter().rect_filled(div, Rounding::ZERO, theme.divider);
            });

        // Unified Top Toolbar (54px matching HTML!)
        egui::TopBottomPanel::top("toolbar")
            .exact_height(54.0)
            .frame(
                Frame::none()
                    .fill(theme.toolbar)
                    .inner_margin(Margin::symmetric(20.0, 0.0)),
            )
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
                            if self.reload_rx.is_some() {
                                "重载中..."
                            } else {
                                "同步并重载 Mihomo"
                            },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_sync_reload();
                        }
                        let theme_lbl = if self.cfg.dark_mode { "浅色" } else { "深色" };
                        if widgets::mac_button(ui, &theme, theme_lbl, BtnKind::Default, true)
                            .clicked()
                        {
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

        // Main Content Canvas
        egui::CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(theme.canvas)
                    .inner_margin(Margin::symmetric(20.0, 16.0)),
            )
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
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1220.0, 790.0])
        .with_min_inner_size([980.0, 620.0]);
    if let Some(ic) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(ic));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "NetRouteGuard v3.0 — TUN 智能分流管理",
        options,
        Box::new(|cc| Ok(Box::new(NetRouteGuardV3App::new(cc)))),
    )
}
