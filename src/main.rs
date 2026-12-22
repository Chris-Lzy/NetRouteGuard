#![windows_subsystem = "windows"]

mod cn_cidrs;
mod config_v3;
mod core;
mod core_engine;
mod geo;
mod icons;
mod llm;
mod mihomo;
mod secrets;
mod single_instance;
mod subscriptions;
mod sync;
mod theme;
mod tray;
mod widgets;

use config_v3::{AiAdvice, ConfigV3, RouteRule, SyncPayload};
use core_engine::CoreManager;
use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Layout, Margin, Rect, Rounding, Sense,
    Shape, Stroke, UiBuilder, Vec2,
};
use icons::Icon;
use mihomo::{ClashSubscription, MihomoStatus, ProxySnapshot, TrafficCompareRow};
use secrets::{SecretStore, KEY_LLM_API, KEY_SYNC_PASSPHRASE, KEY_SYNC_TOKEN};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use subscriptions::SubscriptionStore;
use sync::SyncDiffRow;
use theme::Theme;
use tray::{TrayAction, TrayHandle, TrayState};
use widgets::{BtnKind, Toast};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Compare,
    Proxies,
    Subs,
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

struct SharedRuntime {
    cfg: ConfigV3,
    sub_store: SubscriptionStore,
    secrets: SecretStore,
    sys_proxy: bool,
    tun: bool,
    mode: String,
    active_port: u16,
    core_running: bool,
    core_version: String,
    last_toast: Option<(String, bool)>,
}

struct SharedController {
    rt: Mutex<SharedRuntime>,
    core_mgr: CoreManager,
    ui_dirty: AtomicBool,
    show_requested: AtomicBool,
    quit_requested: AtomicBool,
    cleanup_done: AtomicBool,
    action_busy: AtomicBool,
}

impl SharedController {
    fn tray_snapshot(&self) -> TrayState {
        let g = self.rt.lock().unwrap_or_else(|e| e.into_inner());
        let mode_label = match g.mode.as_str() {
            "global" => "全局",
            "direct" => "直连",
            _ => "规则",
        };
        let tip = format!(
            "NetRouteGuard v{} · {}模式 · 代理:{} · TUN:{}",
            core::APP_VERSION,
            mode_label,
            if g.sys_proxy { "开" } else { "关" },
            if g.tun { "开" } else { "关" }
        );
        TrayState {
            sys_proxy: g.sys_proxy,
            tun: g.tun,
            mode: g.mode.clone(),
            core_running: g.core_running,
            current_sub_uid: g.sub_store.current_uid.clone(),
            subs: g
                .sub_store
                .items
                .iter()
                .map(|s| (s.uid.clone(), s.name.clone()))
                .collect(),
            tooltip: tip,
        }
    }

    fn set_toast(&self, msg: impl Into<String>, is_error: bool) {
        let mut g = self.rt.lock().unwrap_or_else(|e| e.into_inner());
        g.last_toast = Some((msg.into(), is_error));
        self.ui_dirty.store(true, Ordering::SeqCst);
    }

    fn perform_full_exit(&self, tray: &TrayHandle, ctx: &egui::Context, clear_proxy: bool) {
        if self.cleanup_done.swap(true, Ordering::SeqCst) {
            return;
        }
        let (auto_off, port) = {
            let mut g = self.rt.lock().unwrap_or_else(|e| e.into_inner());
            g.cfg.core.last_system_proxy_enabled = g.sys_proxy;
            g.cfg.core.last_tun_enabled = g.tun;
            let _ = g.cfg.save();
            (g.cfg.auto_off_on_exit, g.active_port)
        };
        self.core_mgr.shutdown_watchdog();
        if clear_proxy && auto_off {
            let _ = mihomo::set_system_proxy_with_port(false, port, "");
        }
        tray.shutdown();
        self.quit_requested.store(true, Ordering::SeqCst);
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        ctx.request_repaint();
    }
}

fn spawn_controller_workers(
    ctrl: Arc<SharedController>,
    tray_rx: Receiver<TrayAction>,
    tray_handle: Arc<TrayHandle>,
    ctx: egui::Context,
) {
    // 1. Dedicated tray dispatcher thread (works instantaneously even when window is hidden!)
    let c_tray = ctrl.clone();
    let t_tray = tray_handle.clone();
    let ctx_tray = ctx.clone();
    thread::spawn(move || {
        while let Ok(action) = tray_rx.recv() {
            match action {
                TrayAction::ShowWindow => {
                    c_tray.show_requested.store(true, Ordering::SeqCst);
                    ctx_tray.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx_tray.send_viewport_cmd(egui::ViewportCommand::Focus);
                    ctx_tray.request_repaint();
                }
                TrayAction::ToggleSystemProxy => {
                    let (cur, port, bypass) = {
                        let g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                        (g.sys_proxy, g.active_port, g.cfg.core.proxy_bypass.clone())
                    };
                    let next = !cur;
                    match mihomo::set_system_proxy_with_port(next, port, &bypass) {
                        Ok(addr) => {
                            let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                            g.sys_proxy = next;
                            g.cfg.core.last_system_proxy_enabled = next;
                            let _ = g.cfg.save();
                            g.last_toast = Some((
                                if next {
                                    format!("已开启系统代理（{addr}）")
                                } else {
                                    "已关闭系统代理".to_string()
                                },
                                false,
                            ));
                        }
                        Err(e) => c_tray.set_toast(e, true),
                    }
                    c_tray.ui_dirty.store(true, Ordering::SeqCst);
                    t_tray.update_state(c_tray.tray_snapshot());
                    ctx_tray.request_repaint();
                }
                TrayAction::ToggleTun => {
                    let cur = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner()).tun;
                    let next = !cur;
                    if next && !core::is_admin() {
                        match core::relaunch_elevated("--enable-tun --elevated-handoff") {
                            Ok(()) => {
                                {
                                    let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                                    g.tun = true;
                                    g.cfg.core.last_tun_enabled = true;
                                    let _ = g.cfg.save();
                                }
                                c_tray.perform_full_exit(&t_tray, &ctx_tray, false);
                                thread::sleep(Duration::from_millis(300));
                                std::process::exit(0);
                            }
                            Err(e) => {
                                c_tray.set_toast(e, true);
                                ctx_tray.request_repaint();
                            }
                        }
                        continue;
                    }
                    match mihomo::set_tun_enabled(next) {
                        Ok(msg) => {
                            let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                            g.tun = next;
                            g.cfg.core.last_tun_enabled = next;
                            let _ = g.cfg.save();
                            g.last_toast = Some((msg, false));
                        }
                        Err(e) => c_tray.set_toast(e, true),
                    }
                    c_tray.ui_dirty.store(true, Ordering::SeqCst);
                    t_tray.update_state(c_tray.tray_snapshot());
                    ctx_tray.request_repaint();
                }
                TrayAction::SetMode(m) => {
                    if let Err(e) = mihomo::set_mode(&m) {
                        c_tray.set_toast(e, true);
                    } else {
                        let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                        g.mode = m.clone();
                        g.cfg.core.mode = m.clone();
                        let _ = g.cfg.save();
                        g.last_toast = Some((format!("已切换代理模式：{m}"), false));
                    }
                    c_tray.ui_dirty.store(true, Ordering::SeqCst);
                    t_tray.update_state(c_tray.tray_snapshot());
                    ctx_tray.request_repaint();
                }
                TrayAction::SwitchSubscription(uid) => {
                    let prep = {
                        let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                        g.sub_store.current_uid = uid.clone();
                        let _ = g.sub_store.save();
                        let sub = g.sub_store.active().cloned();
                        let path = g.sub_store.active_yaml_path();
                        (g.cfg.clone(), sub, path, g.tun)
                    };
                    if let (cfg, Some(sub), Some(yaml_p), tun) = prep {
                        match c_tray
                            .core_mgr
                            .hot_reload_with_subscription(&cfg, &sub, &yaml_p, tun)
                        {
                            Ok(port) => {
                                let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                                g.active_port = port;
                                g.core_running = true;
                                g.last_toast =
                                    Some((format!("已切换订阅「{}」", sub.name), false));
                            }
                            Err(e) => c_tray.set_toast(e, true),
                        }
                    }
                    c_tray.ui_dirty.store(true, Ordering::SeqCst);
                    t_tray.update_state(c_tray.tray_snapshot());
                    ctx_tray.request_repaint();
                }
                TrayAction::RestartCore => {
                    let prep = {
                        let g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            g.cfg.clone(),
                            g.sub_store.active().cloned(),
                            g.sub_store.active_yaml_path(),
                            g.tun,
                        )
                    };
                    if let (cfg, Some(sub), Some(yaml_p), tun) = prep {
                        match c_tray
                            .core_mgr
                            .start_with_subscription(&cfg, &sub, &yaml_p, tun)
                        {
                            Ok(port) => {
                                let mut g = c_tray.rt.lock().unwrap_or_else(|e| e.into_inner());
                                g.active_port = port;
                                g.core_running = true;
                                g.last_toast =
                                    Some((format!("已重启内嵌 Mihomo（:{port}）"), false));
                            }
                            Err(e) => c_tray.set_toast(e, true),
                        }
                    } else {
                        c_tray.set_toast("请先添加或迁移订阅", true);
                    }
                    c_tray.ui_dirty.store(true, Ordering::SeqCst);
                    t_tray.update_state(c_tray.tray_snapshot());
                    ctx_tray.request_repaint();
                }
                TrayAction::Quit => {
                    c_tray.perform_full_exit(&t_tray, &ctx_tray, true);
                    thread::sleep(Duration::from_millis(350));
                    std::process::exit(0);
                }
            }
        }
    });

    // 2. Background scheduler (30s Proxy Guard + 60s auto subscription update) even when hidden
    let c_bg = ctrl;
    let t_bg = tray_handle;
    let ctx_bg = ctx;
    thread::spawn(move || {
        let mut tick = 0u64;
        loop {
            thread::sleep(Duration::from_secs(30));
            if c_bg.quit_requested.load(Ordering::SeqCst) {
                break;
            }
            tick += 1;

            // Optional Proxy Guard every 30s
            let guard_cfg = {
                let g = c_bg.rt.lock().unwrap_or_else(|e| e.into_inner());
                if g.cfg.core.proxy_guard && g.sys_proxy {
                    Some((g.active_port, g.cfg.core.proxy_bypass.clone()))
                } else {
                    None
                }
            };
            if let Some((port, bypass)) = guard_cfg {
                if !mihomo::is_system_proxy_pointing_to(port) {
                    let _ = mihomo::set_system_proxy_with_port(true, port, &bypass);
                }
            }

            // Scheduled remote subscription auto-update every 60s
            if tick % 2 == 0 {
                let (due_uids, secrets_snap, port_opt, active_uid) = {
                    let g = c_bg.rt.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        g.sub_store.due_remote_uids(),
                        g.secrets.clone(),
                        if g.core_running {
                            Some(g.active_port)
                        } else {
                            None
                        },
                        g.sub_store.current_uid.clone(),
                    )
                };
                if !due_uids.is_empty() {
                    let mut store_copy = {
                        c_bg.rt.lock().unwrap_or_else(|e| e.into_inner()).sub_store.clone()
                    };
                    let mut updated_active = false;
                    for uid in due_uids {
                        if store_copy.update_remote(&secrets_snap, &uid, port_opt).is_ok()
                            && uid == active_uid
                        {
                            updated_active = true;
                        }
                    }
                    let reload_prep = {
                        let mut g = c_bg.rt.lock().unwrap_or_else(|e| e.into_inner());
                        g.sub_store = store_copy;
                        if updated_active && g.core_running {
                            Some((
                                g.cfg.clone(),
                                g.sub_store.active().cloned(),
                                g.sub_store.active_yaml_path(),
                                g.tun,
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some((cfg, Some(sub), Some(yp), tun)) = reload_prep {
                        let _ = c_bg
                            .core_mgr
                            .hot_reload_with_subscription(&cfg, &sub, &yp, tun);
                    }
                    c_bg.ui_dirty.store(true, Ordering::SeqCst);
                    t_bg.update_state(c_bg.tray_snapshot());
                    ctx_bg.request_repaint();
                }
            }
        }
    });
}

struct NetRouteGuardV3App {
    tab: Tab,
    cfg: ConfigV3,
    secrets: SecretStore,
    sub_store: SubscriptionStore,
    subs: Vec<ClashSubscription>,
    dark_applied: bool,

    // Embedded core, tray & shared background controller
    ctrl: Arc<SharedController>,
    tray: Arc<TrayHandle>,
    quitting: bool,
    ext_clash_running: bool,
    autostart_ui: bool,
    settings_port_input: String,
    core_busy: bool,
    core_rx: Option<Receiver<Result<(u16, String), String>>>,
    core_dl_rx: Option<Receiver<Result<String, String>>>,

    // Live embedded Mihomo state
    mihomo_status: MihomoStatus,
    sys_proxy_enabled: bool,
    cached_mixed_port: u16,
    last_conns: Vec<mihomo::RawConnection>,
    compare_rows: Vec<TrafficCompareRow>,
    geo_cache: HashMap<String, geo::GeoEntry>,
    geo_inflight: HashSet<String>,
    geo_rx: Option<Receiver<Vec<geo::GeoEntry>>>,
    last_refresh: Instant,
    poll_gen: u64,
    poll_rx: Option<Receiver<(u64, MihomoStatus, bool, bool, Vec<mihomo::RawConnection>)>>,
    reload_rx: Option<Receiver<Result<(u16, String), String>>>,
    tun_toggle_rx: Option<Receiver<Result<(bool, bool, String), String>>>,
    tun_busy: bool,

    // Page: 节点代理
    proxy_snapshot: ProxySnapshot,
    proxy_rx: Option<Receiver<Result<ProxySnapshot, String>>>,
    delay_rx: Option<Receiver<(String, Result<u32, String>)>>,
    group_delay_rx: Option<Receiver<Vec<(String, Result<u32, String>)>>>,
    delay_busy: bool,
    expanded_groups: HashSet<String>,
    proxy_search: String,

    // Page: 订阅管理
    sub_name_input: String,
    sub_url_input: String,
    sub_busy: bool,
    sub_rx: Option<Receiver<Result<(SubscriptionStore, SecretStore, String), String>>>,

    // Page: 流量对比 (Dual Docks)
    compare_dock_mode: DockMode,
    compare_filter: CompareFilter,
    hide_idle: bool,
    compare_search: String,
    expanded_compare: HashSet<String>,

    // Page: 分流规则 (Dual Docks)
    rule_dock_mode: DockMode,
    rule_kind_filter: RuleKindFilter,
    rule_search: String,
    show_add_rule: bool,
    new_rule_kind: String,
    new_rule_pattern: String,
    new_rule_desc: String,
    new_rule_mode: String,
    new_rule_slot: String,

    // Page: 策略映射 Table
    show_add_slot: bool,
    new_slot_name: String,
    new_slot_desc: String,

    // Page: loncoo.com E2EE Sync
    sync_token_input: String,
    sync_password_input: String,
    sync_passphrase_input: String,
    remote_payload: Option<SyncPayload>,
    sync_rx: Option<Receiver<Result<(String, Option<SyncPayload>, u64), String>>>,
    auth_rx: Option<Receiver<Result<(String, String, String), String>>>,
    sync_busy: bool,

    // Page: LLM (default Xiaomi MiMo)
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
    fn new(
        cc: &eframe::CreationContext<'_>,
        icon_data: Option<eframe::egui::IconData>,
        launch_enable_tun: bool,
    ) -> Self {
        let _ = core::maybe_auto_migrate_legacy_data();
        let mut cfg = ConfigV3::load();
        let secrets = SecretStore::load();
        let sub_store = SubscriptionStore::load();
        let subs = ClashSubscription::from_store(&sub_store);
        mihomo::ensure_default_mappings(&mut cfg, &subs);
        let _ = cfg.save();

        // Check actual Task Scheduler state; if default-on and elevated, ensure created once.
        let mut autostart_ui = core::autostart_task_exists();
        if cfg.autostart_enabled && !autostart_ui && core::is_admin() {
            if core::set_autostart_enabled(true).is_ok() {
                autostart_ui = true;
            }
        }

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

        let core_mgr = CoreManager::new();
        let initial_port = cfg.core.mixed_port.max(1);
        let initial_mode = cfg.core.mode.clone();

        let ctrl = Arc::new(SharedController {
            rt: Mutex::new(SharedRuntime {
                cfg: cfg.clone(),
                sub_store: sub_store.clone(),
                secrets: secrets.clone(),
                sys_proxy: false,
                tun: false,
                mode: initial_mode.clone(),
                active_port: initial_port,
                core_running: false,
                core_version: String::new(),
                last_toast: None,
            }),
            core_mgr: core_mgr.clone(),
            ui_dirty: AtomicBool::new(false),
            show_requested: AtomicBool::new(false),
            quit_requested: AtomicBool::new(false),
            cleanup_done: AtomicBool::new(false),
            action_busy: AtomicBool::new(false),
        });

        let (tray, tray_rx) = tray::spawn_tray(ctrl.tray_snapshot(), icon_data.as_ref());
        let tray = Arc::new(tray);
        spawn_controller_workers(ctrl.clone(), tray_rx, tray.clone(), cc.egui_ctx.clone());

        let settings_port_input = initial_port.to_string();
        let mut app = Self {
            tab: if sub_store.items.is_empty() {
                Tab::Subs
            } else {
                Tab::Compare
            },
            dark_applied: cfg.dark_mode,
            cfg,
            secrets,
            sub_store,
            subs,
            ctrl,
            tray,
            quitting: false,
            ext_clash_running: mihomo::is_external_clash_verge_running(),
            autostart_ui,
            settings_port_input,
            core_busy: false,
            core_rx: None,
            core_dl_rx: None,

            mihomo_status: MihomoStatus {
                connected: false,
                endpoint_label: "待启动".to_string(),
                version: String::new(),
                tun_enabled: false,
                mixed_port: Some(initial_port),
                mode: initial_mode,
                error: String::new(),
            },
            sys_proxy_enabled: mihomo::get_system_proxy_enabled(),
            cached_mixed_port: initial_port,
            last_conns: Vec::new(),
            compare_rows: Vec::new(),
            geo_cache: geo::load_cache(),
            geo_inflight: HashSet::new(),
            geo_rx: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            poll_gen: 0,
            poll_rx: None,
            reload_rx: None,
            tun_toggle_rx: None,
            tun_busy: false,

            proxy_snapshot: ProxySnapshot::default(),
            proxy_rx: None,
            delay_rx: None,
            group_delay_rx: None,
            delay_busy: false,
            expanded_groups: HashSet::new(),
            proxy_search: String::new(),

            sub_name_input: String::new(),
            sub_url_input: String::new(),
            sub_busy: false,
            sub_rx: None,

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

        // Auto-start embedded Mihomo & restore desired System Proxy / TUN state when a subscription exists.
        if app.sub_store.active().is_some() {
            let want_sys = app.cfg.core.last_system_proxy_enabled;
            let want_tun = launch_enable_tun || (core::is_admin() && app.cfg.core.last_tun_enabled);
            app.trigger_startup_core(want_sys, want_tun);
        }

        if app.cfg.auto_check_update {
            app.trigger_update_check(true);
        }
        app
    }

    fn trigger_startup_core(&mut self, want_sys: bool, want_tun: bool) {
        let Some(sub) = self.sub_store.active().cloned() else {
            return;
        };
        let Some(yaml_path) = self.sub_store.active_yaml_path() else {
            return;
        };
        self.core_busy = true;
        let cfg = self.cfg.clone();
        let ctrl = self.ctrl.clone();
        let tray = self.tray.clone();
        let (tx, rx) = mpsc::channel();
        self.core_rx = Some(rx);
        thread::spawn(move || {
            let res = ctrl
                .core_mgr
                .start_with_subscription(&cfg, &sub, &yaml_path, want_tun)
                .map(|port| {
                    let mut notes = vec![format!("已启动内嵌 Mihomo（:{port}）")];
                    let mut sys_ok = false;
                    if want_sys {
                        match mihomo::set_system_proxy_with_port(true, port, &cfg.core.proxy_bypass)
                        {
                            Ok(addr) => {
                                sys_ok = true;
                                notes.push(format!("系统代理 {addr}"));
                            }
                            Err(e) => notes.push(format!("系统代理恢复失败: {e}")),
                        }
                    }
                    let tun_ok = mihomo::query_live_tun_enabled().unwrap_or(false);
                    if want_tun && tun_ok {
                        notes.push("TUN 已开启".to_string());
                    }
                    let st = mihomo::fetch_status();
                    {
                        let mut g = ctrl.rt.lock().unwrap_or_else(|e| e.into_inner());
                        g.active_port = port;
                        g.core_running = st.connected;
                        g.core_version = st.version.clone();
                        g.sys_proxy = sys_ok;
                        g.tun = tun_ok;
                    }
                    tray.update_state(ctrl.tray_snapshot());
                    (port, notes.join(" · "))
                });
            let _ = tx.send(res);
        });
    }

    fn sync_shared_config_and_store(&self) {
        {
            let mut g = self.ctrl.rt.lock().unwrap_or_else(|e| e.into_inner());
            g.cfg = self.cfg.clone();
            g.sub_store = self.sub_store.clone();
            g.secrets = self.secrets.clone();
            g.sys_proxy = self.sys_proxy_enabled;
            g.tun = self.mihomo_status.tun_enabled;
            g.mode = self.cfg.core.mode.clone();
            g.active_port = self.cached_mixed_port;
            g.core_running = self.mihomo_status.connected;
            g.core_version = self.mihomo_status.version.clone();
        }
        self.tray.update_state(self.ctrl.tray_snapshot());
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
        self.poll_gen = self.poll_gen.wrapping_add(1);
        let gen = self.poll_gen;
        self.last_refresh = Instant::now();
        let (tx, rx) = mpsc::channel();
        self.poll_rx = Some(rx);
        thread::spawn(move || {
            let status = mihomo::fetch_status();
            let sys_proxy = mihomo::get_system_proxy_enabled();
            let ext_running = mihomo::is_external_clash_verge_running();
            let conns = if status.connected {
                mihomo::fetch_connections().unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = tx.send((gen, status, sys_proxy, ext_running, conns));
        });
    }

    fn trigger_switch_update(&mut self, sys_proxy: Option<bool>, tun_mode: Option<bool>, ctx: &egui::Context) {
        if self.tun_busy {
            return;
        }
        // If turning ON TUN while non-admin, trigger UAC elevated relaunch handoff!
        if tun_mode == Some(true) && !core::is_admin() {
            self.cfg.core.last_tun_enabled = true;
            if let Some(s) = sys_proxy {
                self.cfg.core.last_system_proxy_enabled = s;
            } else {
                self.cfg.core.last_system_proxy_enabled = self.sys_proxy_enabled;
            }
            let _ = self.cfg.save();
            match core::relaunch_elevated("--enable-tun --elevated-handoff") {
                Ok(()) => {
                    self.quitting = true;
                    self.ctrl.perform_full_exit(&self.tray, ctx, false);
                }
                Err(e) => self.show_toast(e, true),
            }
            return;
        }

        self.tun_busy = true;
        self.poll_gen = self.poll_gen.wrapping_add(1);
        self.poll_rx = None;
        let port = self.cached_mixed_port;
        let bypass = self.cfg.core.proxy_bypass.clone();
        let (tx, rx) = mpsc::channel();
        self.tun_toggle_rx = Some(rx);
        thread::spawn(move || {
            let mut msgs = Vec::new();
            let mut errs = Vec::new();
            if let Some(s) = sys_proxy {
                match mihomo::set_system_proxy_with_port(s, port, &bypass) {
                    Ok(a) => msgs.push(if s { format!("系统代理已开（{a}）") } else { "系统代理已关".to_string() }),
                    Err(e) => errs.push(e),
                }
            }
            if let Some(t) = tun_mode {
                match mihomo::set_tun_enabled(t) {
                    Ok(m) => msgs.push(m),
                    Err(e) => errs.push(e),
                }
            }
            let actual_sys = mihomo::get_system_proxy_enabled();
            let actual_tun = mihomo::query_live_tun_enabled().unwrap_or(false);
            if !errs.is_empty() {
                let _ = tx.send(Err(errs.join("；")));
            } else {
                let _ = tx.send(Ok((actual_sys, actual_tun, msgs.join(" · "))));
            }
        });
    }

    fn trigger_set_mode(&mut self, mode: &str) {
        self.cfg.core.mode = mode.to_string();
        let _ = self.cfg.save();
        self.sync_shared_config_and_store();
        let m = mode.to_string();
        thread::spawn(move || {
            let _ = mihomo::set_mode(&m);
        });
        self.show_toast(
            format!(
                "已切换代理模式：{}",
                match mode {
                    "global" => "全局",
                    "direct" => "直连",
                    _ => "规则",
                }
            ),
            false,
        );
    }

    fn trigger_sync_reload(&mut self) {
        self.trigger_sync_reload_and_close(Vec::new());
    }

    fn trigger_sync_reload_and_close(&mut self, close_ids: Vec<String>) {
        if self.reload_rx.is_some() {
            return;
        }
        let Some(sub) = self.sub_store.active().cloned() else {
            self.show_toast("请先在「订阅管理」中添加或迁移订阅", true);
            return;
        };
        let Some(yaml_path) = self.sub_store.active_yaml_path() else {
            self.show_toast("找不到当前订阅 YAML 文件", true);
            return;
        };
        let cfg = self.cfg.clone();
        let ctrl = self.ctrl.clone();
        let tun = self.mihomo_status.tun_enabled;
        let (tx, rx) = mpsc::channel();
        self.reload_rx = Some(rx);
        thread::spawn(move || {
            let res = ctrl
                .core_mgr
                .hot_reload_with_subscription(&cfg, &sub, &yaml_path, tun)
                .map(|port| {
                    // Close old connections AFTER reload succeeds so reconnects hit the new rule.
                    if !close_ids.is_empty() {
                        mihomo::close_connections(&close_ids);
                    }
                    (port, format!("已同步规则并重载内嵌 Mihomo（:{port}）"))
                });
            let _ = tx.send(res);
        });
    }

    fn trigger_restart_core(&mut self) {
        if self.core_busy {
            return;
        }
        self.trigger_startup_core(self.sys_proxy_enabled, self.mihomo_status.tun_enabled);
    }

    fn trigger_fetch_proxies(&mut self) {
        if self.proxy_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.proxy_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(mihomo::fetch_proxies());
        });
    }

    fn trigger_select_proxy(&mut self, group: String, node: String) {
        let uid = self.sub_store.current_uid.clone();
        self.sub_store.set_selected_node(&uid, &group, &node);
        if let Some(g) = self.proxy_snapshot.groups.iter_mut().find(|g| g.name == group) {
            g.now = node.clone();
        }
        self.sync_shared_config_and_store();
        let (tx, rx) = mpsc::channel();
        self.proxy_rx = Some(rx);
        thread::spawn(move || {
            let _ = mihomo::select_proxy(&group, &node);
            let _ = tx.send(mihomo::fetch_proxies());
        });
    }

    fn trigger_test_single_delay(&mut self, node: String) {
        if self.delay_rx.is_some() {
            return;
        }
        let url = self.cfg.core.latency_test_url.clone();
        let (tx, rx) = mpsc::channel();
        self.delay_rx = Some(rx);
        thread::spawn(move || {
            let res = mihomo::test_proxy_delay(&node, &url, 5000);
            let _ = tx.send((node, res));
        });
    }

    fn trigger_test_group_delays(&mut self, nodes: Vec<String>) {
        if self.delay_busy || nodes.is_empty() {
            return;
        }
        self.delay_busy = true;
        let url = self.cfg.core.latency_test_url.clone();
        let (tx, rx) = mpsc::channel();
        self.group_delay_rx = Some(rx);
        thread::spawn(move || {
            let mut results = Vec::new();
            for n in nodes.into_iter().take(40) {
                let res = mihomo::test_proxy_delay(&n, &url, 4000);
                results.push((n, res));
            }
            let _ = tx.send(results);
        });
    }

    fn trigger_add_remote_sub(&mut self) {
        if self.sub_busy {
            return;
        }
        let url = self.sub_url_input.trim().to_string();
        if url.is_empty() {
            self.show_toast("请先填写订阅 URL", true);
            return;
        }
        let name = self.sub_name_input.trim().to_string();
        self.sub_busy = true;
        let mut store = self.sub_store.clone();
        let mut secrets = self.secrets.clone();
        let port_opt = if self.mihomo_status.connected {
            Some(self.cached_mixed_port)
        } else {
            None
        };
        let (tx, rx) = mpsc::channel();
        self.sub_rx = Some(rx);
        thread::spawn(move || {
            let res = store
                .add_remote(&mut secrets, &name, &url, port_opt)
                .map(|item| (store, secrets, format!("已添加订阅「{}」", item.name)));
            let _ = tx.send(res);
        });
    }

    fn trigger_update_sub(&mut self, uid: String) {
        if self.sub_busy {
            return;
        }
        self.sub_busy = true;
        let mut store = self.sub_store.clone();
        let secrets = self.secrets.clone();
        let port_opt = if self.mihomo_status.connected {
            Some(self.cached_mixed_port)
        } else {
            None
        };
        let (tx, rx) = mpsc::channel();
        self.sub_rx = Some(rx);
        thread::spawn(move || {
            let res = store
                .update_remote(&secrets, &uid, port_opt)
                .map(|msg| (store, secrets, msg));
            let _ = tx.send(res);
        });
    }

    fn trigger_migrate_clash_verge(&mut self) {
        if self.sub_busy {
            return;
        }
        self.sub_busy = true;
        let mut store = self.sub_store.clone();
        let mut secrets = self.secrets.clone();
        let cv_dir = mihomo::clash_verge_dir();
        let (tx, rx) = mpsc::channel();
        self.sub_rx = Some(rx);
        thread::spawn(move || {
            let res = store.migrate_from_clash_verge(&mut secrets, &cv_dir).map(|(imp, skip)| {
                (
                    store,
                    secrets,
                    format!("已从 Clash Verge 迁移 {imp} 个订阅（跳过重复/无效 {skip} 个）"),
                )
            });
            let _ = tx.send(res);
        });
    }

    fn trigger_download_core(&mut self) {
        if self.core_dl_rx.is_some() {
            return;
        }
        let mirror = self.cfg.core.download_mirror_prefix.clone();
        let port_opt = if self.mihomo_status.connected {
            Some(self.cached_mixed_port)
        } else {
            None
        };
        self.show_toast("正在下载并校验 Mihomo 内核...", false);
        let (tx, rx) = mpsc::channel();
        self.core_dl_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(core_engine::download_pinned_mihomo(&mirror, port_opt));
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
        self.sync_shared_config_and_store();
        self.rebuild_compare();
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        // Pull updates pushed by background tray dispatcher or auto-update scheduler
        if self.ctrl.show_requested.swap(false, Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.request_repaint();
        }
        if self.ctrl.ui_dirty.swap(false, Ordering::SeqCst) {
            let mut pending_toast = None;
            if let Ok(mut g) = self.ctrl.rt.try_lock() {
                self.cfg = g.cfg.clone();
                self.sub_store = g.sub_store.clone();
                self.subs = ClashSubscription::from_store(&self.sub_store);
                self.sys_proxy_enabled = g.sys_proxy;
                self.mihomo_status.tun_enabled = g.tun;
                self.mihomo_status.connected = g.core_running;
                self.cached_mixed_port = g.active_port;
                self.settings_port_input = g.active_port.to_string();
                pending_toast = g.last_toast.take();
            }
            if let Some((msg, err)) = pending_toast {
                self.show_toast(msg, err);
            }
            ctx.request_repaint();
        }

        if let Some(rx) = &self.poll_rx {
            if let Ok((gen, st, sys_proxy, ext_running, conns)) = rx.try_recv() {
                if gen == self.poll_gen && !self.tun_busy {
                    if let Some(mp) = st.mixed_port {
                        self.cached_mixed_port = mp;
                    }
                    self.mihomo_status = st;
                    self.sys_proxy_enabled = sys_proxy;
                    self.ext_clash_running = ext_running;
                    self.last_conns = conns;
                    self.rebuild_compare();
                    self.enqueue_unknown_geo();
                    self.sync_shared_config_and_store();
                    ctx.request_repaint();
                }
                self.poll_rx = None;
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
        if let Some(rx) = &self.core_rx {
            if let Ok(res) = rx.try_recv() {
                self.core_busy = false;
                match res {
                    Ok((port, msg)) => {
                        self.cached_mixed_port = port;
                        self.show_toast(msg, false);
                        self.trigger_poll();
                        self.trigger_fetch_proxies();
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.core_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.core_dl_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok(msg) => {
                        self.show_toast(msg, false);
                        if self.sub_store.active().is_some() {
                            self.trigger_restart_core();
                        }
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.core_dl_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.tun_toggle_rx {
            if let Ok(res) = rx.try_recv() {
                self.tun_busy = false;
                match res {
                    Ok((actual_sys, actual_tun, msg)) => {
                        self.sys_proxy_enabled = actual_sys;
                        self.mihomo_status.tun_enabled = actual_tun;
                        self.cfg.core.last_system_proxy_enabled = actual_sys;
                        self.cfg.core.last_tun_enabled = actual_tun;
                        let _ = self.cfg.save();
                        self.sync_shared_config_and_store();
                        self.show_toast(msg, false);
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.tun_toggle_rx = None;
                self.poll_gen = self.poll_gen.wrapping_add(1);
                self.poll_rx = None;
                self.trigger_poll();
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.reload_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok((port, msg)) => {
                        self.cached_mixed_port = port;
                        self.show_toast(msg, false);
                        self.trigger_fetch_proxies();
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.reload_rx = None;
                self.trigger_poll();
            }
        }
        if let Some(rx) = &self.proxy_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok(snap) => {
                        self.proxy_snapshot = snap;
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.proxy_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.delay_rx {
            if let Ok((node, res)) = rx.try_recv() {
                match res {
                    Ok(ms) => {
                        self.proxy_snapshot.delays.insert(node, Some(ms));
                    }
                    Err(e) => {
                        self.proxy_snapshot.delays.insert(node.clone(), None);
                        self.show_toast(format!("{node}: {e}"), true);
                    }
                }
                self.delay_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.group_delay_rx {
            if let Ok(items) = rx.try_recv() {
                self.delay_busy = false;
                for (node, res) in items {
                    self.proxy_snapshot.delays.insert(node, res.ok());
                }
                self.show_toast("已完成代理组测速", false);
                self.group_delay_rx = None;
                ctx.request_repaint();
            }
        }
        if let Some(rx) = &self.sub_rx {
            if let Ok(res) = rx.try_recv() {
                self.sub_busy = false;
                match res {
                    Ok((new_store, new_secrets, msg)) => {
                        let had_none = self.sub_store.items.is_empty();
                        self.sub_store = new_store;
                        self.secrets = new_secrets;
                        self.subs = ClashSubscription::from_store(&self.sub_store);
                        mihomo::ensure_default_mappings(&mut self.cfg, &self.subs);
                        let _ = self.cfg.save();
                        self.sub_name_input.clear();
                        self.sub_url_input.clear();
                        self.sync_shared_config_and_store();
                        self.show_toast(msg, false);
                        if had_none && self.sub_store.active().is_some() {
                            self.trigger_startup_core(
                                self.cfg.core.last_system_proxy_enabled,
                                core::is_admin() && self.cfg.core.last_tun_enabled,
                            );
                        } else if self.mihomo_status.connected {
                            self.trigger_sync_reload();
                        }
                    }
                    Err(e) => self.show_toast(e, true),
                }
                self.sub_rx = None;
                ctx.request_repaint();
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

        if !self.tun_busy && self.last_refresh.elapsed() >= Duration::from_secs(4) && self.poll_rx.is_none() {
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
            Tab::Proxies => (
                "节点代理",
                "直连内嵌 Mihomo 内核 · 代理组节点切换与延迟测速",
            ),
            Tab::Subs => (
                "订阅管理",
                "远程 URL / 本地 YAML 导入 · 定时更新 · 支持一键迁移 Clash Verge 订阅",
            ),
            Tab::Rules => (
                "分流规则",
                "代理规则与直连规则分成两个 Dock，支持一键跨 Dock 迁移",
            ),
            Tab::Groups => (
                "策略映射",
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
                "设置与更新",
                "开机自启动、内嵌内核、数据目录、旧版迁移与官网自更新",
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
                let nav_items: [(Tab, Icon, &str, Option<(String, Color32, Color32)>); 8] = [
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
                    (Tab::Proxies, Icon::ShieldCheck, "节点代理", None),
                    (
                        Tab::Subs,
                        Icon::CloudUpload,
                        "订阅管理",
                        Some((
                            self.sub_store.items.len().to_string(),
                            theme.seg_bg,
                            theme.text_secondary,
                        )),
                    ),
                    (
                        Tab::Rules,
                        Icon::ListRules,
                        "分流规则",
                        Some((rule_count.to_string(), theme.seg_bg, theme.text_secondary)),
                    ),
                    (Tab::Groups, Icon::TableGrid, "策略映射", None),
                    (Tab::Sync, Icon::Refresh, "账号同步", None),
                    (Tab::Llm, Icon::Sparkles, "大模型设置", None),
                    (
                        Tab::About,
                        Icon::InfoCircle,
                        "设置与更新",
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

                // Card 1: Embedded Mihomo Core + Mode + Linked & Independent Switches
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::same(9.0))
                    .show(ui, |ui| {
                        let inner_w = ui.available_width();
                        ui.set_width(inner_w);
                        ui.spacing_mut().item_spacing.y = 4.5;

                        let core_ok = self.mihomo_status.connected;
                        let mut linked_on =
                            self.mihomo_status.tun_enabled && self.sys_proxy_enabled;
                        let mut tun_val = self.mihomo_status.tun_enabled;
                        let mut sys_val = self.sys_proxy_enabled;

                        // Core status header
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner_w, 18.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let (r, _) =
                                    ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                let dot_c = if core_ok {
                                    Color32::from_rgb(48, 209, 88)
                                } else if self.core_busy {
                                    theme.orange
                                } else {
                                    theme.red_dot
                                };
                                ui.painter().circle_filled(r.center(), 3.5, dot_c);
                                let ver_label = if core_ok {
                                    format!(
                                        "Mihomo {} · :{}",
                                        self.mihomo_status.version, self.cached_mixed_port
                                    )
                                } else if self.core_busy {
                                    "内嵌内核启动中…".to_string()
                                } else {
                                    "内嵌内核未启动".to_string()
                                };
                                ui.label(theme::bold_text(
                                    widgets::ellipsize_text(&ver_label, 24),
                                    11.0,
                                    theme.text_primary,
                                ));
                            },
                        );

                        // Mode selector (规则 / 全局 / 直连)
                        let mut mode_idx: u8 = match self.cfg.core.mode.as_str() {
                            "global" => 1,
                            "direct" => 2,
                            _ => 0,
                        };
                        if widgets::mac_segmented(
                            ui,
                            theme,
                            &mut mode_idx,
                            &[(0u8, "规则"), (1u8, "全局"), (2u8, "直连")],
                            true,
                        ) {
                            let next = match mode_idx {
                                1 => "global",
                                2 => "direct",
                                _ => "rule",
                            };
                            self.trigger_set_mode(next);
                        }

                        ui.add_enabled_ui(!self.tun_busy, |ui| {
                            // Row 1: 一键联动
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 19.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.label(theme::bold_text(
                                        if self.tun_busy {
                                            "一键联动（处理中…）"
                                        } else {
                                            "一键联动"
                                        },
                                        11.4,
                                        theme.text_primary,
                                    ));
                                    let rem = (ui.available_width() - 32.0).max(0.0);
                                    ui.add_space(rem);
                                    if widgets::mac_switch(
                                        ui,
                                        &mut linked_on,
                                        theme.blue,
                                        theme.seg_bg,
                                    )
                                    .changed()
                                    {
                                        self.trigger_switch_update(
                                            Some(linked_on),
                                            Some(linked_on),
                                            ui.ctx(),
                                        );
                                    }
                                },
                            );

                            // Row 2: Independent TUN switch
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 18.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let lbl = if core::is_admin() {
                                        if tun_val { "TUN 模式：开" } else { "TUN 模式：关" }
                                    } else if tun_val {
                                        "TUN 模式：开"
                                    } else {
                                        "TUN（需提权）"
                                    };
                                    ui.label(theme::body_text(
                                        lbl,
                                        10.8,
                                        if tun_val { theme.green } else { theme.text_secondary },
                                    ));
                                    let rem = (ui.available_width() - 32.0).max(0.0);
                                    ui.add_space(rem);
                                    if widgets::mac_switch(
                                        ui,
                                        &mut tun_val,
                                        Color32::from_rgb(48, 209, 88),
                                        theme.seg_bg,
                                    )
                                    .changed()
                                    {
                                        self.trigger_switch_update(None, Some(tun_val), ui.ctx());
                                    }
                                },
                            );

                            // Row 3: Independent System Proxy switch
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 18.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.label(theme::body_text(
                                        if sys_val { "系统代理：开" } else { "系统代理：关" },
                                        10.8,
                                        if sys_val { theme.green } else { theme.text_secondary },
                                    ));
                                    let rem = (ui.available_width() - 32.0).max(0.0);
                                    ui.add_space(rem);
                                    if widgets::mac_switch(
                                        ui,
                                        &mut sys_val,
                                        Color32::from_rgb(48, 209, 88),
                                        theme.seg_bg,
                                    )
                                    .changed()
                                    {
                                        self.trigger_switch_update(Some(sys_val), None, ui.ctx());
                                    }
                                },
                            );
                        });

                        ui.label(theme::body_text(
                            format!("订阅：{}", widgets::ellipsize_text(self.active_sub_name(), 18)),
                            10.2,
                            theme.text_secondary,
                        ));

                        let (div_r, _) =
                            ui.allocate_exact_size(Vec2::new(inner_w, 1.0), Sense::hover());
                        ui.painter().rect_filled(div_r, Rounding::ZERO, theme.divider);

                        // Exit auto-off row (only applies on tray "完全退出", NOT close-to-tray!)
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner_w, 18.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(theme::body_text(
                                    "完全退出时关代理",
                                    10.4,
                                    theme.text_primary,
                                ))
                                .on_hover_text("关闭窗口仅隐藏到托盘不断网；仅在托盘右键「完全退出」时生效");
                                let rem = (ui.available_width() - 32.0).max(0.0);
                                ui.add_space(rem);
                                if widgets::mac_switch(
                                    ui,
                                    &mut self.cfg.auto_off_on_exit,
                                    theme.blue,
                                    theme.seg_bg,
                                )
                                .changed()
                                {
                                    let _ = self.cfg.save();
                                    self.sync_shared_config_and_store();
                                }
                            },
                        );

                        if widgets::mac_button_icon(
                            ui,
                            theme,
                            Icon::Refresh,
                            if core_ok { "重启内嵌内核" } else { "启动内嵌内核" },
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_restart_core();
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
        if self.ext_clash_running {
            Frame::none()
                .fill(theme.blue_soft)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 122, 255, 70)))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        widgets::pill(
                            ui,
                            "检测到外部 Clash Verge",
                            theme.blue,
                            theme.card,
                            Color32::from_rgba_unmultiplied(0, 122, 255, 70),
                        );
                        ui.label(theme::body_text(
                            "NetRouteGuard v4 已内嵌独立 Mihomo 内核；建议退出外部 Clash Verge 以免双 TUN 路由冲突",
                            11.8,
                            theme.text_primary,
                        ));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "迁移订阅", BtnKind::Primary, true)
                                .clicked()
                            {
                                self.tab = Tab::Subs;
                                self.trigger_migrate_clash_verge();
                            }
                        });
                    });
                });
            ui.add_space(10.0);
        }

        if self.sub_store.items.is_empty() {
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
                            "尚未配置订阅",
                            theme.amber,
                            theme.card,
                            Color32::from_rgba_unmultiplied(255, 149, 0, 76),
                        );
                        ui.label(theme::body_text(
                            "请先添加订阅链接、导入本地 YAML 或一键迁移 Clash Verge 订阅",
                            12.0,
                            theme.text_primary,
                        ));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "去订阅管理", BtnKind::Primary, true)
                                .clicked()
                            {
                                self.tab = Tab::Subs;
                            }
                        });
                    });
                });
            ui.add_space(12.0);
            return;
        }

        if self.mihomo_status.connected && self.mihomo_status.tun_enabled && self.sys_proxy_enabled
        {
            return;
        }
        let (pill_text, desc_text) = match (
            self.mihomo_status.connected,
            self.mihomo_status.tun_enabled,
            self.sys_proxy_enabled,
        ) {
            (false, _, _) => (
                "内嵌内核未运行",
                "点击启动内嵌 Mihomo 内核以接管系统代理与 TUN 分流",
            ),
            (true, true, false) => (
                "系统代理已关闭",
                "TUN 已开启，但系统代理未开启；可一键同步开启两者",
            ),
            (true, false, true) => (
                "TUN 已关闭",
                "系统代理已开启，但 TUN 未开启；部分不走系统代理的应用可能直连超时",
            ),
            _ => (
                "代理与 TUN 已关闭",
                "未开启 TUN 与系统代理，海外应用（如 Codex / ChatGPT）可能连接超时",
            ),
        };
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
                        pill_text,
                        theme.amber,
                        theme.card,
                        Color32::from_rgba_unmultiplied(255, 149, 0, 76),
                    );
                    ui.label(theme::body_text(desc_text, 12.0, theme.text_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !self.mihomo_status.connected {
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.core_busy { "启动中..." } else { "启动内核" },
                                BtnKind::Primary,
                                true,
                            )
                            .clicked()
                            {
                                self.trigger_restart_core();
                            }
                        } else if widgets::mac_button(
                            ui,
                            theme,
                            if self.tun_busy {
                                "处理中..."
                            } else {
                                "一键开启 TUN + 系统代理"
                            },
                            BtnKind::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_switch_update(Some(true), Some(true), ui.ctx());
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
            self.trigger_sync_reload_and_close(close_ids);
            self.show_toast(format!("已修复「{}」全部差异", if dock_key == "proxy" { "代理 Dock" } else { "直连 Dock" }), false);
        }
        if let Some((app, mode, slot, ids)) = pending_fix {
            self.upsert_app_rule(&app, &mode, &slot);
            self.trigger_sync_reload_and_close(ids);
            let mode_txt = if mode == "proxy" { "代理" } else { "直连" };
            self.show_toast(format!("已将 {app} 改为{mode_txt}，重载内核后自动重连"), false);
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
                                    }
                                    let (move_lbl, move_tip) = if is_proxy_dock {
                                        ("代理转直连", "将该应用规则改为直连（DIRECT），重载内核并断开旧连接")
                                    } else {
                                        ("直连转代理", "将该应用规则改为代理（默认策略槽位），重载内核并断开旧连接")
                                    };
                                    if widgets::mac_button(ui, theme, move_lbl, BtnKind::Default, true)
                                        .on_hover_text(move_tip)
                                        .clicked()
                                    {
                                        let (m, s) = if is_proxy_dock {
                                            ("direct", "direct")
                                        } else {
                                            ("proxy", "default")
                                        };
                                        *pending_fix = Some((
                                            row.app.clone(),
                                            m.to_string(),
                                            s.to_string(),
                                            row.conn_ids.clone(),
                                        ));
                                    }
                                    if !is_same {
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
                    let fname = self.active_sub_name();
                    ui.label(theme::bold_text(format!("预览生成的 Mihomo 规则片段（{fname} · prepend）"), 12.5, theme.text_primary));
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

    // ==================== VIEW: 节点代理 ====================
    fn render_proxies_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal_wrapped(|ui| {
            let mut mode_idx: u8 = match self.cfg.core.mode.as_str() {
                "global" => 1,
                "direct" => 2,
                _ => 0,
            };
            if widgets::mac_segmented(
                ui,
                theme,
                &mut mode_idx,
                &[(0u8, "规则模式"), (1u8, "全局模式"), (2u8, "直连模式")],
                false,
            ) {
                self.trigger_set_mode(match mode_idx {
                    1 => "global",
                    2 => "direct",
                    _ => "rule",
                });
            }
            ui.add_space(6.0);
            widgets::mac_input(
                ui,
                theme,
                &mut self.proxy_search,
                "筛选代理组或节点...",
                190.0,
                false,
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::mac_button(
                    ui,
                    theme,
                    if self.proxy_rx.is_some() {
                        "刷新中..."
                    } else {
                        "刷新节点"
                    },
                    BtnKind::Primary,
                    false,
                )
                .clicked()
                {
                    self.trigger_fetch_proxies();
                }
            });
        });
        ui.add_space(12.0);

        if !self.mihomo_status.connected {
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, theme.card_border))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::same(22.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(theme::bold_text(
                            "内嵌 Mihomo 内核尚未运行",
                            13.5,
                            theme.text_primary,
                        ));
                        ui.add_space(4.0);
                        ui.label(theme::body_text(
                            "请先在「订阅管理」中添加或迁移订阅，然后启动内核",
                            12.0,
                            theme.text_secondary,
                        ));
                    });
                });
            return;
        }

        if self.proxy_snapshot.groups.is_empty() && self.proxy_rx.is_none() {
            self.trigger_fetch_proxies();
        }

        let q = self.proxy_search.trim().to_lowercase();
        let groups_snap = self.proxy_snapshot.groups.clone();
        let delays_snap = self.proxy_snapshot.delays.clone();
        let mut pick_req: Option<(String, String)> = None;
        let mut single_delay_req: Option<String> = None;
        let mut group_delay_req: Option<Vec<String>> = None;

        for grp in groups_snap {
            let matches_grp = q.is_empty()
                || grp.name.to_lowercase().contains(&q)
                || grp.all.iter().any(|n| n.to_lowercase().contains(&q));
            if !matches_grp {
                continue;
            }
            let is_open = self.expanded_groups.contains(&grp.name) || !q.is_empty();
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, theme.card_border))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(theme::bold_text(&grp.name, 13.5, theme.text_primary));
                        widgets::pill(
                            ui,
                            &grp.kind,
                            theme.text_secondary,
                            theme.seg_bg,
                            Color32::TRANSPARENT,
                        );
                        if !grp.now.is_empty() {
                            widgets::pill(
                                ui,
                                &widgets::ellipsize_text(&grp.now, 26),
                                theme.blue,
                                theme.blue_soft,
                                Color32::from_rgba_unmultiplied(0, 122, 255, 65),
                            );
                        }
                        if let Some(Some(ms)) = delays_snap.get(&grp.now) {
                            let c = if *ms < 250 {
                                theme.green
                            } else if *ms < 600 {
                                theme.amber
                            } else {
                                theme.red
                            };
                            widgets::pill(ui, &format!("{ms} ms"), c, theme.seg_bg, Color32::TRANSPARENT);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(
                                ui,
                                theme,
                                if is_open { "收起" } else { "展开节点" },
                                BtnKind::Default,
                                true,
                            )
                            .clicked()
                            {
                                if is_open {
                                    self.expanded_groups.remove(&grp.name);
                                } else {
                                    self.expanded_groups.insert(grp.name.clone());
                                }
                            }
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.delay_busy { "测速中..." } else { "全部测速" },
                                BtnKind::Default,
                                true,
                            )
                            .clicked()
                            {
                                group_delay_req = Some(grp.all.clone());
                            }
                        });
                    });

                    if is_open {
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                            for node in &grp.all {
                                if !q.is_empty()
                                    && !grp.name.to_lowercase().contains(&q)
                                    && !node.to_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                let active = node == &grp.now;
                                let delay_txt = match delays_snap.get(node) {
                                    Some(Some(ms)) => format!(" ({ms}ms)"),
                                    Some(None) => " (超时)".to_string(),
                                    None => String::new(),
                                };
                                let label = format!(
                                    "{}{}",
                                    widgets::ellipsize_text(node, 22),
                                    delay_txt
                                );
                                let kind = if active {
                                    BtnKind::Primary
                                } else {
                                    BtnKind::Default
                                };
                                let resp = widgets::mac_button(ui, theme, &label, kind, true)
                                    .on_hover_text(format!("{node}\n左键切换 · 右键单节点测速"));
                                if resp.clicked() && !active && grp.kind == "Selector" {
                                    pick_req = Some((grp.name.clone(), node.clone()));
                                } else if resp.secondary_clicked() {
                                    single_delay_req = Some(node.clone());
                                }
                            }
                        });
                    }
                });
            ui.add_space(8.0);
        }

        if let Some((g, n)) = pick_req {
            self.trigger_select_proxy(g, n);
        }
        if let Some(node) = single_delay_req {
            self.trigger_test_single_delay(node);
        }
        if let Some(nodes) = group_delay_req {
            self.trigger_test_group_delays(nodes);
        }
    }

    // ==================== VIEW: 订阅管理 ====================
    fn render_subs_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(14.0, 12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(theme::bold_text("添加远程订阅", 13.0, theme.text_primary));
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    widgets::mac_input(
                        ui,
                        theme,
                        &mut self.sub_name_input,
                        "订阅名称（可选，自动读取响应头）",
                        190.0,
                        false,
                    );
                    widgets::mac_input(
                        ui,
                        theme,
                        &mut self.sub_url_input,
                        "https://... 订阅链接（仅本机 DPAPI 加密保存）",
                        360.0,
                        false,
                    );
                    if widgets::mac_button(
                        ui,
                        theme,
                        if self.sub_busy { "拉取中..." } else { "导入远程订阅" },
                        BtnKind::Primary,
                        false,
                    )
                    .clicked()
                    {
                        self.trigger_add_remote_sub();
                    }
                    if widgets::mac_button(ui, theme, "导入本地 YAML", BtnKind::Default, false)
                        .clicked()
                    {
                        if let Some(path) =
                            core::pick_file("选择订阅 YAML 文件", "YAML Files (*.yaml;*.yml)|*.yaml;*.yml|All Files (*.*)|*.*")
                        {
                            match self
                                .sub_store
                                .import_local_yaml(&self.sub_name_input, std::path::Path::new(&path))
                            {
                                Ok(item) => {
                                    self.subs = ClashSubscription::from_store(&self.sub_store);
                                    mihomo::ensure_default_mappings(&mut self.cfg, &self.subs);
                                    let _ = self.cfg.save();
                                    self.sub_name_input.clear();
                                    self.sync_shared_config_and_store();
                                    self.show_toast(format!("已导入本地订阅「{}」", item.name), false);
                                    if !self.mihomo_status.connected {
                                        self.trigger_startup_core(
                                            self.cfg.core.last_system_proxy_enabled,
                                            core::is_admin() && self.cfg.core.last_tun_enabled,
                                        );
                                    }
                                }
                                Err(e) => self.show_toast(e, true),
                            }
                        }
                    }
                    if widgets::mac_button(
                        ui,
                        theme,
                        "从 Clash Verge 一键迁移",
                        BtnKind::Default,
                        false,
                    )
                    .clicked()
                    {
                        self.trigger_migrate_clash_verge();
                    }
                });
            });

        ui.add_space(12.0);
        if self.sub_store.items.is_empty() {
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(1.0_f32, theme.card_border))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::same(24.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(theme::bold_text("暂无订阅配置", 13.5, theme.text_primary));
                        ui.add_space(4.0);
                        ui.label(theme::body_text(
                            "可粘贴远程订阅链接、导入本地 YAML，或点击上方「从 Clash Verge 一键迁移」直接导入已有订阅与已选节点",
                            12.0,
                            theme.text_secondary,
                        ));
                    });
                });
            return;
        }

        let items_snap = self.sub_store.items.clone();
        let current_uid = self.sub_store.current_uid.clone();
        let mut switch_uid: Option<String> = None;
        let mut update_uid: Option<String> = None;
        let mut delete_uid: Option<String> = None;
        let mut toggle_auto_uid: Option<(String, bool)> = None;

        for item in items_snap {
            let active = item.uid == current_uid;
            Frame::none()
                .fill(theme.card)
                .stroke(Stroke::new(
                    if active { 1.4_f32 } else { 1.0_f32 },
                    if active { theme.blue } else { theme.card_border },
                ))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(14.0, 12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.horizontal(|ui| {
                                ui.label(theme::bold_text(&item.name, 13.5, theme.text_primary));
                                if active {
                                    widgets::pill(
                                        ui,
                                        "当前激活",
                                        theme.blue,
                                        theme.blue_soft,
                                        Color32::from_rgba_unmultiplied(0, 122, 255, 65),
                                    );
                                }
                                widgets::pill(
                                    ui,
                                    if item.kind == "remote" { "远程" } else { "本地" },
                                    theme.text_secondary,
                                    theme.seg_bg,
                                    Color32::TRANSPARENT,
                                );
                            });
                            let usage_txt = subscriptions::format_usage_summary(&item.usage);
                            let expire_txt = subscriptions::format_expire_date(item.usage.expire);
                            ui.label(theme::body_text(
                                format!(
                                    "流量：{usage_txt} · 到期：{expire_txt} · 代理组 {} 个 · 已记住节点 {} 组",
                                    item.groups.len(),
                                    item.selected_nodes.len()
                                ),
                                11.2,
                                theme.text_secondary,
                            ));
                            if item.usage.total > 0 {
                                let used = item.usage.upload.saturating_add(item.usage.download);
                                let ratio = (used as f32 / item.usage.total as f32).clamp(0.0, 1.0);
                                let (bar_r, _) = ui.allocate_exact_size(
                                    Vec2::new(300.0, 5.0),
                                    Sense::hover(),
                                );
                                ui.painter().rect_filled(bar_r, Rounding::same(3.0), theme.seg_bg);
                                let fill_r = Rect::from_min_size(
                                    bar_r.min,
                                    Vec2::new(bar_r.width() * ratio, bar_r.height()),
                                );
                                let fill_c = if ratio > 0.9 {
                                    theme.red_dot
                                } else if ratio > 0.7 {
                                    theme.orange
                                } else {
                                    theme.blue
                                };
                                ui.painter().rect_filled(fill_r, Rounding::same(3.0), fill_c);
                            }
                            if !item.last_error.is_empty() {
                                ui.label(theme::body_text(
                                    format!("最近错误：{}", item.last_error),
                                    11.0,
                                    theme.red,
                                ));
                            }
                        });

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_text_button_colored(ui, theme, "删除", theme.red)
                                .clicked()
                            {
                                delete_uid = Some(item.uid.clone());
                            }
                            if item.kind == "remote"
                                && widgets::mac_button(
                                    ui,
                                    theme,
                                    if self.sub_busy { "更新中..." } else { "立即更新" },
                                    BtnKind::Default,
                                    true,
                                )
                                .clicked()
                            {
                                update_uid = Some(item.uid.clone());
                            }
                            if !active
                                && widgets::mac_button(ui, theme, "设为当前", BtnKind::Primary, true)
                                    .clicked()
                            {
                                switch_uid = Some(item.uid.clone());
                            }
                            if item.kind == "remote" {
                                let mut auto_on = item.auto_update;
                                if widgets::mac_switch(ui, &mut auto_on, theme.blue, theme.seg_bg)
                                    .changed()
                                {
                                    toggle_auto_uid = Some((item.uid.clone(), auto_on));
                                }
                                ui.label(theme::body_text("自动更新", 10.8, theme.text_secondary));
                            }
                        });
                    });
                });
            ui.add_space(8.0);
        }

        if let Some(uid) = switch_uid {
            self.sub_store.current_uid = uid;
            let _ = self.sub_store.save();
            self.subs = ClashSubscription::from_store(&self.sub_store);
            mihomo::ensure_default_mappings(&mut self.cfg, &self.subs);
            let _ = self.cfg.save();
            self.sync_shared_config_and_store();
            self.trigger_sync_reload();
        }
        if let Some(uid) = update_uid {
            self.trigger_update_sub(uid);
        }
        if let Some(uid) = delete_uid {
            if let Err(e) = self.sub_store.delete(&mut self.secrets, &uid) {
                self.show_toast(e, true);
            } else {
                self.subs = ClashSubscription::from_store(&self.sub_store);
                self.sync_shared_config_and_store();
                self.show_toast("已删除订阅", false);
                if self.sub_store.active().is_some() && self.mihomo_status.connected {
                    self.trigger_sync_reload();
                } else if self.sub_store.items.is_empty() {
                    self.ctrl.core_mgr.stop();
                    self.mihomo_status.connected = false;
                }
            }
        }
        if let Some((uid, auto_on)) = toggle_auto_uid {
            if let Some(it) = self.sub_store.items.iter_mut().find(|s| s.uid == uid) {
                it.auto_update = auto_on;
                let _ = self.sub_store.save();
                self.sync_shared_config_and_store();
            }
        }
    }

    // ==================== VIEW: 设置与更新 ====================
    fn render_about_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let sep = |ui: &mut egui::Ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(r, Rounding::ZERO, theme.divider);
        };

        // Card 1: Startup & System Settings (Autostart default ON, toggleable OFF)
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
                            ui.label(theme::bold_text("开机自启动（提权计划任务）", 13.0, theme.text_primary));
                            ui.label(theme::body_text("默认开启；登录时静默进入系统托盘并自动恢复系统代理/TUN（无 UAC 弹窗）", 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let mut val = self.autostart_ui;
                            if widgets::mac_switch(ui, &mut val, theme.blue, theme.seg_bg).changed() {
                                match core::set_autostart_enabled(val) {
                                    Ok(msg) => {
                                        self.autostart_ui = val;
                                        self.cfg.autostart_enabled = val;
                                        let _ = self.cfg.save();
                                        self.show_toast(msg, false);
                                    }
                                    Err(e) => self.show_toast(e, true),
                                }
                            }
                            widgets::pill(
                                ui,
                                if self.autostart_ui { "已开启" } else { "已关闭" },
                                if self.autostart_ui { theme.green } else { theme.text_secondary },
                                if self.autostart_ui { theme.green_soft } else { theme.seg_bg },
                                if self.autostart_ui { theme.green_border } else { Color32::TRANSPARENT },
                            );
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("混合代理端口 & TUN 协议栈", 13.0, theme.text_primary));
                            ui.label(theme::body_text("默认 7892（与外部 Clash Verge 的 7897 隔离），冲突时自动顺延", 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "保存并重启内核", BtnKind::Default, true).clicked() {
                                if let Ok(p) = self.settings_port_input.trim().parse::<u16>() {
                                    if p >= 1024 {
                                        self.cfg.core.mixed_port = p;
                                        let _ = self.cfg.save();
                                        self.sync_shared_config_and_store();
                                        self.trigger_restart_core();
                                    } else {
                                        self.show_toast("端口号建议在 1024–65535 之间", true);
                                    }
                                } else {
                                    self.show_toast("请输入有效端口号", true);
                                }
                            }
                            egui::ComboBox::from_id_salt("tun_stack_cb")
                                .width(95.0)
                                .selected_text(self.cfg.core.tun_stack.clone())
                                .show_ui(ui, |ui| {
                                    for st in ["mixed", "system", "gvisor", "mips"] {
                                        if ui.selectable_value(&mut self.cfg.core.tun_stack, st.to_string(), st).changed() {
                                            let _ = self.cfg.save();
                                        }
                                    }
                                });
                            widgets::mac_input(ui, theme, &mut self.settings_port_input, "7892", 78.0, false);
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("系统代理守护（Proxy Guard）", 13.0, theme.text_primary));
                            ui.label(theme::body_text("开启后每 30 秒核查一次，防止其他软件意外清除 Windows 系统代理", 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_switch(ui, &mut self.cfg.core.proxy_guard, theme.blue, theme.seg_bg).changed() {
                                let _ = self.cfg.save();
                                self.sync_shared_config_and_store();
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("系统代理绕过列表", 13.0, theme.text_primary));
                            ui.label(theme::body_text("分号分隔，修改后重开一次系统代理生效", 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_input(ui, theme, &mut self.cfg.core.proxy_bypass, "localhost;127.*;<local>", 320.0, false).lost_focus() {
                                let _ = self.cfg.save();
                                self.sync_shared_config_and_store();
                            }
                        });
                    });
                });
            });

        ui.add_space(12.0);

        // Card 2: Embedded Core & Data Migration
        let assets = core_engine::check_core_assets(&self.cfg.core.custom_core_path);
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
                            ui.label(theme::bold_text("内嵌 Mihomo 内核与 Geo 数据", 13.0, theme.text_primary));
                            let core_txt = assets
                                .exe_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "尚未安装（启动时自动从本机 Clash Verge 复制）".to_string());
                            ui.label(theme::mono_text(
                                format!("{core_txt} · Geo {}/{}", assets.geo_present, assets.geo_total),
                                10.8,
                                theme.text_secondary,
                            ));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(
                                ui,
                                theme,
                                if self.core_dl_rx.is_some() { "下载中..." } else { "下载固定版内核" },
                                BtnKind::Primary,
                                true,
                            )
                            .clicked()
                            {
                                self.trigger_download_core();
                            }
                            if widgets::mac_button(ui, theme, "导入本地内核", BtnKind::Default, true).clicked() {
                                if let Some(p) = core::pick_file(
                                    "选择 mihomo.exe 或发布包 zip",
                                    "Mihomo (*.exe;*.zip)|*.exe;*.zip|All Files (*.*)|*.*",
                                ) {
                                    match core_engine::import_core_from_file(std::path::Path::new(&p)) {
                                        Ok(msg) => {
                                            self.show_toast(msg, false);
                                            if self.sub_store.active().is_some() {
                                                self.trigger_restart_core();
                                            }
                                        }
                                        Err(e) => self.show_toast(e, true),
                                    }
                                }
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("数据目录与旧版便携数据迁移", 13.0, theme.text_primary));
                            ui.label(theme::mono_text(core::data_dir().display().to_string(), 10.8, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_button(ui, theme, "打开日志目录", BtnKind::Default, true).clicked() {
                                core::open_folder(&core_engine::logs_dir());
                            }
                            if widgets::mac_button(ui, theme, "打开数据目录", BtnKind::Default, true).clicked() {
                                core::open_folder(&core::data_dir());
                            }
                            if widgets::mac_button(ui, theme, "从旧版目录导入数据", BtnKind::Default, true).clicked() {
                                if let Some(folder) = core::pick_folder("选择旧便携版 NetRouteGuard 所在文件夹") {
                                    match core::migrate_legacy_data_from(std::path::Path::new(&folder), true) {
                                        Ok(n) => {
                                            self.cfg = ConfigV3::load();
                                            self.secrets = SecretStore::load();
                                            self.sync_shared_config_and_store();
                                            self.show_toast(format!("已导入 {n} 个旧版数据文件"), false);
                                        }
                                        Err(e) => self.show_toast(e, true),
                                    }
                                }
                            }
                        });
                    });
                });
                sep(ui);

                Frame::none().inner_margin(Margin::symmetric(16.0, 11.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold_text("GitHub 下载镜像前缀（可选）", 13.0, theme.text_primary));
                            ui.label(theme::body_text("无代理下载内核时可填入加速前缀，默认直连官方 GitHub", 11.2, theme.text_secondary));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::mac_input(ui, theme, &mut self.cfg.core.download_mirror_prefix, "留空使用官方源", 260.0, false).lost_focus() {
                                let _ = self.cfg.save();
                            }
                        });
                    });
                });
            });

        ui.add_space(12.0);

        // Card 3: About & Update
        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(20.0, 16.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::app_badge(ui, 44.0, theme.blue);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(theme::bold_text("NetRouteGuard", 17.0, theme.text_primary));
                            widgets::pill(ui, &format!("v{}", core::APP_VERSION), theme.text_secondary, theme.seg_bg, Color32::TRANSPARENT);
                            widgets::pill(
                                ui,
                                if core::is_installed_mode() { "安装版" } else { "便携版" },
                                theme.blue,
                                theme.blue_soft,
                                Color32::TRANSPARENT,
                            );
                        });
                        ui.label(theme::body_text("内置 Mihomo 内核 · 双 Dock 智能分流 · 系统托盘 · Loncoo", 12.0, theme.text_secondary));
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
                sep(ui);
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
        // Intercept window X button: hide to system tray instead of exiting!
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && !self.ctrl.quit_requested.load(Ordering::SeqCst)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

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
                            if self.reload_rx.is_some() { "重载中..." } else { "同步并重载内核" },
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
                        Tab::Proxies => self.render_proxies_view(ui, &theme),
                        Tab::Subs => self.render_subs_view(ui, &theme),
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
        // Only perform cleanup on explicit full exit / UAC handoff (already guarded idempotently).
        if self.quitting || self.ctrl.quit_requested.load(Ordering::SeqCst) {
            self.ctrl.core_mgr.shutdown_watchdog();
            if self.cfg.auto_off_on_exit && !self.ctrl.cleanup_done.swap(true, Ordering::SeqCst) {
                let _ = mihomo::set_system_proxy_with_port(false, self.cached_mixed_port, "");
            }
            self.tray.shutdown();
        }
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // Helper CLI flags used by Inno Setup installer/uninstaller (runs headless & Unicode-safe)
    if args.iter().any(|a| a == "--install-autostart") {
        let _ = core::set_autostart_enabled(true);
        return Ok(());
    }
    if args.iter().any(|a| a == "--remove-autostart") {
        let _ = core::set_autostart_enabled(false);
        return Ok(());
    }

    let start_hidden = args.iter().any(|a| a == "--start-hidden");
    let enable_tun = args.iter().any(|a| a == "--enable-tun");
    let elevated_handoff = args.iter().any(|a| a == "--elevated-handoff");

    // Enforce single running instance; wait up to 6s during UAC elevated handoff.
    let guard = if elevated_handoff {
        single_instance::SingleInstanceGuard::acquire_with_wait(
            single_instance::MUTEX_NAME,
            Duration::from_secs(6),
        )
    } else {
        single_instance::SingleInstanceGuard::acquire(single_instance::MUTEX_NAME)
    };
    let Some(_instance_guard) = guard else {
        single_instance::focus_existing_window();
        return Ok(());
    };

    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../icon.png")).ok();
    let icon_for_app = icon.clone();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1260.0, 820.0])
        .with_min_inner_size([980.0, 650.0])
        .with_visible(!start_hidden);
    if let Some(ic) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(ic));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "NetRouteGuard v4.0 — 内嵌 Mihomo 双 Dock 分流管理",
        options,
        Box::new(move |cc| {
            Ok(Box::new(NetRouteGuardV3App::new(
                cc,
                icon_for_app,
                enable_tun,
            )))
        }),
    )
}
