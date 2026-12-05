#![windows_subsystem = "windows"]

mod cn_cidrs;
mod core;
mod icons;
mod theme;
mod widgets;

use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Layout, Margin, Pos2, Rect, RichText, Rounding,
    Sense, Stroke, TextEdit, Vec2,
};
use icons::Icon;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use theme::Theme;
use widgets::{BtnStyle, ToastMsg};

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Overview,
    Websites,
    Apps,
    Activity,
    Settings,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum RuleFilter {
    All,
    DirectOnly,
    ProxyOnly,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ConnFilter {
    All,
    ProxyOnly,
    DirectOnly,
    ChinaOnly,
    OverseasOnly,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ActivityView {
    Grouped,
    Detail,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ModeChoice {
    Direct,
    Proxy,
}

impl ModeChoice {
    fn as_str(self) -> &'static str {
        match self {
            ModeChoice::Direct => "direct",
            ModeChoice::Proxy => "proxy",
        }
    }
    fn from_str(s: &str) -> Self {
        if s == "proxy" {
            ModeChoice::Proxy
        } else {
            ModeChoice::Direct
        }
    }
}

struct NetRouteGuardApp {
    tab: Tab,
    cfg: core::AppConfig,
    theme_initialized: bool,
    applied_dark_mode: bool,

    // Cached system state
    wininet: core::WinInetProxy,
    env_vars: HashMap<String, String>,
    proxy_port_alive: bool,
    proxy_port_ms: Option<f64>,
    proxy_host_port: String,
    probe_rx: Option<Receiver<(String, bool, Option<f64>)>>,

    // Page 1: Overview
    diag_input: String,
    diag_result: Option<core::DiagResult>,
    diag_rx: Option<Receiver<core::DiagResult>>,
    auto_geo_rx: Option<Receiver<core::AutoGeoResult>>,

    // Page 2: Websites
    new_rule_pattern: String,
    new_rule_mode: ModeChoice,
    new_rule_note: String,
    rule_filter: RuleFilter,
    rule_keyword: String,
    batch_geo_rx: Option<Receiver<Vec<core::AutoGeoResult>>>,

    // Page 3: Apps
    show_add_app_form: bool,
    new_app_name: String,
    new_app_path: String,
    new_app_mode: ModeChoice,
    new_app_args: String,
    show_advanced_args: bool,
    scanned_apps: Vec<core::ScannedApp>,
    has_scanned_apps: bool,
    scan_rx: Option<Receiver<Vec<core::ScannedApp>>>,
    scan_keyword: String,
    scan_running_only: bool,
    pick_exe_rx: Option<Receiver<Option<String>>>,

    // Page 4: Activity
    conns: Vec<core::TcpConnInfo>,
    conn_rx: Option<Receiver<Vec<core::TcpConnInfo>>>,
    activity_view: ActivityView,
    conn_filter: ConnFilter,
    conn_keyword: String,
    auto_refresh: bool,
    last_conn_refresh: Instant,
    resolve_app_rx: Option<Receiver<(String, String, bool, Option<String>)>>,
    expanded_activity_procs: HashSet<String>,
    ptr_cache: HashMap<String, String>,
    ptr_pending: HashSet<String>,
    ptr_rx: Option<Receiver<HashMap<String, String>>>,
    auto_direct_applied: HashSet<String>,

    // Page 5: Settings & Backups
    env_http: String,
    env_https: String,
    env_all: String,
    env_no: String,
    sys_enable: bool,
    sys_server: String,
    sys_override: String,
    sys_pac: String,
    detected_proxies: Vec<core::DetectedProxy>,
    detect_proxy_rx: Option<Receiver<Vec<core::DetectedProxy>>>,
    backups: Vec<core::BackupInfo>,

    // Shared async feedback & modals
    action_msg_rx: Option<Receiver<Result<String, String>>>,
    toast: Option<ToastMsg>,
    show_help: bool,
    show_about: bool,

    // Version check & self-update
    update_checking: bool,
    update_silent: bool,
    update_check_rx: Option<Receiver<Result<core::RemoteVersionInfo, String>>>,
    remote_update: Option<core::RemoteVersionInfo>,
    update_status_msg: Option<String>,
    update_downloading: bool,
    update_apply_rx: Option<Receiver<Result<String, String>>>,
}

impl NetRouteGuardApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::setup_fonts(&cc.egui_ctx);
        let cfg = core::load_config();
        theme::apply_visuals(&cc.egui_ctx, cfg.dark_mode);
        let dark = cfg.dark_mode;

        let mut app = Self {
            tab: Tab::Overview,
            cfg,
            theme_initialized: true,
            applied_dark_mode: dark,
            wininet: core::WinInetProxy::default(),
            env_vars: HashMap::new(),
            proxy_port_alive: false,
            proxy_port_ms: None,
            proxy_host_port: "127.0.0.1:7897".to_string(),
            probe_rx: None,
            diag_input: String::new(),
            diag_result: None,
            diag_rx: None,
            auto_geo_rx: None,
            new_rule_pattern: String::new(),
            new_rule_mode: ModeChoice::Direct,
            new_rule_note: String::new(),
            rule_filter: RuleFilter::All,
            rule_keyword: String::new(),
            batch_geo_rx: None,
            show_add_app_form: false,
            new_app_name: String::new(),
            new_app_path: String::new(),
            new_app_mode: ModeChoice::Direct,
            new_app_args: "--no-proxy-server".to_string(),
            show_advanced_args: false,
            scanned_apps: Vec::new(),
            has_scanned_apps: false,
            scan_rx: None,
            scan_keyword: String::new(),
            scan_running_only: false,
            pick_exe_rx: None,
            conns: Vec::new(),
            conn_rx: None,
            activity_view: ActivityView::Grouped,
            conn_filter: ConnFilter::All,
            conn_keyword: String::new(),
            auto_refresh: true,
            last_conn_refresh: Instant::now() - Duration::from_secs(10),
            resolve_app_rx: None,
            expanded_activity_procs: HashSet::new(),
            ptr_cache: HashMap::new(),
            ptr_pending: HashSet::new(),
            ptr_rx: None,
            auto_direct_applied: HashSet::new(),
            env_http: String::new(),
            env_https: String::new(),
            env_all: String::new(),
            env_no: String::new(),
            sys_enable: false,
            sys_server: String::new(),
            sys_override: String::new(),
            sys_pac: String::new(),
            detected_proxies: Vec::new(),
            detect_proxy_rx: None,
            backups: core::list_backups(),
            action_msg_rx: None,
            toast: None,
            show_help: false,
            show_about: false,
            update_checking: false,
            update_silent: false,
            update_check_rx: None,
            remote_update: None,
            update_status_msg: None,
            update_downloading: false,
            update_apply_rx: None,
        };
        app.refresh_system_state();
        app.trigger_conn_refresh();
        app.trigger_scan_apps();
        app.trigger_check_update(true);
        app
    }

    fn set_toast_ok(&mut self, msg: impl Into<String>) {
        self.toast = Some(ToastMsg::success(msg));
    }

    fn set_toast_warn(&mut self, msg: impl Into<String>) {
        self.toast = Some(ToastMsg::warning(msg));
    }

    fn set_toast_err(&mut self, msg: impl Into<String>) {
        self.toast = Some(ToastMsg::error(msg));
    }

    fn theme(&self) -> Theme {
        Theme::get(self.cfg.dark_mode)
    }

    fn refresh_system_state(&mut self) {
        self.wininet = core::get_wininet_proxy();
        self.env_vars = core::get_env_vars();

        self.env_http = self.env_vars.get("HTTP_PROXY").cloned().unwrap_or_default();
        self.env_https = self.env_vars.get("HTTPS_PROXY").cloned().unwrap_or_default();
        self.env_all = self.env_vars.get("ALL_PROXY").cloned().unwrap_or_default();
        self.env_no = self.env_vars.get("NO_PROXY").cloned().unwrap_or_default();

        self.sys_enable = self.wininet.proxy_enable;
        self.sys_server = self.wininet.proxy_server.clone();
        self.sys_override = self.wininet.proxy_override.clone();
        self.sys_pac = self.wininet.auto_config_url.clone();

        let srv = if !self.wininet.proxy_server.is_empty() {
            self.wininet.proxy_server.clone()
        } else if !self.env_https.is_empty() {
            self.env_https.clone()
        } else {
            self.env_http.clone()
        };
        let (h, p) = core::parse_proxy_host_port(&srv);
        let hp = format!("{h}:{p}");
        self.proxy_host_port = hp.clone();

        let (tx, rx) = mpsc::channel();
        self.probe_rx = Some(rx);
        thread::spawn(move || {
            let (alive, ms, _) = core::tcp_probe(&h, p, 400);
            let _ = tx.send((hp, alive, ms));
        });
    }

    fn trigger_diagnose(&mut self) {
        let target = self.diag_input.trim().to_string();
        if target.is_empty() {
            self.set_toast_warn("请先输入要检测的网址或域名");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.diag_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(core::diagnose_target(&target));
        });
    }

    fn trigger_conn_refresh(&mut self) {
        let (host, port) = core::parse_proxy_host_port(&self.proxy_host_port);
        let (tx, rx) = mpsc::channel();
        self.conn_rx = Some(rx);
        self.last_conn_refresh = Instant::now();
        thread::spawn(move || {
            let _ = tx.send(core::get_active_connections(&host, port));
        });
    }

    fn trigger_scan_apps(&mut self) {
        if self.scan_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        self.has_scanned_apps = true;
        thread::spawn(move || {
            let _ = tx.send(core::scan_local_apps());
        });
    }

    fn trigger_detect_proxies(&mut self) {
        if self.detect_proxy_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.detect_proxy_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(core::detect_local_proxies());
        });
    }

    fn sync_rules(&mut self) {
        match core::sync_rules_to_system(&self.cfg.rules) {
            Ok(_) => {
                self.refresh_system_state();
                self.backups = core::list_backups();
                self.set_toast_ok("分流规则已同步到系统代理与环境变量");
            }
            Err(e) => self.set_toast_err(format!("同步失败: {e}")),
        }
    }

    fn toggle_system_proxy(&mut self, enable: bool) {
        let _ = core::create_backup("before_sysproxy_save");
        let mut info = self.wininet.clone();
        info.proxy_enable = enable;
        if info.proxy_server.trim().is_empty() {
            info.proxy_server = self.proxy_host_port.clone();
        }
        match core::set_wininet_proxy(&info, false) {
            Ok(_) => {
                self.refresh_system_state();
                self.backups = core::list_backups();
                if enable {
                    self.set_toast_ok(format!("已开启系统代理 ({})", info.proxy_server));
                } else {
                    self.set_toast_ok("已关闭系统代理（当前全部直连）");
                }
            }
            Err(e) => self.set_toast_err(e),
        }
    }

    fn env_proxy_active(&self) -> bool {
        !self.env_http.trim().is_empty()
            || !self.env_https.trim().is_empty()
            || !self.env_all.trim().is_empty()
    }

    fn toggle_env_proxy(&mut self) {
        let currently_on = self.env_proxy_active();
        if currently_on {
            let _ = core::create_backup("before_clear_env");
            let mut map = HashMap::new();
            map.insert("HTTP_PROXY".to_string(), String::new());
            map.insert("HTTPS_PROXY".to_string(), String::new());
            map.insert("ALL_PROXY".to_string(), String::new());
            map.insert("NO_PROXY".to_string(), self.env_no.clone());
            match core::set_env_vars(&map) {
                Ok(_) => {
                    self.refresh_system_state();
                    self.backups = core::list_backups();
                    self.set_toast_ok("已关闭开发工具/终端环境变量代理");
                }
                Err(e) => self.set_toast_err(e),
            }
        } else {
            let _ = core::create_backup("before_env_save");
            let srv = if !self.sys_server.trim().is_empty() {
                self.sys_server.trim().to_string()
            } else {
                self.proxy_host_port.clone()
            };
            let url = if srv.contains("://") {
                srv
            } else {
                format!("http://{srv}")
            };
            let mut map = HashMap::new();
            map.insert("HTTP_PROXY".to_string(), url.clone());
            map.insert("HTTPS_PROXY".to_string(), url.clone());
            map.insert("ALL_PROXY".to_string(), url.clone());
            let no_proxy = if self.env_no.trim().is_empty() {
                "127.0.0.1,localhost,::1".to_string()
            } else {
                self.env_no.clone()
            };
            map.insert("NO_PROXY".to_string(), no_proxy);
            match core::set_env_vars(&map) {
                Ok(_) => {
                    self.refresh_system_state();
                    self.backups = core::list_backups();
                    self.set_toast_ok(format!("已开启开发工具环境变量代理 ({url})"));
                }
                Err(e) => self.set_toast_err(e),
            }
        }
    }

    fn apply_detected_proxy(&mut self, host: &str, port: u16) {
        let addr = format!("{host}:{port}");
        let _ = core::create_backup("before_sysproxy_save");
        let mut info = self.wininet.clone();
        info.proxy_server = addr.clone();
        info.proxy_enable = true;
        match core::set_wininet_proxy(&info, false) {
            Ok(_) => {
                self.refresh_system_state();
                self.backups = core::list_backups();
                self.set_toast_ok(format!("已切换到代理端口 {addr} 并开启系统代理"));
            }
            Err(e) => self.set_toast_err(e),
        }
    }

    fn poll_async(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.probe_rx {
            if let Ok((hp, alive, ms)) = rx.try_recv() {
                self.proxy_host_port = hp;
                self.proxy_port_alive = alive;
                self.proxy_port_ms = ms;
                self.probe_rx = None;
            }
        }
        if let Some(rx) = &self.diag_rx {
            if let Ok(res) = rx.try_recv() {
                self.diag_result = Some(res);
                self.diag_rx = None;
                self.set_toast_ok("网站路径诊断完成");
            }
        }
        if let Some(rx) = &self.conn_rx {
            if let Ok(list) = rx.try_recv() {
                self.conns = list;
                self.conn_rx = None;
                self.queue_missing_ptr_lookups();
                if self.cfg.auto_direct_cn_apps {
                    self.auto_register_mainland_apps();
                }
            }
        }
        if let Some(rx) = &self.ptr_rx {
            if let Ok(map) = rx.try_recv() {
                self.ptr_rx = None;
                for (ip, host) in map {
                    self.ptr_pending.remove(&ip);
                    self.ptr_cache.insert(ip, host);
                }
            }
        }
        if let Some(rx) = &self.scan_rx {
            if let Ok(list) = rx.try_recv() {
                let count = list.len();
                self.scanned_apps = list;
                self.scan_rx = None;
                if self.cfg.auto_direct_cn_apps && !self.conns.is_empty() {
                    self.auto_register_mainland_apps();
                }
                if self.tab == Tab::Apps {
                    self.set_toast_ok(format!("扫描完成，共发现 {count} 个本机应用"));
                }
            }
        }
        if let Some(rx) = &self.auto_geo_rx {
            if let Ok(geo) = rx.try_recv() {
                self.auto_geo_rx = None;
                let rule_pat = if geo.pattern.contains('*') {
                    geo.pattern.clone()
                } else {
                    geo.host.clone()
                };
                if !rule_pat.is_empty() {
                    let note = format_geo_note(&geo);
                    core::upsert_rule(
                        &mut self.cfg.rules,
                        rule_pat.clone(),
                        geo.recommended_mode.clone(),
                        note,
                    );
                    let _ = core::save_config(&self.cfg);
                    self.sync_rules();
                    let m_lbl = if geo.recommended_mode == "direct" {
                        "直连"
                    } else {
                        "走代理"
                    };
                    self.set_toast_ok(format!("智能分流完成：{rule_pat} → {m_lbl}"));
                    self.trigger_diagnose();
                } else {
                    self.set_toast_warn("未能识别该网址，请检查输入");
                }
            }
        }
        if let Some(rx) = &self.batch_geo_rx {
            if let Ok(results) = rx.try_recv() {
                self.batch_geo_rx = None;
                for geo in &results {
                    let note = format_geo_note(geo);
                    core::upsert_rule(
                        &mut self.cfg.rules,
                        geo.pattern.clone(),
                        geo.recommended_mode.clone(),
                        note,
                    );
                }
                let _ = core::save_config(&self.cfg);
                self.sync_rules();
                self.set_toast_ok(format!("已完成 {} 条规则的国内外归属识别与同步", results.len()));
            }
        }
        if let Some(rx) = &self.detect_proxy_rx {
            if let Ok(list) = rx.try_recv() {
                self.detect_proxy_rx = None;
                if list.is_empty() {
                    self.set_toast_warn("未检测到常见代理端口（请确认代理软件已启动）");
                } else {
                    self.set_toast_ok(format!("检测到 {} 个可用本机代理端口", list.len()));
                }
                self.detected_proxies = list;
            }
        }
        if let Some(rx) = &self.pick_exe_rx {
            if let Ok(opt) = rx.try_recv() {
                self.pick_exe_rx = None;
                if let Some(path) = opt {
                    if self.new_app_name.trim().is_empty() {
                        if let Some(stem) = std::path::Path::new(&path)
                            .file_stem()
                            .and_then(|s| s.to_str())
                        {
                            self.new_app_name = stem.to_string();
                        }
                    }
                    self.new_app_path = path;
                    self.show_add_app_form = true;
                }
            }
        }
        if let Some(rx) = &self.resolve_app_rx {
            if let Ok((proc_name, mode, force_restart, path_opt)) = rx.try_recv() {
                self.resolve_app_rx = None;
                if let Some(path) = path_opt {
                    self.apply_app_policy_from_activity(proc_name, path, mode, force_restart);
                } else {
                    self.set_toast_warn(format!(
                        "系统进程 {proc_name} 无法获取程序路径，请到「应用分流」手动添加"
                    ));
                }
            }
        }
        if let Some(rx) = &self.action_msg_rx {
            if let Ok(res) = rx.try_recv() {
                self.action_msg_rx = None;
                match res {
                    Ok(m) => {
                        self.set_toast_ok(m);
                        self.trigger_conn_refresh();
                    }
                    Err(e) => self.set_toast_err(e),
                }
            }
        }
        if let Some(rx) = &self.update_check_rx {
            if let Ok(res) = rx.try_recv() {
                self.update_check_rx = None;
                self.update_checking = false;
                let silent = self.update_silent;
                self.update_silent = false;
                match res {
                    Ok(info) => {
                        if core::is_newer_version(&info.version, core::APP_VERSION) {
                            let ver = info.version.clone();
                            self.remote_update = Some(info);
                            self.update_status_msg = Some(format!("发现新版本 v{ver}"));
                            if !silent {
                                self.set_toast_ok(format!("发现新版本 v{ver}，可立即升级"));
                            }
                        } else {
                            self.remote_update = None;
                            self.update_status_msg = Some(format!(
                                "当前已是最新版本 (v{})",
                                core::APP_VERSION
                            ));
                            if !silent {
                                self.set_toast_ok(format!(
                                    "当前已是最新版本 (v{})",
                                    core::APP_VERSION
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        if !silent {
                            self.update_status_msg = Some(e.clone());
                            self.set_toast_err(e);
                        }
                    }
                }
            }
        }
        if let Some(rx) = &self.update_apply_rx {
            if let Ok(res) = rx.try_recv() {
                self.update_apply_rx = None;
                self.update_downloading = false;
                match res {
                    Ok(msg) => {
                        self.set_toast_ok(msg);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        std::thread::spawn(|| {
                            std::thread::sleep(Duration::from_millis(350));
                            std::process::exit(0);
                        });
                    }
                    Err(e) => {
                        self.update_status_msg = Some(e.clone());
                        self.set_toast_err(e);
                    }
                }
            }
        }

        if self.auto_refresh
            && self.tab == Tab::Activity
            && self.conn_rx.is_none()
            && self.last_conn_refresh.elapsed() >= Duration::from_secs(3)
        {
            self.trigger_conn_refresh();
        }
        if self.cfg.dark_mode != self.applied_dark_mode || !self.theme_initialized {
            theme::apply_visuals(ctx, self.cfg.dark_mode);
            self.applied_dark_mode = self.cfg.dark_mode;
            self.theme_initialized = true;
        }
        if let Some(t) = &self.toast {
            if t.created_at.elapsed() > Duration::from_secs_f32(3.7) {
                self.toast = None;
            }
        }
    }

    fn upsert_app_entry(&mut self, name: String, path: String, mode: String) {
        if let Some(existing) = self
            .cfg
            .apps
            .iter_mut()
            .find(|a| a.path.eq_ignore_ascii_case(&path))
        {
            existing.mode = mode;
        } else {
            self.cfg.apps.push(core::AppEntry {
                name,
                path,
                mode,
                extra_args: "--no-proxy-server".to_string(),
            });
        }
        let _ = core::save_config(&self.cfg);
    }

    fn queue_missing_ptr_lookups(&mut self) {
        if self.ptr_rx.is_some() {
            return;
        }
        let mut to_query = Vec::new();
        let mut seen = HashSet::new();
        for c in &self.conns {
            if c.dest_region == "中国大陆" || c.dest_region == "海外/非大陆" {
                let ip = &c.dest_ip;
                if !self.ptr_cache.contains_key(ip)
                    && !self.ptr_pending.contains(ip)
                    && seen.insert(ip.clone())
                {
                    self.ptr_pending.insert(ip.clone());
                    to_query.push(ip.clone());
                    if to_query.len() >= 16 {
                        break;
                    }
                }
            }
        }
        if !to_query.is_empty() {
            let (tx, rx) = mpsc::channel();
            self.ptr_rx = Some(rx);
            thread::spawn(move || {
                let _ = tx.send(core::resolve_ptr_batch(to_query));
            });
        }
    }

    fn auto_register_mainland_apps(&mut self) {
        let mut stats: HashMap<String, (usize, usize)> = HashMap::new(); // (cn_cnt, overseas_cnt)
        for c in &self.conns {
            let e = stats.entry(c.process.clone()).or_insert((0, 0));
            match c.dest_region.as_str() {
                "中国大陆" | "内网/局域网" => e.0 += 1,
                "海外/非大陆" => e.1 += 1,
                _ => {}
            }
        }

        let mut added_any = false;
        for (proc_name, (cn_cnt, overseas_cnt)) in stats {
            if cn_cnt == 0 || overseas_cnt > 0 {
                continue;
            }
            if core::is_proxy_client_process(&proc_name)
                || core::is_windows_system_process(&proc_name)
            {
                continue;
            }
            let key = proc_name.to_lowercase();
            if self.auto_direct_applied.contains(&key) {
                continue;
            }
            let already_cfg = self.cfg.apps.iter().any(|a| {
                std::path::Path::new(&a.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.eq_ignore_ascii_case(&proc_name))
                    .unwrap_or(false)
            });
            if already_cfg {
                self.auto_direct_applied.insert(key);
                continue;
            }

            if let Some(sa) = self.scanned_apps.iter().find(|a| {
                let base = a.name.to_lowercase();
                let p_base = proc_name.trim_end_matches(".exe").to_lowercase();
                base == p_base || a.path.to_lowercase().ends_with(&format!("\\{key}"))
            }) {
                let display = proc_name.trim_end_matches(".exe").trim_end_matches(".EXE").to_string();
                self.cfg.apps.push(core::AppEntry {
                    name: display,
                    path: sa.path.clone(),
                    mode: "direct".to_string(),
                    extra_args: "--no-proxy-server".to_string(),
                });
                self.auto_direct_applied.insert(key);
                added_any = true;
            }
        }
        if added_any {
            let _ = core::save_config(&self.cfg);
        }
    }

    fn apply_app_policy_from_activity(
        &mut self,
        proc_name: String,
        path: String,
        mode: String,
        force_restart: bool,
    ) {
        let display_name = proc_name.trim_end_matches(".exe").trim_end_matches(".EXE").to_string();
        self.upsert_app_entry(display_name.clone(), path.clone(), mode.clone());

        if mode == "direct" {
            let companions = core::app_companion_domains(&proc_name);
            if !companions.is_empty() {
                for dom in companions {
                    core::upsert_rule(
                        &mut self.cfg.rules,
                        dom.to_string(),
                        "direct".to_string(),
                        "关联应用直连".to_string(),
                    );
                }
                let _ = core::save_config(&self.cfg);
                if core::sync_rules_to_system(&self.cfg.rules).is_ok() {
                    self.refresh_system_state();
                    self.backups = core::list_backups();
                }
            }
        }

        let m_txt = if mode == "proxy" { "走代理" } else { "直连" };
        if force_restart || self.cfg.auto_restart_app {
            if core::is_non_relaunchable_subprocess(&proc_name) {
                self.set_toast_ok(format!(
                    "已保存「{m_txt}」并同步直连例外（{proc_name} 为子进程/系统服务，重开主程序后生效）"
                ));
                return;
            }
            let extra_args = self
                .cfg
                .apps
                .iter()
                .find(|a| a.path.eq_ignore_ascii_case(&path))
                .map(|a| a.extra_args.clone())
                .unwrap_or_else(|| "--no-proxy-server".to_string());
            let srv = self.proxy_host_port.clone();
            let (tx, rx) = mpsc::channel();
            self.action_msg_rx = Some(rx);
            self.set_toast_ok(format!("正在以{m_txt}模式重启 {proc_name}..."));
            thread::spawn(move || {
                let res = core::launch_app_with_mode(&path, &mode, &extra_args, &srv, true);
                if res.is_ok() {
                    thread::sleep(Duration::from_millis(1500));
                }
                let _ = tx.send(res);
            });
        } else {
            self.set_toast_ok(format!(
                "已将 {display_name} 设为「{m_txt}」，点击「重启生效」立即切换"
            ));
        }
    }
}

impl eframe::App for NetRouteGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_async(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));

        let theme = self.theme();

        // Left Navigation Rail
        egui::SidePanel::left("nav_rail")
            .resizable(false)
            .exact_width(214.0)
            .frame(
                Frame::none()
                    .fill(theme.sidebar)
                    .stroke(Stroke::new(1.0_f32, theme.divider))
                    .inner_margin(Margin::symmetric(14.0, 18.0)),
            )
            .show(ctx, |ui| {
                self.ui_sidebar(ui, &theme);
            });

        // Main Content Canvas
        egui::CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(theme.canvas)
                    .inner_margin(Margin::symmetric(24.0, 20.0)),
            )
            .show(ctx, |ui| {
                self.ui_page_header(ui, &theme);
                ui.add_space(12.0);
                match self.tab {
                    Tab::Overview => {
                        egui::ScrollArea::vertical()
                            .id_salt("overview_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.ui_overview_page(ui, &theme));
                    }
                    Tab::Websites => self.ui_websites_page(ui, &theme),
                    Tab::Apps => self.ui_apps_page(ui, &theme),
                    Tab::Activity => self.ui_activity_page(ui, &theme),
                    Tab::Settings => {
                        egui::ScrollArea::vertical()
                            .id_salt("settings_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.ui_settings_page(ui, &theme));
                    }
                }
            });

        if self.show_help {
            self.ui_help_modal(ctx, &theme);
        }
        if self.show_about {
            self.ui_about_modal(ctx, &theme);
        }

        widgets::show_toast(ctx, &theme, &self.toast);
    }
}

impl NetRouteGuardApp {
    fn ui_sidebar(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        // Brand Header
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            icons::draw_squircle_badge(ui, Icon::ShieldCheck, theme.blue, 36.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(theme::bold_text("NetRouteGuard", 15.5, theme.text_primary));
                ui.label(theme::body_text(
                    format!("v{} · 智能网络分流管家", core::APP_VERSION),
                    11.5,
                    theme.text_muted,
                ));
            });
        });

        ui.add_space(20.0);

        let nav_items: [(Tab, Icon, &str, Option<usize>); 5] = [
            (Tab::Overview, Icon::ShieldCheck, "总览", None),
            (
                Tab::Websites,
                Icon::Globe,
                "网站分流",
                Some(self.cfg.rules.len()),
            ),
            (
                Tab::Apps,
                Icon::AppGrid,
                "应用分流",
                Some(self.cfg.apps.len()),
            ),
            (
                Tab::Activity,
                Icon::Activity,
                "实时连接",
                if self.conns.is_empty() {
                    None
                } else {
                    Some(self.conns.len())
                },
            ),
            (Tab::Settings, Icon::Sliders, "高级与备份", None),
        ];

        for (tab_id, icon, label, count) in nav_items {
            let active = self.tab == tab_id;
            let row_w = ui.available_width();
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 40.0), Sense::click());
            if resp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if resp.clicked() {
                self.tab = tab_id;
                if tab_id == Tab::Apps && !self.has_scanned_apps {
                    self.trigger_scan_apps();
                } else if tab_id == Tab::Activity {
                    self.trigger_conn_refresh();
                } else if tab_id == Tab::Settings {
                    self.backups = core::list_backups();
                }
            }

            if ui.is_rect_visible(rect) {
                let bg = if active {
                    theme.card
                } else if resp.hovered() {
                    theme.hover_bg
                } else {
                    Color32::TRANSPARENT
                };
                let border = if active {
                    Stroke::new(1.0_f32, theme.card_border)
                } else {
                    Stroke::NONE
                };
                ui.painter().rect(rect, Rounding::same(12.0), bg, border);

                let fg = if active {
                    theme.blue
                } else {
                    theme.text_secondary
                };
                let icon_rect =
                    Rect::from_center_size(Pos2::new(rect.left() + 22.0, rect.center().y), Vec2::splat(17.0));
                icons::draw_icon(ui.painter(), icon_rect, icon, fg);

                let text_col = if active {
                    theme.text_primary
                } else {
                    theme.text_secondary
                };
                let font = if active {
                    egui::FontId::new(13.5, theme::bold_family())
                } else {
                    egui::FontId::proportional(13.5)
                };
                let galley = ui
                    .painter()
                    .layout_no_wrap(label.to_string(), font, text_col);
                ui.painter().galley(
                    Pos2::new(rect.left() + 40.0, rect.center().y - galley.size().y * 0.5),
                    galley,
                    text_col,
                );

                if let Some(c) = count {
                    let badge_txt = c.to_string();
                    let b_fg = if active { theme.blue } else { theme.text_muted };
                    let b_bg = if active {
                        theme.tint(theme.blue)
                    } else {
                        theme.subtle_bg
                    };
                    let b_galley = ui.painter().layout_no_wrap(
                        badge_txt,
                        egui::FontId::new(11.0, theme::bold_family()),
                        b_fg,
                    );
                    let bw = b_galley.size().x + 12.0;
                    let b_rect = Rect::from_min_size(
                        Pos2::new(rect.right() - 10.0 - bw, rect.center().y - 10.0),
                        Vec2::new(bw, 20.0),
                    );
                    ui.painter().rect_filled(b_rect, Rounding::same(10.0), b_bg);
                    ui.painter().galley(
                        Pos2::new(b_rect.left() + 6.0, b_rect.center().y - b_galley.size().y * 0.5),
                        b_galley,
                        b_fg,
                    );
                }
            }
            ui.add_space(2.0);
        }

        // Bottom Status & Utility Actions (fixed top-down spacing to avoid bottom_up card stretch)
        let footer_h = 142.0;
        let spacer = (ui.available_height() - footer_h).max(16.0);
        ui.add_space(spacer);

        Frame::none()
            .fill(theme.card)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(14.0))
            .inner_margin(Margin::symmetric(12.0, 10.0))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    let (dot_col, status_txt) = if self.proxy_port_alive {
                        let ms = self.proxy_port_ms.unwrap_or(0.0);
                        let lat = if ms < 1.0 {
                            "<1ms".to_string()
                        } else {
                            format!("{ms:.1}ms")
                        };
                        (theme.green, format!("代理在线 · {lat}"))
                    } else {
                        (theme.red, "代理未连接".to_string())
                    };
                    ui.horizontal(|ui| {
                        let (dot_rect, _) =
                            ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(
                            dot_rect.center(),
                            4.0,
                            theme.readable(dot_col),
                        );
                        ui.label(theme::bold_text(status_txt, 12.0, theme.readable(dot_col)));
                    });
                    ui.label(theme::body_text(
                        format!("端口 {}", self.proxy_host_port),
                        11.5,
                        theme.text_muted,
                    ));
                });
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let theme_icon = if theme.dark { Icon::Sun } else { Icon::Moon };
            let theme_lbl = if theme.dark { "浅色" } else { "深色" };
            if widgets::hyper_pill_button(
                ui,
                theme,
                Some(theme_icon),
                theme_lbl,
                BtnStyle::Secondary,
                true,
            )
            .clicked()
            {
                self.cfg.dark_mode = !self.cfg.dark_mode;
                let _ = core::save_config(&self.cfg);
            }

            if widgets::hyper_pill_button(
                ui,
                theme,
                Some(Icon::Help),
                "指南",
                BtnStyle::Soft(theme.blue),
                true,
            )
            .clicked()
            {
                self.show_help = true;
            }
        });

        ui.add_space(6.0);
        let has_update = self.remote_update.is_some();
        if widgets::hyper_pill_button(
            ui,
            theme,
            Some(if has_update {
                Icon::Sparkles
            } else {
                Icon::ShieldCheck
            }),
            if has_update {
                "发现新版本 · 立即更新"
            } else {
                "关于与检查更新"
            },
            if has_update {
                BtnStyle::Soft(theme.green)
            } else {
                BtnStyle::Secondary
            },
            true,
        )
        .clicked()
        {
            self.show_about = true;
        }
    }

    fn ui_page_header(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let (title, subtitle) = match self.tab {
            Tab::Overview => (
                "网络分流总览",
                "一眼看清本机代理状态，点击磁贴即可切换开关或测速判断网站走法",
            ),
            Tab::Websites => (
                "网站分流规则",
                "指定哪些网站直接连接、哪些走代理，支持一键添加常用国内/内网规则包",
            ),
            Tab::Apps => (
                "应用分流管控",
                "让指定软件单独直连或走代理，互不干扰，也可生成专属桌面快捷方式",
            ),
            Tab::Activity => (
                "实时网络连接",
                "查看当前哪些软件正在联网、走的是直连还是代理，可随时一键调整策略",
            ),
            Tab::Settings => (
                "高级设置与备份",
                "自动探测本机代理端口、管理终端环境变量，以及恢复历史配置快照",
            ),
        };

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(theme::bold_text(title, 22.0, theme.text_primary));
                ui.label(theme::body_text(subtitle, 13.0, theme.text_secondary));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Refresh),
                    "刷新状态",
                    BtnStyle::Secondary,
                    true,
                )
                .clicked()
                {
                    self.refresh_system_state();
                    self.trigger_conn_refresh();
                    self.backups = core::list_backups();
                    self.set_toast_ok("已刷新全部网络与规则状态");
                }
            });
        });
    }

    // ==================== PAGE 1: OVERVIEW ====================
    fn ui_overview_page(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        // 1. Hero Status Banner Card
        widgets::hyper_card(ui, theme, |ui| {
            let (badge_icon, badge_col, hero_title, hero_desc) =
                if self.wininet.proxy_enable && self.proxy_port_alive {
                    (
                        Icon::ShieldCheck,
                        theme.green,
                        "智能分流守护中",
                        "国内与内网网站自动走直连，海外与开发网站通过本机代理加速访问",
                    )
                } else if self.wininet.proxy_enable && !self.proxy_port_alive {
                    (
                        Icon::Warning,
                        theme.orange,
                        "代理已开启，但代理软件似乎未运行",
                        "代理端口无响应，请打开代理软件或自动查找端口",
                    )
                } else {
                    (
                        Icon::Bolt,
                        theme.blue,
                        "当前处于纯直连模式",
                        "系统代理已关闭，所有网站与桌面软件均直接通过本地宽带访问",
                    )
                };

            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, badge_icon, badge_col, 48.0);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(theme::bold_text(hero_title, 17.0, theme.text_primary));
                    ui.label(theme::body_text(hero_desc, 13.0, theme.text_secondary));
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.wininet.proxy_enable && !self.proxy_port_alive {
                        if widgets::hyper_pill_button(
                            ui,
                            theme,
                            Some(Icon::Search),
                            "自动查找代理端口",
                            BtnStyle::Soft(theme.orange),
                            self.detect_proxy_rx.is_none(),
                        )
                        .clicked()
                        {
                            self.trigger_detect_proxies();
                            self.tab = Tab::Settings;
                        }
                    }
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Bolt),
                        "全部直连",
                        if !self.wininet.proxy_enable {
                            BtnStyle::Soft(theme.green)
                        } else {
                            BtnStyle::Secondary
                        },
                        true,
                    )
                    .clicked()
                    {
                        self.toggle_system_proxy(false);
                    }
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Sparkles),
                        "智能分流",
                        if self.wininet.proxy_enable {
                            BtnStyle::Primary
                        } else {
                            BtnStyle::Soft(theme.blue)
                        },
                        true,
                    )
                    .clicked()
                    {
                        self.toggle_system_proxy(true);
                    }
                });
            });
        });

        ui.add_space(14.0);

        // 2. Xiaomi HyperOS Control Center - 3 Big Interactive Tiles
        ui.columns(3, |cols| {
            let sys_sub = if self.wininet.proxy_enable {
                format!("已开启 · {}", self.proxy_host_port)
            } else {
                "已关闭 · 浏览器直接联网".to_string()
            };
            let sys_badge = if self.wininet.proxy_enable { "开启" } else { "关闭" };
            if widgets::hyper_control_tile(
                &mut cols[0],
                theme,
                "tile_sys_proxy",
                Icon::Wifi,
                theme.blue,
                self.wininet.proxy_enable,
                "系统代理",
                &sys_sub,
                sys_badge,
            )
            .clicked()
            {
                self.toggle_system_proxy(!self.wininet.proxy_enable);
            }

            let env_on = self.env_proxy_active();
            let env_sub = if env_on {
                "终端、Git 与脚本已配置代理".to_string()
            } else {
                "仅浏览器走代理，终端直连".to_string()
            };
            let env_badge = if env_on { "开启" } else { "关闭" };
            if widgets::hyper_control_tile(
                &mut cols[1],
                theme,
                "tile_env_proxy",
                Icon::Terminal,
                theme.indigo,
                env_on,
                "开发工具代理",
                &env_sub,
                env_badge,
            )
            .clicked()
            {
                self.toggle_env_proxy();
            }

            let sync_sub = format!(
                "已守护 {} 条网站 · {} 个软件",
                self.cfg.rules.len(),
                self.cfg.apps.len()
            );
            if widgets::hyper_control_tile(
                &mut cols[2],
                theme,
                "tile_sync_rules",
                Icon::Globe,
                theme.green,
                true,
                "分流规则同步",
                &sync_sub,
                "点击同步",
            )
            .clicked()
            {
                let _ = core::save_config(&self.cfg);
                self.sync_rules();
            }
        });

        ui.add_space(14.0);

        // 3. Quick Website Check Card
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, Icon::Search, theme.teal, 32.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(theme::bold_text(
                        "查一下这个网站走直连还是走代理？",
                        15.0,
                        theme.text_primary,
                    ));
                    ui.label(theme::body_text(
                        "无需依赖 Ping，通过 DNS 归属 + 离线大陆 IP 库 + HTTPS 端口握手识别国内外",
                        12.0,
                        theme.text_secondary,
                    ));
                });
            });

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let mut enter_pressed = false;
                Frame::none()
                    .fill(theme.subtle_bg)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(999.0))
                    .inner_margin(Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        let resp = ui.add(
                            TextEdit::singleline(&mut self.diag_input)
                                .frame(false)
                                .hint_text(
                                    RichText::new("输入网址或域名，如 github.com、bilibili.com")
                                        .color(theme.text_muted),
                                )
                                .desired_width(320.0),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            enter_pressed = true;
                        }
                    });
                if enter_pressed {
                    self.trigger_diagnose();
                }

                let diag_busy = self.diag_rx.is_some();
                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Search),
                    if diag_busy { "正在测速..." } else { "测一下" },
                    BtnStyle::Primary,
                    !diag_busy,
                )
                .clicked()
                {
                    self.trigger_diagnose();
                }

                let auto_busy = self.auto_geo_rx.is_some();
                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Sparkles),
                    if auto_busy {
                        "智能判断中..."
                    } else {
                        "智能判断并自动分流"
                    },
                    BtnStyle::Soft(theme.teal),
                    !auto_busy,
                )
                .clicked()
                {
                    let target = self.diag_input.trim().to_string();
                    if target.is_empty() {
                        self.set_toast_warn("请先输入网址或域名");
                    } else {
                        let (tx, rx) = mpsc::channel();
                        self.auto_geo_rx = Some(rx);
                        thread::spawn(move || {
                            let _ = tx.send(core::auto_check_ip_region(&target));
                        });
                    }
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::body_text("试试看:", 12.0, theme.text_muted));
                for sample in ["bilibili.com", "github.com", "192.168.1.1", "openai.com"] {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        None,
                        sample,
                        BtnStyle::Secondary,
                        true,
                    )
                    .clicked()
                    {
                        self.diag_input = sample.to_string();
                        self.trigger_diagnose();
                    }
                }
            });

            if let Some(res) = self.diag_result.clone() {
                ui.add_space(12.0);
                widgets::draw_route_diagram(ui, theme, &res);
                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);

                    let tcping_txt = match (res.tcp_ok, res.tcp_ms) {
                        (true, Some(ms)) => {
                            let proto = if res.tcp_port == 80 { "HTTP 80" } else { "HTTPS" };
                            format!("{proto} 直连 {ms:.1}ms")
                        }
                        (true, None) => format!("端口 {} 连通", res.tcp_port),
                        _ => "直连端口不可达（可能需走代理）".to_string(),
                    };
                    let t_col = if res.tcp_ok { theme.green } else { theme.orange };
                    widgets::hyper_badge(ui, &tcping_txt, theme.readable(t_col), theme.tint(t_col));

                    let basis_lbl = format!("依据: {}", res.detect_basis);
                    let b_col = if res.recommended_mode == "direct" {
                        theme.green
                    } else {
                        theme.blue
                    };
                    widgets::hyper_badge(ui, &basis_lbl, theme.readable(b_col), theme.tint(b_col));

                    let browser_lbl = format!("浏览器: {}", res.wininet_path);
                    widgets::hyper_badge(
                        ui,
                        &browser_lbl,
                        theme.text_secondary,
                        theme.subtle_bg,
                    );

                    let term_lbl = format!("开发终端: {}", res.env_path);
                    widgets::hyper_badge(ui, &term_lbl, theme.text_secondary, theme.subtle_bg);
                });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let rec_txt = if res.recommended_mode == "direct" {
                        "系统建议：该网站属于国内或内网，推荐「设为直连」"
                    } else {
                        "系统建议：该网站属于海外节点，推荐「设为走代理」"
                    };
                    ui.label(theme::bold_text(
                        rec_txt,
                        12.5,
                        if res.recommended_mode == "direct" {
                            theme.readable(theme.green)
                        } else {
                            theme.blue
                        },
                    ));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::hyper_pill_button(
                            ui,
                            theme,
                            Some(Icon::Paperplane),
                            "设为走代理",
                            BtnStyle::Soft(theme.blue),
                            true,
                        )
                        .clicked()
                        {
                            core::upsert_rule(
                                &mut self.cfg.rules,
                                res.host.clone(),
                                "proxy".to_string(),
                                "快速设置".to_string(),
                            );
                            let _ = core::save_config(&self.cfg);
                            self.sync_rules();
                            self.trigger_diagnose();
                        }
                        if widgets::hyper_pill_button(
                            ui,
                            theme,
                            Some(Icon::Bolt),
                            "设为直连",
                            BtnStyle::Soft(theme.green),
                            true,
                        )
                        .clicked()
                        {
                            core::upsert_rule(
                                &mut self.cfg.rules,
                                res.host.clone(),
                                "direct".to_string(),
                                "快速设置".to_string(),
                            );
                            let _ = core::save_config(&self.cfg);
                            self.sync_rules();
                            self.trigger_diagnose();
                        }
                    });
                });
            }
        });
    }

    // ==================== PAGE 2: WEBSITES ====================
    fn ui_websites_page(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        // Card 1: Add Rule & Quick Presets
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::bold_text("添加网站规则或导入常用规则包", 15.0, theme.text_primary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let busy = self.batch_geo_rx.is_some();
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Sparkles),
                        if busy {
                            "正在识别归属..."
                        } else {
                            "一键识别归属并分流"
                        },
                        BtnStyle::Soft(theme.teal),
                        !busy && !self.cfg.rules.is_empty(),
                    )
                    .clicked()
                    {
                        let targets: Vec<String> =
                            self.cfg.rules.iter().map(|r| r.pattern.clone()).collect();
                        let (tx, rx) = mpsc::channel();
                        self.batch_geo_rx = Some(rx);
                        thread::spawn(move || {
                            let res = core::auto_check_batch(targets);
                            let _ = tx.send(res);
                        });
                    }

                    if widgets::hyper_toggle(ui, &mut self.cfg.auto_sync_rules, theme.green)
                        .changed()
                    {
                        let _ = core::save_config(&self.cfg);
                    }
                    ui.label(theme::body_text("改动自动同步", 12.5, theme.text_secondary));
                });
            });
            ui.add_space(8.0);

            let mut add_submitted = false;
            ui.horizontal_wrapped(|ui| {
                Frame::none()
                    .fill(theme.subtle_bg)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(12.0, 7.0))
                    .show(ui, |ui| {
                        let r = ui.add(
                            TextEdit::singleline(&mut self.new_rule_pattern)
                                .frame(false)
                                .hint_text(
                                    RichText::new("域名或通配符，如 *.baidu.com")
                                        .color(theme.text_muted),
                                )
                                .desired_width(220.0),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            add_submitted = true;
                        }
                    });

                widgets::hyper_segmented(
                    ui,
                    theme,
                    &mut self.new_rule_mode,
                    &[(ModeChoice::Direct, "直连"), (ModeChoice::Proxy, "走代理")],
                );

                Frame::none()
                    .fill(theme.subtle_bg)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(12.0, 7.0))
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.new_rule_note)
                                .frame(false)
                                .hint_text(RichText::new("备注 (可选)").color(theme.text_muted))
                                .desired_width(140.0),
                        );
                    });

                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Plus),
                    "添加规则",
                    BtnStyle::Primary,
                    true,
                )
                .clicked()
                {
                    add_submitted = true;
                }
            });

            if add_submitted {
                let raw = self.new_rule_pattern.trim().to_string();
                if raw.is_empty() {
                    self.set_toast_warn("请输入域名或通配符");
                } else {
                    let pat = if raw.contains("://") {
                        core::extract_host_port(&raw).0
                    } else {
                        raw
                    };
                    core::upsert_rule(
                        &mut self.cfg.rules,
                        pat.clone(),
                        self.new_rule_mode.as_str().to_string(),
                        self.new_rule_note.clone(),
                    );
                    let _ = core::save_config(&self.cfg);
                    self.new_rule_pattern.clear();
                    self.new_rule_note.clear();
                    if self.cfg.auto_sync_rules {
                        self.sync_rules();
                    } else {
                        self.set_toast_ok(format!("已添加规则：{pat}"));
                    }
                }
            }

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::body_text("常用规则包:", 12.5, theme.text_secondary));
                for (kind, label, col) in [
                    ("lan", "+ 内网/NAS直连", theme.green),
                    ("cn", "+ 常用国内直连", theme.green),
                    ("global", "+ 常见海外代理", theme.blue),
                ] {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        None,
                        label,
                        BtnStyle::Soft(col),
                        true,
                    )
                    .clicked()
                    {
                        let items = core::preset_rules(kind);
                        let n = items.len();
                        for item in items {
                            core::upsert_rule(
                                &mut self.cfg.rules,
                                item.pattern,
                                item.mode,
                                item.note,
                            );
                        }
                        let _ = core::save_config(&self.cfg);
                        if self.cfg.auto_sync_rules {
                            self.sync_rules();
                        } else {
                            self.set_toast_ok(format!("已导入 {n} 条规则"));
                        }
                    }
                }
            });
        });

        ui.add_space(14.0);

        // Card 2: Rules List
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                widgets::hyper_segmented(
                    ui,
                    theme,
                    &mut self.rule_filter,
                    &[
                        (RuleFilter::All, "全部"),
                        (RuleFilter::DirectOnly, "直连"),
                        (RuleFilter::ProxyOnly, "走代理"),
                    ],
                );
                widgets::hyper_search_box(
                    ui,
                    theme,
                    &mut self.rule_keyword,
                    "搜索域名或备注...",
                    180.0,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Refresh),
                        "立即同步到系统",
                        BtnStyle::Soft(theme.blue),
                        true,
                    )
                    .clicked()
                    {
                        let _ = core::save_config(&self.cfg);
                        self.sync_rules();
                    }
                });
            });

            ui.add_space(10.0);
            let kw = self.rule_keyword.trim().to_lowercase();
            let mut mode_change: Option<(usize, ModeChoice)> = None;
            let mut delete_idx: Option<usize> = None;
            let mut shown = 0usize;
            let list_h = (ui.available_height() - 16.0).max(240.0);

            egui::ScrollArea::vertical()
                .id_salt("rules_list_scroll")
                .max_height(list_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(2.0);
                    for (idx, r) in self.cfg.rules.iter().enumerate() {
                        match self.rule_filter {
                            RuleFilter::DirectOnly if r.mode != "direct" => continue,
                            RuleFilter::ProxyOnly if r.mode != "proxy" => continue,
                            _ => {}
                        }
                        if !kw.is_empty()
                            && !r.pattern.to_lowercase().contains(&kw)
                            && !r.note.to_lowercase().contains(&kw)
                        {
                            continue;
                        }
                        shown += 1;

                        let is_direct = r.mode == "direct";
                        let (ic, col) = if is_direct {
                            (Icon::Bolt, theme.green)
                        } else {
                            (Icon::Paperplane, theme.blue)
                        };

                        Frame::none()
                            .fill(theme.subtle_bg)
                            .rounding(Rounding::same(14.0))
                            .inner_margin(Margin::symmetric(14.0, 10.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    icons::draw_squircle_badge(ui, ic, col, 32.0);
                                    ui.add_space(2.0);
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 1.0;
                                        ui.label(theme::bold_text(
                                            &r.pattern,
                                            13.5,
                                            theme.text_primary,
                                        ));
                                        let sub = if r.note.trim().is_empty() {
                                            if is_direct {
                                                "直接通过本地宽带连接"
                                            } else {
                                                "通过代理通道访问"
                                            }
                                            .to_string()
                                        } else {
                                            r.note.clone()
                                        };
                                        ui.label(theme::body_text(sub, 11.5, theme.text_muted));
                                    });

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let (del_rect, del_resp) = ui.allocate_exact_size(
                                            Vec2::splat(30.0),
                                            Sense::click(),
                                        );
                                        if del_resp.hovered() {
                                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                            ui.painter().rect_filled(
                                                del_rect,
                                                Rounding::same(10.0),
                                                theme.tint(theme.red),
                                            );
                                        }
                                        let icon_r =
                                            Rect::from_center_size(del_rect.center(), Vec2::splat(15.0));
                                        icons::draw_icon(ui.painter(), icon_r, Icon::Trash, theme.red);
                                        if del_resp.clicked() {
                                            delete_idx = Some(idx);
                                        }

                                        let mut mc = ModeChoice::from_str(&r.mode);
                                        if widgets::hyper_segmented(
                                            ui,
                                            theme,
                                            &mut mc,
                                            &[
                                                (ModeChoice::Direct, "直连"),
                                                (ModeChoice::Proxy, "代理"),
                                            ],
                                        ) {
                                            mode_change = Some((idx, mc));
                                        }
                                    });
                                });
                            });
                        ui.add_space(6.0);
                    }

                    if shown == 0 {
                        ui.add_space(24.0);
                        ui.vertical_centered(|ui| {
                            icons::paint_icon(ui, Icon::Globe, 34.0, theme.text_muted);
                            ui.add_space(6.0);
                            ui.label(theme::bold_text(
                                "暂无匹配的网站分流规则",
                                14.0,
                                theme.text_secondary,
                            ));
                            ui.label(theme::body_text(
                                "可在上方输入域名添加，或点击「常用规则包」一键导入",
                                12.0,
                                theme.text_muted,
                            ));
                        });
                        ui.add_space(24.0);
                    }
                });

            if let Some((i, mc)) = mode_change {
                self.cfg.rules[i].mode = mc.as_str().to_string();
                let _ = core::save_config(&self.cfg);
                if self.cfg.auto_sync_rules {
                    self.sync_rules();
                } else {
                    self.set_toast_ok("规则策略已切换（点击「立即同步到系统」生效）");
                }
            }
            if let Some(i) = delete_idx {
                let pat = self.cfg.rules[i].pattern.clone();
                self.cfg.rules.remove(i);
                let _ = core::save_config(&self.cfg);
                if self.cfg.auto_sync_rules {
                    self.sync_rules();
                } else {
                    self.set_toast_ok(format!("已删除规则：{pat}"));
                }
            }
        });
    }

    // ==================== PAGE 3: APPS ====================
    fn ui_apps_page(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let running_paths: HashSet<String> = self
            .scanned_apps
            .iter()
            .filter(|a| a.running)
            .map(|a| a.path.to_lowercase())
            .collect();

        // Card 1: Configured Apps
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::bold_text(
                    format!("已单独管控的应用 ({})", self.cfg.apps.len()),
                    15.0,
                    theme.text_primary,
                ));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let lbl = if self.show_add_app_form {
                        "收起添加面板"
                    } else {
                        "手动添加软件"
                    };
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(if self.show_add_app_form {
                            Icon::Close
                        } else {
                            Icon::Plus
                        }),
                        lbl,
                        BtnStyle::Soft(theme.blue),
                        true,
                    )
                    .clicked()
                    {
                        self.show_add_app_form = !self.show_add_app_form;
                    }
                });
            });

            if self.show_add_app_form {
                ui.add_space(10.0);
                Frame::none()
                    .fill(theme.subtle_bg)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(14.0))
                    .inner_margin(Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if widgets::hyper_pill_button(
                                ui,
                                theme,
                                Some(Icon::Folder),
                                "选择程序 (.exe)",
                                BtnStyle::Secondary,
                                self.pick_exe_rx.is_none(),
                            )
                            .clicked()
                            {
                                let (tx, rx) = mpsc::channel();
                                self.pick_exe_rx = Some(rx);
                                thread::spawn(move || {
                                    let _ = tx.send(core::pick_exe_file());
                                });
                            }
                            Frame::none()
                                .fill(theme.card)
                                .stroke(Stroke::new(1.0_f32, theme.card_border))
                                .rounding(Rounding::same(10.0))
                                .inner_margin(Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.add(
                                        TextEdit::singleline(&mut self.new_app_name)
                                            .frame(false)
                                            .hint_text("软件名称")
                                            .desired_width(110.0),
                                    );
                                });
                            Frame::none()
                                .fill(theme.card)
                                .stroke(Stroke::new(1.0_f32, theme.card_border))
                                .rounding(Rounding::same(10.0))
                                .inner_margin(Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.add(
                                        TextEdit::singleline(&mut self.new_app_path)
                                            .frame(false)
                                            .hint_text("程序路径 (.exe)")
                                            .desired_width(240.0),
                                    );
                                });
                            widgets::hyper_segmented(
                                ui,
                                theme,
                                &mut self.new_app_mode,
                                &[(ModeChoice::Direct, "直连"), (ModeChoice::Proxy, "代理")],
                            );
                            if widgets::hyper_pill_button(
                                ui,
                                theme,
                                Some(Icon::CheckCircle),
                                "确认添加",
                                BtnStyle::Primary,
                                true,
                            )
                            .clicked()
                            {
                                let path = self.new_app_path.trim().to_string();
                                if path.is_empty() {
                                    self.set_toast_warn("请先选择或填写程序 (.exe) 路径");
                                } else {
                                    let name = if self.new_app_name.trim().is_empty() {
                                        std::path::Path::new(&path)
                                            .file_stem()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or("CustomApp")
                                            .to_string()
                                    } else {
                                        self.new_app_name.trim().to_string()
                                    };
                                    self.cfg.apps.push(core::AppEntry {
                                        name: name.clone(),
                                        path,
                                        mode: self.new_app_mode.as_str().to_string(),
                                        extra_args: self.new_app_args.trim().to_string(),
                                    });
                                    let _ = core::save_config(&self.cfg);
                                    self.new_app_name.clear();
                                    self.new_app_path.clear();
                                    self.show_add_app_form = false;
                                    self.set_toast_ok(format!("已添加应用管控：{name}"));
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.show_advanced_args, "自定义直连附加启动参数");
                            if self.show_advanced_args {
                                ui.add(
                                    TextEdit::singleline(&mut self.new_app_args)
                                        .desired_width(220.0),
                                );
                            }
                        });
                    });
            }

            ui.add_space(10.0);
            let mut mode_idx: Option<(usize, ModeChoice)> = None;
            let mut launch_idx: Option<usize> = None;
            let mut shortcut_idx: Option<usize> = None;
            let mut del_idx: Option<usize> = None;

            if self.cfg.apps.is_empty() {
                Frame::none()
                    .fill(theme.subtle_bg)
                    .rounding(Rounding::same(14.0))
                    .inner_margin(Margin::symmetric(16.0, 18.0))
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(theme::bold_text(
                                "尚未添加单独管控的软件",
                                13.5,
                                theme.text_secondary,
                            ));
                            ui.label(theme::body_text(
                                "在下方「本机应用列表」中找到常用软件，点击「设为直连」或「设为代理」即可",
                                12.0,
                                theme.text_muted,
                            ));
                        });
                    });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("configured_apps_scroll")
                    .max_height(190.0)
                    .show(ui, |ui| {
                        ui.add_space(2.0);
                        for (idx, app) in self.cfg.apps.iter().enumerate() {
                            let is_proxy = app.mode == "proxy";
                            let is_running = running_paths.contains(&app.path.to_lowercase());
                            let (ic, col) = if is_proxy {
                                (Icon::Paperplane, theme.blue)
                            } else {
                                (Icon::Bolt, theme.green)
                            };

                            Frame::none()
                                .fill(theme.subtle_bg)
                                .rounding(Rounding::same(14.0))
                                .inner_margin(Margin::symmetric(14.0, 10.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        icons::draw_squircle_badge(ui, ic, col, 34.0);
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            ui.horizontal(|ui| {
                                                ui.label(theme::bold_text(
                                                    &app.name,
                                                    13.5,
                                                    theme.text_primary,
                                                ));
                                                if is_running {
                                                    widgets::hyper_badge(
                                                        ui,
                                                        "运行中",
                                                        theme.readable(theme.green),
                                                        theme.tint(theme.green),
                                                    );
                                                }
                                            });
                                            let short_path = truncate_middle(&app.path, 52);
                                            ui.label(theme::body_text(
                                                short_path,
                                                11.5,
                                                theme.text_muted,
                                            ))
                                            .on_hover_text(&app.path);
                                        });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let (del_rect, del_resp) = ui.allocate_exact_size(
                                                    Vec2::splat(30.0),
                                                    Sense::click(),
                                                );
                                                if del_resp.hovered() {
                                                    ui.ctx()
                                                        .set_cursor_icon(CursorIcon::PointingHand);
                                                    ui.painter().rect_filled(
                                                        del_rect,
                                                        Rounding::same(10.0),
                                                        theme.tint(theme.red),
                                                    );
                                                }
                                                icons::draw_icon(
                                                    ui.painter(),
                                                    Rect::from_center_size(
                                                        del_rect.center(),
                                                        Vec2::splat(15.0),
                                                    ),
                                                    Icon::Trash,
                                                    theme.red,
                                                );
                                                if del_resp.clicked() {
                                                    del_idx = Some(idx);
                                                }

                                                if widgets::hyper_pill_button(
                                                    ui,
                                                    theme,
                                                    Some(Icon::Shortcut),
                                                    "桌面快捷方式",
                                                    BtnStyle::Secondary,
                                                    self.action_msg_rx.is_none(),
                                                )
                                                .clicked()
                                                {
                                                    shortcut_idx = Some(idx);
                                                }

                                                if widgets::hyper_pill_button(
                                                    ui,
                                                    theme,
                                                    Some(Icon::Restart),
                                                    "按策略重启",
                                                    BtnStyle::Soft(theme.indigo),
                                                    self.action_msg_rx.is_none(),
                                                )
                                                .clicked()
                                                {
                                                    launch_idx = Some(idx);
                                                }

                                                let mut mc = ModeChoice::from_str(&app.mode);
                                                if widgets::hyper_segmented(
                                                    ui,
                                                    theme,
                                                    &mut mc,
                                                    &[
                                                        (ModeChoice::Direct, "直连"),
                                                        (ModeChoice::Proxy, "代理"),
                                                    ],
                                                ) {
                                                    mode_idx = Some((idx, mc));
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(6.0);
                        }
                    });
            }

            if let Some((i, mc)) = mode_idx {
                self.cfg.apps[i].mode = mc.as_str().to_string();
                let _ = core::save_config(&self.cfg);
                let name = self.cfg.apps[i].name.clone();
                let txt = if mc == ModeChoice::Proxy { "走代理" } else { "直连" };
                self.set_toast_ok(format!("已将 {name} 切换为「{txt}」，点击「按策略重启」立即生效"));
            }
            if let Some(i) = launch_idx {
                let a = self.cfg.apps[i].clone();
                let srv = self.proxy_host_port.clone();
                let (tx, rx) = mpsc::channel();
                self.action_msg_rx = Some(rx);
                self.set_toast_ok(format!("正在按策略重启 {}...", a.name));
                thread::spawn(move || {
                    let res = core::launch_app_with_mode(
                        &a.path,
                        &a.mode,
                        &a.extra_args,
                        &srv,
                        true,
                    );
                    let _ = tx.send(res);
                });
            }
            if let Some(i) = shortcut_idx {
                let a = self.cfg.apps[i].clone();
                let srv = self.proxy_host_port.clone();
                let (tx, rx) = mpsc::channel();
                self.action_msg_rx = Some(rx);
                thread::spawn(move || {
                    let res = core::create_mode_shortcut(
                        &a.name,
                        &a.path,
                        &a.mode,
                        &a.extra_args,
                        &srv,
                    )
                    .map(|p| format!("已生成桌面快捷方式：{}", p.display()));
                    let _ = tx.send(res);
                });
            }
            if let Some(i) = del_idx {
                let name = self.cfg.apps[i].name.clone();
                self.cfg.apps.remove(i);
                let _ = core::save_config(&self.cfg);
                self.set_toast_ok(format!("已移除 {name}"));
            }
        });

        ui.add_space(14.0);

        // Card 2: Discovered Local Apps
        widgets::hyper_card(ui, theme, |ui| {
            let scanning = self.scan_rx.is_some();
            ui.horizontal(|ui| {
                ui.label(theme::bold_text(
                    format!("本机应用列表 ({})", self.scanned_apps.len()),
                    15.0,
                    theme.text_primary,
                ));
                widgets::hyper_search_box(
                    ui,
                    theme,
                    &mut self.scan_keyword,
                    "搜索软件名称或路径...",
                    180.0,
                );
                if widgets::hyper_toggle(ui, &mut self.scan_running_only, theme.green).changed() {}
                ui.label(theme::body_text("仅看运行中", 12.5, theme.text_secondary));

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Refresh),
                        if scanning { "正在扫描..." } else { "重新扫描" },
                        BtnStyle::Soft(theme.blue),
                        !scanning,
                    )
                    .clicked()
                    {
                        self.trigger_scan_apps();
                    }
                });
            });

            ui.add_space(10.0);
            let kw = self.scan_keyword.trim().to_lowercase();
            let configured_map: HashMap<String, String> = self
                .cfg
                .apps
                .iter()
                .map(|a| (a.path.to_lowercase(), a.mode.clone()))
                .collect();

            // Cross-reference live connections per process (lowercase stem/exe -> (cn, lan, overseas, proxy))
            let mut live_dest_map: HashMap<String, (usize, usize, usize, usize)> = HashMap::new();
            for c in &self.conns {
                let key = c.process.to_lowercase();
                let entry = live_dest_map.entry(key).or_insert((0, 0, 0, 0));
                match c.dest_region.as_str() {
                    "中国大陆" => entry.0 += 1,
                    "内网/局域网" => entry.1 += 1,
                    "海外/非大陆" => entry.2 += 1,
                    "经本机代理" => entry.3 += 1,
                    _ => {}
                }
            }

            let mut set_app_mode: Option<(usize, String)> = None;
            let list_h = (ui.available_height() - 16.0).max(240.0);

            if scanning && self.scanned_apps.is_empty() {
                ui.add_space(20.0);
                ui.vertical_centered(|ui| {
                    ui.label(theme::bold_text(
                        "正在扫描运行中程序与已安装软件...",
                        13.5,
                        theme.text_secondary,
                    ));
                });
                ui.add_space(20.0);
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("scanned_apps_scroll")
                    .max_height(list_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(2.0);
                        for (idx, sa) in self.scanned_apps.iter().enumerate() {
                            if self.scan_running_only && !sa.running {
                                continue;
                            }
                            if !kw.is_empty()
                                && !sa.name.to_lowercase().contains(&kw)
                                && !sa.path.to_lowercase().contains(&kw)
                            {
                                continue;
                            }

                            let exe_name = std::path::Path::new(&sa.path)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&sa.name);
                            let is_proxy_client = core::is_proxy_client_process(exe_name)
                                || core::is_proxy_client_process(&sa.name);
                            let existing_mode = configured_map.get(&sa.path.to_lowercase());
                            let live_stats = live_dest_map
                                .get(&exe_name.to_lowercase())
                                .copied()
                                .unwrap_or((0, 0, 0, 0));
                            let live_total =
                                live_stats.0 + live_stats.1 + live_stats.2 + live_stats.3;

                            Frame::none()
                                .fill(theme.subtle_bg)
                                .rounding(Rounding::same(12.0))
                                .inner_margin(Margin::symmetric(12.0, 8.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            ui.horizontal(|ui| {
                                                ui.label(theme::bold_text(
                                                    &sa.name,
                                                    13.0,
                                                    theme.text_primary,
                                                ));
                                                if sa.running {
                                                    widgets::hyper_badge(
                                                        ui,
                                                        "运行中",
                                                        theme.readable(theme.green),
                                                        theme.tint(theme.green),
                                                    );
                                                } else {
                                                    widgets::hyper_badge(
                                                        ui,
                                                        &sa.source,
                                                        theme.text_muted,
                                                        theme.card,
                                                    );
                                                }
                                                if is_proxy_client {
                                                    widgets::hyper_badge(
                                                        ui,
                                                        "代理软件本身 (勿改)",
                                                        theme.text_secondary,
                                                        theme.card,
                                                    );
                                                } else if live_total > 0 {
                                                    let rec = core::recommend_app_route(
                                                        exe_name,
                                                        live_stats.0,
                                                        live_stats.1,
                                                        live_stats.2,
                                                        live_stats.3,
                                                    );
                                                    let rec_col = match rec.mode {
                                                        Some("direct") => theme.green,
                                                        Some("proxy") => theme.blue,
                                                        _ => theme.text_muted,
                                                    };
                                                    let dest_tag = if live_stats.2 > 0
                                                        && live_stats.2 >= live_stats.0
                                                    {
                                                        format!("海外流量 · {}", rec.short_label)
                                                    } else if live_stats.0 > 0 || live_stats.1 > 0 {
                                                        format!("大陆/内网流量 · {}", rec.short_label)
                                                    } else {
                                                        rec.short_label
                                                    };
                                                    widgets::hyper_badge(
                                                        ui,
                                                        &dest_tag,
                                                        theme.readable(rec_col),
                                                        theme.tint(rec_col),
                                                    );
                                                }
                                                if let Some(m) = existing_mode {
                                                    let (lbl, c) = if m == "proxy" {
                                                        ("已配置: 走代理", theme.blue)
                                                    } else {
                                                        ("已配置: 直连", theme.green)
                                                    };
                                                    widgets::hyper_badge(
                                                        ui,
                                                        lbl,
                                                        theme.readable(c),
                                                        theme.tint(c),
                                                    );
                                                }
                                            });
                                            ui.label(theme::body_text(
                                                truncate_middle(&sa.path, 68),
                                                11.5,
                                                theme.text_muted,
                                            ))
                                            .on_hover_text(&sa.path);
                                        });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if is_proxy_client {
                                                    widgets::hyper_badge(
                                                        ui,
                                                        "代理内核 · 无需管控",
                                                        theme.text_muted,
                                                        theme.card,
                                                    );
                                                } else {
                                                    if widgets::hyper_pill_button(
                                                        ui,
                                                        theme,
                                                        Some(Icon::Paperplane),
                                                        "设为代理",
                                                        BtnStyle::Soft(theme.blue),
                                                        true,
                                                    )
                                                    .clicked()
                                                    {
                                                        set_app_mode =
                                                            Some((idx, "proxy".to_string()));
                                                    }
                                                    if widgets::hyper_pill_button(
                                                        ui,
                                                        theme,
                                                        Some(Icon::Bolt),
                                                        "设为直连",
                                                        BtnStyle::Soft(theme.green),
                                                        true,
                                                    )
                                                    .clicked()
                                                    {
                                                        set_app_mode =
                                                            Some((idx, "direct".to_string()));
                                                    }
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(5.0);
                        }
                    });
            }

            if let Some((idx, mode)) = set_app_mode {
                let sa = self.scanned_apps[idx].clone();
                self.upsert_app_entry(sa.name.clone(), sa.path, mode.clone());
                let m_txt = if mode == "proxy" { "走代理" } else { "直连" };
                self.set_toast_ok(format!("已将 {} 设为「{}」", sa.name, m_txt));
            }
        });
    }

    // ==================== PAGE 4: ACTIVITY ====================
    fn ui_activity_page(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let total = self.conns.len();
        let cn_total = self
            .conns
            .iter()
            .filter(|c| c.dest_region == "中国大陆" || c.dest_region == "内网/局域网")
            .count();
        let overseas_total = self
            .conns
            .iter()
            .filter(|c| c.dest_region == "海外/非大陆")
            .count();
        let proxy_cnt = self.conns.iter().filter(|c| c.route == "走代理").count();

        // Top Stat Cards (4 equal columns)
        ui.columns(4, |cols| {
            stat_pill_card(
                &mut cols[0],
                theme,
                "活跃连接总数",
                &total.to_string(),
                theme.text_primary,
                Icon::Activity,
            );
            stat_pill_card(
                &mut cols[1],
                theme,
                "大陆/内网目的地",
                &cn_total.to_string(),
                theme.readable(theme.green),
                Icon::Bolt,
            );
            stat_pill_card(
                &mut cols[2],
                theme,
                "海外目的地",
                &overseas_total.to_string(),
                theme.readable(theme.orange),
                Icon::Globe,
            );
            stat_pill_card(
                &mut cols[3],
                theme,
                "经代理转发",
                &proxy_cnt.to_string(),
                theme.blue,
                Icon::Paperplane,
            );
        });

        ui.add_space(12.0);

        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                widgets::hyper_segmented(
                    ui,
                    theme,
                    &mut self.activity_view,
                    &[
                        (ActivityView::Grouped, "按软件汇总 (易懂)"),
                        (ActivityView::Detail, "连接明细 (详细)"),
                    ],
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Refresh),
                        "刷新",
                        BtnStyle::Secondary,
                        self.conn_rx.is_none(),
                    )
                    .clicked()
                    {
                        self.trigger_conn_refresh();
                    }
                    widgets::hyper_toggle(ui, &mut self.auto_refresh, theme.green);
                    ui.label(theme::body_text("3秒自动刷新", 12.0, theme.text_secondary));
                    if widgets::hyper_toggle(ui, &mut self.cfg.auto_restart_app, theme.blue)
                        .changed()
                    {
                        let _ = core::save_config(&self.cfg);
                    }
                    ui.label(theme::body_text("切换即重启", 12.0, theme.text_secondary));
                    if widgets::hyper_toggle(ui, &mut self.cfg.auto_direct_cn_apps, theme.teal)
                        .changed()
                    {
                        let _ = core::save_config(&self.cfg);
                        if self.cfg.auto_direct_cn_apps {
                            self.auto_register_mainland_apps();
                        }
                    }
                    ui.label(theme::body_text("大陆默认直连", 12.0, theme.text_secondary));
                });
            });

            let kw = self.conn_keyword.trim().to_lowercase();

            // Pre-group connections by process for summary and one-click China direct batch action
            struct ProcGroup {
                pid: u32,
                proxy_cnt: usize,
                direct_cnt: usize,
                local_cnt: usize,
                cn_cnt: usize,
                lan_cnt: usize,
                overseas_cnt: usize,
                items: Vec<core::TcpConnInfo>,
            }
            let mut groups: BTreeMap<String, ProcGroup> = BTreeMap::new();
            for c in &self.conns {
                match self.conn_filter {
                    ConnFilter::ProxyOnly if c.route != "走代理" => continue,
                    ConnFilter::DirectOnly if c.route != "直连" => continue,
                    ConnFilter::ChinaOnly
                        if c.dest_region != "中国大陆" && c.dest_region != "内网/局域网" =>
                    {
                        continue;
                    }
                    ConnFilter::OverseasOnly if c.dest_region != "海外/非大陆" => continue,
                    _ => {}
                }
                if !kw.is_empty() {
                    let ptr_match = self
                        .ptr_cache
                        .get(&c.dest_ip)
                        .map(|h| h.to_lowercase().contains(&kw))
                        .unwrap_or(false);
                    if !c.process.to_lowercase().contains(&kw)
                        && !c.remote.to_lowercase().contains(&kw)
                        && !c.dest_region.to_lowercase().contains(&kw)
                        && !ptr_match
                    {
                        continue;
                    }
                }
                let g = groups.entry(c.process.clone()).or_insert_with(|| ProcGroup {
                    pid: c.pid,
                    proxy_cnt: 0,
                    direct_cnt: 0,
                    local_cnt: 0,
                    cn_cnt: 0,
                    lan_cnt: 0,
                    overseas_cnt: 0,
                    items: Vec::new(),
                });
                match c.route.as_str() {
                    "走代理" => g.proxy_cnt += 1,
                    "直连" => g.direct_cnt += 1,
                    _ => g.local_cnt += 1,
                }
                match c.dest_region.as_str() {
                    "中国大陆" => g.cn_cnt += 1,
                    "内网/局域网" => g.lan_cnt += 1,
                    "海外/非大陆" => g.overseas_cnt += 1,
                    _ => {}
                }
                g.items.push(c.clone());
            }

            // Collect candidate Mainland apps for one-click direct button
            let mut cn_batch_candidates: Vec<(String, String)> = Vec::new();
            for (proc_name, g) in &groups {
                if core::is_proxy_client_process(proc_name)
                    || core::is_windows_system_process(proc_name)
                {
                    continue;
                }
                let rec = core::recommend_app_route(
                    proc_name,
                    g.cn_cnt,
                    g.lan_cnt,
                    g.overseas_cnt,
                    g.proxy_cnt,
                );
                if rec.mode != Some("direct") {
                    continue;
                }
                let already_direct = self.cfg.apps.iter().any(|a| {
                    std::path::Path::new(&a.path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.eq_ignore_ascii_case(proc_name) && a.mode == "direct")
                        .unwrap_or(false)
                });
                if already_direct {
                    continue;
                }
                if let Some(sa) = self.scanned_apps.iter().find(|a| {
                    let base = a.name.to_lowercase();
                    let p_base = proc_name.trim_end_matches(".exe").to_lowercase();
                    base == p_base
                        || a.path
                            .to_lowercase()
                            .ends_with(&format!("\\{}", proc_name.to_lowercase()))
                }) {
                    cn_batch_candidates.push((proc_name.clone(), sa.path.clone()));
                }
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                widgets::hyper_segmented(
                    ui,
                    theme,
                    &mut self.conn_filter,
                    &[
                        (ConnFilter::All, "全部"),
                        (ConnFilter::ProxyOnly, "走代理"),
                        (ConnFilter::DirectOnly, "直连"),
                        (ConnFilter::ChinaOnly, "大陆目的地"),
                        (ConnFilter::OverseasOnly, "海外目的地"),
                    ],
                );
                widgets::hyper_search_box(
                    ui,
                    theme,
                    &mut self.conn_keyword,
                    "搜索软件、IP 或域名...",
                    180.0,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let batch_cnt = cn_batch_candidates.len();
                    let lbl = if batch_cnt > 0 {
                        format!("一键大陆应用设直连 ({batch_cnt})")
                    } else {
                        "一键大陆应用设直连".to_string()
                    };
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Bolt),
                        &lbl,
                        BtnStyle::Soft(theme.green),
                        batch_cnt > 0,
                    )
                    .clicked()
                    {
                        for (proc_name, path) in cn_batch_candidates {
                            let display = proc_name
                                .trim_end_matches(".exe")
                                .trim_end_matches(".EXE")
                                .to_string();
                            self.upsert_app_entry(display, path, "direct".to_string());
                            for dom in core::app_companion_domains(&proc_name) {
                                core::upsert_rule(
                                    &mut self.cfg.rules,
                                    dom.to_string(),
                                    "direct".to_string(),
                                    "关联应用直连".to_string(),
                                );
                            }
                        }
                        let _ = core::save_config(&self.cfg);
                        let _ = core::sync_rules_to_system(&self.cfg.rules);
                        self.refresh_system_state();
                        self.set_toast_ok(format!("已将 {batch_cnt} 个大陆应用设为默认直连"));
                    }
                });
            });

            ui.add_space(10.0);
            let list_h = (ui.available_height() - 16.0).max(240.0);

            match self.activity_view {
                ActivityView::Grouped => {
                    // (proc_name, pid, mode, force_restart)
                    let mut quick_app_action: Option<(String, u32, String, bool)> = None;
                    let mut jump_diag_target: Option<String> = None;
                    let mut toggle_expand_proc: Option<String> = None;

                    egui::ScrollArea::vertical()
                        .id_salt("activity_grouped_scroll")
                        .max_height(list_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add_space(2.0);
                            if groups.is_empty() {
                                ui.add_space(24.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(theme::bold_text(
                                        "暂无符合条件的联网进程",
                                        14.0,
                                        theme.text_secondary,
                                    ));
                                });
                                ui.add_space(24.0);
                                return;
                            }

                            for (proc_name, g) in groups {
                                let is_proxy_client = core::is_proxy_client_process(&proc_name);
                                let is_subproc = core::is_non_relaunchable_subprocess(&proc_name);
                                let configured = self.cfg.apps.iter().find(|a| {
                                    let exe = std::path::Path::new(&a.path)
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("");
                                    exe.eq_ignore_ascii_case(&proc_name)
                                });
                                let cfg_mode = configured.map(|a| a.mode.as_str());
                                let pending_restart = match cfg_mode {
                                    Some("direct") => g.proxy_cnt > 0,
                                    Some("proxy") => g.proxy_cnt == 0 && g.direct_cnt > 0,
                                    _ => false,
                                };
                                let rec = core::recommend_app_route(
                                    &proc_name,
                                    g.cn_cnt,
                                    g.lan_cnt,
                                    g.overseas_cnt,
                                    g.proxy_cnt,
                                );

                                let (ic, col) = if is_proxy_client {
                                    (Icon::ShieldCheck, theme.indigo)
                                } else if g.overseas_cnt > 0 || (g.proxy_cnt > 0 && g.cn_cnt == 0) {
                                    (Icon::Paperplane, theme.blue)
                                } else if g.cn_cnt > 0 || g.lan_cnt > 0 {
                                    (Icon::Bolt, theme.green)
                                } else {
                                    (Icon::AppGrid, theme.text_muted)
                                };

                                let expanded = self.expanded_activity_procs.contains(&proc_name);

                                Frame::none()
                                    .fill(theme.subtle_bg)
                                    .rounding(Rounding::same(14.0))
                                    .inner_margin(Margin::symmetric(14.0, 10.0))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            icons::draw_squircle_badge(ui, ic, col, 34.0);
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 4.0;
                                                // Line 1: Name + Destination Breakdown + Recommendation + Config Status
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.label(theme::bold_text(
                                                        &proc_name,
                                                        13.5,
                                                        theme.text_primary,
                                                    ));
                                                    if g.cn_cnt > 0 {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            &format!("中国大陆 {}", g.cn_cnt),
                                                            theme.readable(theme.green),
                                                            theme.tint(theme.green),
                                                        );
                                                    }
                                                    if g.overseas_cnt > 0 {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            &format!("海外 {}", g.overseas_cnt),
                                                            theme.readable(theme.orange),
                                                            theme.tint(theme.orange),
                                                        );
                                                    }
                                                    if g.lan_cnt > 0 {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            &format!("内网 {}", g.lan_cnt),
                                                            theme.readable(theme.teal),
                                                            theme.tint(theme.teal),
                                                        );
                                                    }
                                                    if g.proxy_cnt > 0 {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            &format!("经代理 {}", g.proxy_cnt),
                                                            theme.blue,
                                                            theme.tint(theme.blue),
                                                        );
                                                    }
                                                    if g.local_cnt > 0
                                                        && g.cn_cnt == 0
                                                        && g.overseas_cnt == 0
                                                        && g.proxy_cnt == 0
                                                    {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            &format!("本机内部 {}", g.local_cnt),
                                                            theme.text_muted,
                                                            theme.card,
                                                        );
                                                    }

                                                    // Recommendation pill
                                                    let rec_col = match rec.mode {
                                                        Some("direct") => theme.green,
                                                        Some("proxy") => theme.blue,
                                                        _ => theme.text_muted,
                                                    };
                                                    widgets::hyper_badge(
                                                        ui,
                                                        &rec.short_label,
                                                        theme.readable(rec_col),
                                                        theme.tint(rec_col),
                                                    );

                                                    if let Some(m) = cfg_mode {
                                                        if pending_restart && !is_subproc {
                                                            let lbl = if m == "direct" {
                                                                "已设直连 · 待重启"
                                                            } else {
                                                                "已设代理 · 待重启"
                                                            };
                                                            widgets::hyper_badge(
                                                                ui,
                                                                lbl,
                                                                theme.readable(theme.orange),
                                                                theme.tint(theme.orange),
                                                            );
                                                        } else if m == "direct" {
                                                            widgets::hyper_badge(
                                                                ui,
                                                                "已生效: 直连",
                                                                theme.readable(theme.green),
                                                                theme.tint(theme.green),
                                                            );
                                                        } else {
                                                            widgets::hyper_badge(
                                                                ui,
                                                                "已生效: 代理",
                                                                theme.blue,
                                                                theme.tint(theme.blue),
                                                            );
                                                        }
                                                    }
                                                });

                                                // Line 2: Top Destination Preview + Expand Details Toggle
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    ui.label(theme::body_text(
                                                        "目的地:",
                                                        11.5,
                                                        theme.text_muted,
                                                    ));
                                                    let mut shown_dests = HashSet::new();
                                                    for item in &g.items {
                                                        if item.dest_region == "本机内部" {
                                                            continue;
                                                        }
                                                        let host_hint = self
                                                            .ptr_cache
                                                            .get(&item.dest_ip)
                                                            .map(|h| {
                                                                format!(
                                                                    " ({})",
                                                                    truncate_middle(h, 24)
                                                                )
                                                            })
                                                            .unwrap_or_default();
                                                        let chip = format!(
                                                            "{} · {}{}",
                                                            item.dest_region, item.remote, host_hint
                                                        );
                                                        if shown_dests.insert(chip.clone()) {
                                                            let c_col = match item.dest_region.as_str() {
                                                                "中国大陆" | "内网/局域网" => {
                                                                    theme.readable(theme.green)
                                                                }
                                                                "海外/非大陆" => {
                                                                    theme.readable(theme.orange)
                                                                }
                                                                "经本机代理" => theme.blue,
                                                                _ => theme.text_secondary,
                                                            };
                                                            widgets::hyper_badge(
                                                                ui,
                                                                &chip,
                                                                c_col,
                                                                theme.card,
                                                            );
                                                            if shown_dests.len() >= 3 {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    if shown_dests.is_empty() {
                                                        ui.label(theme::body_text(
                                                            &rec.reason,
                                                            11.5,
                                                            theme.text_muted,
                                                        ));
                                                    }

                                                    let det_lbl = if expanded {
                                                        format!("收起明细 ({}) ▴", g.items.len())
                                                    } else {
                                                        format!("查看明细 ({}) ▾", g.items.len())
                                                    };
                                                    let det_resp = ui.add(
                                                        egui::Button::new(theme::bold_text(
                                                            det_lbl,
                                                            11.0,
                                                            theme.blue,
                                                        ))
                                                        .fill(theme.tint(theme.blue))
                                                        .stroke(Stroke::NONE)
                                                        .rounding(Rounding::same(999.0))
                                                        .min_size(Vec2::new(0.0, 22.0)),
                                                    );
                                                    if det_resp.hovered() {
                                                        ui.ctx().set_cursor_icon(
                                                            CursorIcon::PointingHand,
                                                        );
                                                    }
                                                    if det_resp.clicked() {
                                                        toggle_expand_proc =
                                                            Some(proc_name.clone());
                                                    }
                                                });
                                            });

                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if is_proxy_client {
                                                        widgets::hyper_badge(
                                                            ui,
                                                            "代理内核 · 勿改",
                                                            theme.text_muted,
                                                            theme.card,
                                                        );
                                                        return;
                                                    }
                                                    let busy = self.resolve_app_rx.is_some()
                                                        || self.action_msg_rx.is_some();
                                                    let proxy_lbl = if self.cfg.auto_restart_app
                                                        && !is_subproc
                                                    {
                                                        "代理并重启"
                                                    } else {
                                                        "设为代理"
                                                    };
                                                    let direct_lbl = if self.cfg.auto_restart_app
                                                        && !is_subproc
                                                    {
                                                        "直连并重启"
                                                    } else {
                                                        "设为直连"
                                                    };
                                                    let proxy_style = if cfg_mode == Some("proxy") {
                                                        BtnStyle::Primary
                                                    } else {
                                                        BtnStyle::Soft(theme.blue)
                                                    };

                                                    if widgets::hyper_pill_button(
                                                        ui,
                                                        theme,
                                                        Some(Icon::Paperplane),
                                                        proxy_lbl,
                                                        proxy_style,
                                                        !busy,
                                                    )
                                                    .clicked()
                                                    {
                                                        quick_app_action = Some((
                                                            proc_name.clone(),
                                                            g.pid,
                                                            "proxy".to_string(),
                                                            false,
                                                        ));
                                                    }
                                                    if widgets::hyper_pill_button(
                                                        ui,
                                                        theme,
                                                        Some(Icon::Bolt),
                                                        direct_lbl,
                                                        BtnStyle::Soft(theme.green),
                                                        !busy,
                                                    )
                                                    .clicked()
                                                    {
                                                        quick_app_action = Some((
                                                            proc_name.clone(),
                                                            g.pid,
                                                            "direct".to_string(),
                                                            false,
                                                        ));
                                                    }
                                                    if pending_restart && !is_subproc {
                                                        if let Some(m) = cfg_mode {
                                                            if widgets::hyper_pill_button(
                                                                ui,
                                                                theme,
                                                                Some(Icon::Restart),
                                                                "重启生效",
                                                                BtnStyle::Soft(theme.indigo),
                                                                !busy,
                                                            )
                                                            .clicked()
                                                            {
                                                                quick_app_action = Some((
                                                                    proc_name.clone(),
                                                                    g.pid,
                                                                    m.to_string(),
                                                                    true,
                                                                ));
                                                            }
                                                        }
                                                    }
                                                },
                                            );
                                        });

                                        // Expandable Per-App Destination Detail Drawer
                                        if expanded {
                                            ui.add_space(8.0);
                                            Frame::none()
                                                .fill(theme.card)
                                                .stroke(Stroke::new(1.0_f32, theme.card_border))
                                                .rounding(Rounding::same(12.0))
                                                .inner_margin(Margin::symmetric(12.0, 10.0))
                                                .show(ui, |ui| {
                                                    egui::Grid::new(format!("drawer_{proc_name}"))
                                                        .striped(true)
                                                        .num_columns(6)
                                                        .spacing([14.0, 6.0])
                                                        .show(ui, |ui| {
                                                            ui.label(theme::bold_text("目标地址", 11.5, theme.text_secondary));
                                                            ui.label(theme::bold_text("目的地归属", 11.5, theme.text_secondary));
                                                            ui.label(theme::bold_text("反查域名", 11.5, theme.text_secondary));
                                                            ui.label(theme::bold_text("状态", 11.5, theme.text_secondary));
                                                            ui.label(theme::bold_text("当前路线", 11.5, theme.text_secondary));
                                                            ui.label(theme::bold_text("操作", 11.5, theme.text_secondary));
                                                            ui.end_row();

                                                            for c in &g.items {
                                                                ui.label(theme::body_text(&c.remote, 12.0, theme.text_primary));
                                                                let (r_fg, r_bg) = dest_region_colors(theme, &c.dest_region);
                                                                widgets::hyper_badge(ui, &c.dest_region, r_fg, r_bg);

                                                                let ptr_name = self
                                                                    .ptr_cache
                                                                    .get(&c.dest_ip)
                                                                    .map(|s| truncate_middle(s, 32))
                                                                    .unwrap_or_else(|| "—".to_string());
                                                                ui.label(theme::body_text(ptr_name, 11.5, theme.text_secondary));

                                                                let state_cn = match c.state.as_str() {
                                                                    "ESTABLISHED" => "已连接",
                                                                    "SYN_SENT" => "正在连接",
                                                                    "CLOSE_WAIT" => "等待关闭",
                                                                    other => other,
                                                                };
                                                                ui.label(theme::body_text(state_cn, 11.5, theme.text_muted));

                                                                let (rfg, rbg) = match c.route.as_str() {
                                                                    "走代理" => (theme.blue, theme.tint(theme.blue)),
                                                                    "直连" => (theme.readable(theme.green), theme.tint(theme.green)),
                                                                    _ => (theme.text_muted, theme.subtle_bg),
                                                                };
                                                                let r_lbl = if c.route == "本地回环" { "本机内部" } else { &c.route };
                                                                widgets::hyper_badge(ui, r_lbl, rfg, rbg);

                                                                if c.dest_region != "本机内部" && c.dest_region != "经本机代理" {
                                                                    let diag_target = self
                                                                        .ptr_cache
                                                                        .get(&c.dest_ip)
                                                                        .cloned()
                                                                        .unwrap_or_else(|| c.dest_ip.clone());
                                                                    let btn = ui.add(
                                                                        egui::Button::new(theme::bold_text("诊断", 11.0, theme.blue))
                                                                            .fill(theme.tint(theme.blue))
                                                                            .stroke(Stroke::NONE)
                                                                            .rounding(Rounding::same(999.0))
                                                                            .min_size(Vec2::new(0.0, 22.0)),
                                                                    );
                                                                    if btn.clicked() {
                                                                        jump_diag_target = Some(diag_target);
                                                                    }
                                                                } else {
                                                                    ui.label(theme::body_text("—", 11.5, theme.text_muted));
                                                                }
                                                                ui.end_row();
                                                            }
                                                        });
                                                });
                                        }
                                    });
                                ui.add_space(6.0);
                            }
                        });

                    if let Some(p) = toggle_expand_proc {
                        if !self.expanded_activity_procs.remove(&p) {
                            self.expanded_activity_procs.insert(p);
                        }
                    }
                    if let Some(target) = jump_diag_target {
                        self.diag_input = target;
                        self.tab = Tab::Overview;
                        self.trigger_diagnose();
                    }
                    if let Some((proc_name, pid, mode, force_restart)) = quick_app_action {
                        let cached_path = self
                            .cfg
                            .apps
                            .iter()
                            .find(|a| {
                                std::path::Path::new(&a.path)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(|n| n.eq_ignore_ascii_case(&proc_name))
                                    .unwrap_or(false)
                            })
                            .map(|a| a.path.clone())
                            .or_else(|| {
                                self.scanned_apps
                                    .iter()
                                    .find(|a| {
                                        let base = a.name.to_lowercase();
                                        let p_base = proc_name.trim_end_matches(".exe").to_lowercase();
                                        base == p_base
                                            || a.path
                                                .to_lowercase()
                                                .ends_with(&format!("\\{}", proc_name.to_lowercase()))
                                    })
                                    .map(|a| a.path.clone())
                            });

                        if let Some(path) = cached_path {
                            self.apply_app_policy_from_activity(
                                proc_name,
                                path,
                                mode,
                                force_restart,
                            );
                        } else {
                            let (tx, rx) = mpsc::channel();
                            self.resolve_app_rx = Some(rx);
                            thread::spawn(move || {
                                let p = core::resolve_process_exe_path(pid);
                                let _ = tx.send((proc_name, mode, force_restart, p));
                            });
                        }
                    }
                }
                ActivityView::Detail => {
                    egui::ScrollArea::vertical()
                        .id_salt("activity_detail_scroll")
                        .max_height(list_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add_space(2.0);
                            egui::Grid::new("conn_detail_grid")
                                .striped(true)
                                .num_columns(7)
                                .spacing([16.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(theme::bold_text("软件名称", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("PID", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("目标地址", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("目的地归属", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("反查域名", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("连接状态", 12.5, theme.text_secondary));
                                    ui.label(theme::bold_text("当前路线", 12.5, theme.text_secondary));
                                    ui.end_row();

                                    for c in &self.conns {
                                        match self.conn_filter {
                                            ConnFilter::ProxyOnly if c.route != "走代理" => continue,
                                            ConnFilter::DirectOnly if c.route != "直连" => continue,
                                            ConnFilter::ChinaOnly
                                                if c.dest_region != "中国大陆"
                                                    && c.dest_region != "内网/局域网" =>
                                            {
                                                continue;
                                            }
                                            ConnFilter::OverseasOnly
                                                if c.dest_region != "海外/非大陆" =>
                                            {
                                                continue;
                                            }
                                            _ => {}
                                        }
                                        if !kw.is_empty() {
                                            let ptr_match = self
                                                .ptr_cache
                                                .get(&c.dest_ip)
                                                .map(|h| h.to_lowercase().contains(&kw))
                                                .unwrap_or(false);
                                            if !c.process.to_lowercase().contains(&kw)
                                                && !c.remote.to_lowercase().contains(&kw)
                                                && !c.dest_region.to_lowercase().contains(&kw)
                                                && !ptr_match
                                            {
                                                continue;
                                            }
                                        }
                                        ui.label(theme::bold_text(&c.process, 12.5, theme.text_primary));
                                        ui.label(theme::body_text(
                                            c.pid.to_string(),
                                            12.0,
                                            theme.text_muted,
                                        ));
                                        ui.label(theme::body_text(&c.remote, 12.5, theme.text_primary));
                                        let (r_fg, r_bg) = dest_region_colors(theme, &c.dest_region);
                                        widgets::hyper_badge(ui, &c.dest_region, r_fg, r_bg);

                                        let ptr_name = self
                                            .ptr_cache
                                            .get(&c.dest_ip)
                                            .map(|s| truncate_middle(s, 30))
                                            .unwrap_or_else(|| "—".to_string());
                                        ui.label(theme::body_text(ptr_name, 12.0, theme.text_secondary));

                                        let state_cn = match c.state.as_str() {
                                            "ESTABLISHED" => "已连接",
                                            "SYN_SENT" => "正在连接",
                                            "CLOSE_WAIT" => "等待关闭",
                                            other => other,
                                        };
                                        ui.label(theme::body_text(
                                            state_cn,
                                            12.0,
                                            theme.text_secondary,
                                        ));
                                        let (fg, bg) = match c.route.as_str() {
                                            "走代理" => (theme.blue, theme.tint(theme.blue)),
                                            "直连" => (
                                                theme.readable(theme.green),
                                                theme.tint(theme.green),
                                            ),
                                            _ => (theme.text_muted, theme.subtle_bg),
                                        };
                                        let badge_lbl = if c.route == "本地回环" {
                                            "本机内部"
                                        } else {
                                            &c.route
                                        };
                                        widgets::hyper_badge(ui, badge_lbl, fg, bg);
                                        ui.end_row();
                                    }
                                });
                        });
                }
            }
        });
    }

    // ==================== PAGE 5: SETTINGS & BACKUPS ====================
    fn ui_settings_page(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        // Card 1: Port Auto-Detection & System Proxy
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, Icon::Wifi, theme.blue, 34.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(theme::bold_text(
                        "代理端口检测与 Windows 系统代理",
                        15.0,
                        theme.text_primary,
                    ));
                    ui.label(theme::body_text(
                        "主流浏览器（Edge / Chrome）和多数桌面端会读取这里的设置",
                        12.0,
                        theme.text_secondary,
                    ));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let scanning = self.detect_proxy_rx.is_some();
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Search),
                        if scanning {
                            "正在扫描端口..."
                        } else {
                            "自动扫描本机端口"
                        },
                        BtnStyle::Soft(theme.blue),
                        !scanning,
                    )
                    .clicked()
                    {
                        self.trigger_detect_proxies();
                    }
                });
            });

            if !self.detected_proxies.is_empty() {
                ui.add_space(10.0);
                let mut picked: Option<(String, u16)> = None;
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::body_text("发现可用端口:", 12.5, theme.text_secondary));
                    for dp in &self.detected_proxies {
                        let lbl = format!(
                            "{} · {}:{} ({:.1}ms)  [使用]",
                            dp.label, dp.host, dp.port, dp.latency_ms
                        );
                        if widgets::hyper_pill_button(
                            ui,
                            theme,
                            Some(Icon::CheckCircle),
                            &lbl,
                            BtnStyle::Soft(theme.green),
                            true,
                        )
                        .clicked()
                        {
                            picked = Some((dp.host.clone(), dp.port));
                        }
                    }
                });
                if let Some((h, p)) = picked {
                    self.apply_detected_proxy(&h, p);
                }
            }

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                widgets::hyper_toggle(ui, &mut self.sys_enable, theme.blue);
                ui.label(theme::bold_text(
                    "开启 Windows 系统代理 (ProxyEnable)",
                    13.5,
                    theme.text_primary,
                ));
            });

            ui.add_space(8.0);
            settings_input_row(ui, theme, "代理服务器地址:", &mut self.sys_server, "例如 127.0.0.1:7897");
            settings_input_row(
                ui,
                theme,
                "直连例外列表 (分号分隔):",
                &mut self.sys_override,
                "例如 localhost;127.*;192.168.*;<local>",
            );
            settings_input_row(
                ui,
                theme,
                "PAC 自动配置脚本 (可选):",
                &mut self.sys_pac,
                "留空表示不使用 PAC",
            );

            ui.add_space(8.0);
            if widgets::hyper_pill_button(
                ui,
                theme,
                Some(Icon::CheckCircle),
                "保存系统代理设置",
                BtnStyle::Primary,
                true,
            )
            .clicked()
            {
                let _ = core::create_backup("before_sysproxy_save");
                let info = core::WinInetProxy {
                    proxy_enable: self.sys_enable,
                    proxy_server: self.sys_server.clone(),
                    proxy_override: self.sys_override.clone(),
                    auto_config_url: self.sys_pac.clone(),
                };
                match core::set_wininet_proxy(&info, true) {
                    Ok(_) => {
                        self.refresh_system_state();
                        self.backups = core::list_backups();
                        self.set_toast_ok("Windows 系统代理设置已更新并立即生效");
                    }
                    Err(e) => self.set_toast_err(e),
                }
            }
        });

        ui.add_space(14.0);

        // Card 2: Env Variables
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, Icon::Terminal, theme.indigo, 34.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(theme::bold_text(
                        "终端与开发工具环境变量",
                        15.0,
                        theme.text_primary,
                    ));
                    ui.label(theme::body_text(
                        "命令行、Git、Python、Node.js 等开发工具会读取 HTTP_PROXY / NO_PROXY",
                        12.0,
                        theme.text_secondary,
                    ));
                });
            });

            ui.add_space(10.0);
            settings_input_row(ui, theme, "HTTP_PROXY:", &mut self.env_http, "例如 http://127.0.0.1:7897");
            settings_input_row(ui, theme, "HTTPS_PROXY:", &mut self.env_https, "例如 http://127.0.0.1:7897");
            settings_input_row(ui, theme, "ALL_PROXY:", &mut self.env_all, "例如 http://127.0.0.1:7897");
            settings_input_row(
                ui,
                theme,
                "NO_PROXY (直连例外):",
                &mut self.env_no,
                "例如 127.0.0.1,localhost,*.baidu.com",
            );

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::CheckCircle),
                    "保存环境变量",
                    BtnStyle::Primary,
                    true,
                )
                .clicked()
                {
                    let _ = core::create_backup("before_env_save");
                    let mut map = HashMap::new();
                    map.insert("HTTP_PROXY".to_string(), self.env_http.clone());
                    map.insert("HTTPS_PROXY".to_string(), self.env_https.clone());
                    map.insert("ALL_PROXY".to_string(), self.env_all.clone());
                    map.insert("NO_PROXY".to_string(), self.env_no.clone());
                    match core::set_env_vars(&map) {
                        Ok(_) => {
                            self.refresh_system_state();
                            self.backups = core::list_backups();
                            self.set_toast_ok("用户环境变量已保存并广播生效");
                        }
                        Err(e) => self.set_toast_err(e),
                    }
                }

                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Refresh),
                    "一键与系统代理同步",
                    BtnStyle::Soft(theme.indigo),
                    true,
                )
                .clicked()
                {
                    let srv = if !self.sys_server.trim().is_empty() {
                        self.sys_server.trim().to_string()
                    } else {
                        self.proxy_host_port.clone()
                    };
                    let url = if srv.contains("://") {
                        srv
                    } else {
                        format!("http://{srv}")
                    };
                    self.env_http = url.clone();
                    self.env_https = url.clone();
                    self.env_all = url;
                    self.set_toast_ok("已填入系统代理地址，点击「保存环境变量」生效");
                }

                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Trash),
                    "清空代理变量 (保留 NO_PROXY)",
                    BtnStyle::DangerSoft,
                    true,
                )
                .clicked()
                {
                    let _ = core::create_backup("before_clear_env");
                    self.env_http.clear();
                    self.env_https.clear();
                    self.env_all.clear();
                    let mut map = HashMap::new();
                    map.insert("HTTP_PROXY".to_string(), String::new());
                    map.insert("HTTPS_PROXY".to_string(), String::new());
                    map.insert("ALL_PROXY".to_string(), String::new());
                    map.insert("NO_PROXY".to_string(), self.env_no.clone());
                    match core::set_env_vars(&map) {
                        Ok(_) => {
                            self.refresh_system_state();
                            self.backups = core::list_backups();
                            self.set_toast_ok("已清空代理环境变量，直连列表已保留");
                        }
                        Err(e) => self.set_toast_err(e),
                    }
                }
            });
        });

        ui.add_space(14.0);

        // Card 3: Backup & Restore
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, Icon::ClockBackup, theme.orange, 34.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(theme::bold_text(
                        format!("配置备份与一键恢复 ({})", self.backups.len()),
                        15.0,
                        theme.text_primary,
                    ));
                    ui.label(theme::body_text(
                        "每次改动前系统会自动备份，改乱了随时可一键回到之前的正常状态",
                        12.0,
                        theme.text_secondary,
                    ));
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Plus),
                        "立即创建备份",
                        BtnStyle::Soft(theme.orange),
                        true,
                    )
                    .clicked()
                    {
                        match core::create_backup("manual") {
                            Ok(_) => {
                                self.backups = core::list_backups();
                                self.set_toast_ok("已创建配置备份快照");
                            }
                            Err(e) => self.set_toast_err(format!("备份失败: {e}")),
                        }
                    }
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Refresh),
                        "刷新列表",
                        BtnStyle::Secondary,
                        true,
                    )
                    .clicked()
                    {
                        self.backups = core::list_backups();
                    }
                });
            });

            ui.add_space(10.0);
            let mut restore_path = None;
            let mut delete_path = None;

            if self.backups.is_empty() {
                Frame::none()
                    .fill(theme.subtle_bg)
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(14.0, 14.0))
                    .show(ui, |ui| {
                        ui.label(theme::body_text(
                            "暂无历史备份快照，点击右侧「立即创建备份」可手动保存当前状态",
                            12.5,
                            theme.text_muted,
                        ));
                    });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("backups_scroll")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for b in &self.backups {
                            Frame::none()
                                .fill(theme.subtle_bg)
                                .rounding(Rounding::same(12.0))
                                .inner_margin(Margin::symmetric(14.0, 9.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            ui.horizontal(|ui| {
                                                ui.label(theme::bold_text(
                                                    &b.time_display,
                                                    13.0,
                                                    theme.text_primary,
                                                ));
                                                widgets::hyper_badge(
                                                    ui,
                                                    &b.label,
                                                    theme.text_secondary,
                                                    theme.card,
                                                );
                                            });
                                            let summary = if b.proxy_enable {
                                                format!("系统代理: 开启 ({})", b.proxy_server)
                                            } else {
                                                "系统代理: 关闭 (直连)".to_string()
                                            };
                                            ui.label(theme::body_text(
                                                summary,
                                                11.5,
                                                theme.text_muted,
                                            ));
                                        });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let (del_rect, del_resp) = ui.allocate_exact_size(
                                                    Vec2::splat(30.0),
                                                    Sense::click(),
                                                );
                                                if del_resp.hovered() {
                                                    ui.ctx()
                                                        .set_cursor_icon(CursorIcon::PointingHand);
                                                    ui.painter().rect_filled(
                                                        del_rect,
                                                        Rounding::same(10.0),
                                                        theme.tint(theme.red),
                                                    );
                                                }
                                                icons::draw_icon(
                                                    ui.painter(),
                                                    Rect::from_center_size(
                                                        del_rect.center(),
                                                        Vec2::splat(15.0),
                                                    ),
                                                    Icon::Trash,
                                                    theme.red,
                                                );
                                                if del_resp.clicked() {
                                                    delete_path = Some(b.path.clone());
                                                }

                                                if widgets::hyper_pill_button(
                                                    ui,
                                                    theme,
                                                    Some(Icon::ClockBackup),
                                                    "恢复此版本",
                                                    BtnStyle::Soft(theme.blue),
                                                    true,
                                                )
                                                .clicked()
                                                {
                                                    restore_path = Some(b.path.clone());
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(5.0);
                        }
                    });
            }

            if let Some(p) = restore_path {
                match core::restore_backup(&p) {
                    Ok(_) => {
                        self.refresh_system_state();
                        self.set_toast_ok("已成功恢复到选定备份快照");
                    }
                    Err(e) => self.set_toast_err(format!("恢复失败: {e}")),
                }
            }
            if let Some(p) = delete_path {
                if let Err(e) = core::delete_backup(&p) {
                    self.set_toast_err(e);
                } else {
                    self.backups = core::list_backups();
                    self.set_toast_ok("已删除该备份文件");
                }
            }
        });

        ui.add_space(14.0);

        // Card 4: Appearance & Guide
        widgets::hyper_card(ui, theme, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::bold_text("界面外观与帮助", 15.0, theme.text_primary));
                let mut dark_choice = self.cfg.dark_mode;
                if widgets::hyper_segmented(
                    ui,
                    theme,
                    &mut dark_choice,
                    &[(false, "浅色模式"), (true, "深色模式")],
                ) {
                    self.cfg.dark_mode = dark_choice;
                    let _ = core::save_config(&self.cfg);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Help),
                        "打开 1 分钟小白入门指南",
                        BtnStyle::Soft(theme.blue),
                        true,
                    )
                    .clicked()
                    {
                        self.show_help = true;
                    }
                });
            });
        });

        ui.add_space(14.0);

        // Card 5: About & Online Self-Update
        widgets::hyper_card(ui, theme, |ui| {
            self.ui_about_update_section(ui, theme);
        });
    }

    fn trigger_check_update(&mut self, silent: bool) {
        if self.update_checking || self.update_downloading {
            return;
        }
        self.update_checking = true;
        self.update_silent = silent;
        if !silent {
            self.update_status_msg = Some("正在从官网获取最新版本信息...".to_string());
        }
        let (tx, rx) = mpsc::channel();
        self.update_check_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(core::check_latest_version());
        });
    }

    fn trigger_apply_update(&mut self, info: core::RemoteVersionInfo) {
        if self.update_downloading {
            return;
        }
        self.update_downloading = true;
        self.update_status_msg = Some(format!(
            "正在下载 v{} 并校验 SHA256，请稍候...",
            info.version
        ));
        let (tx, rx) = mpsc::channel();
        self.update_apply_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(core::download_and_apply_update(&info));
        });
    }

    fn ui_about_update_section(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal(|ui| {
            icons::draw_squircle_badge(ui, Icon::ShieldCheck, theme.blue, 34.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(theme::bold_text(
                    format!("关于 NetRouteGuard  v{}", core::APP_VERSION),
                    15.0,
                    theme.text_primary,
                ));
                ui.label(theme::body_text(
                    "Windows 原生网络路由与连接管理工具 · 纯 Rust (eframe/egui) 构建",
                    12.0,
                    theme.text_secondary,
                ));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let busy = self.update_checking || self.update_downloading;
                if widgets::hyper_pill_button(
                    ui,
                    theme,
                    Some(Icon::Refresh),
                    if self.update_checking {
                        "检查中..."
                    } else {
                        "检查更新"
                    },
                    BtnStyle::Soft(theme.blue),
                    !busy,
                )
                .clicked()
                {
                    self.trigger_check_update(false);
                }
            });
        });

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if widgets::hyper_pill_button(
                ui,
                theme,
                Some(Icon::Globe),
                "访问官网 (loncoo.com)",
                BtnStyle::Secondary,
                true,
            )
            .clicked()
            {
                core::open_url(core::WEBSITE_URL);
            }
            if widgets::hyper_pill_button(
                ui,
                theme,
                Some(Icon::Globe),
                "GitHub 开源仓库",
                BtnStyle::Secondary,
                true,
            )
            .clicked()
            {
                core::open_url(core::GITHUB_URL);
            }
        });

        if let Some(msg) = &self.update_status_msg {
            ui.add_space(8.0);
            let col = if self.remote_update.is_some() {
                theme.readable(theme.green)
            } else {
                theme.text_secondary
            };
            ui.label(theme::body_text(msg.clone(), 12.5, col));
        }

        if let Some(info) = self.remote_update.clone() {
            ui.add_space(10.0);
            Frame::none()
                .fill(theme.subtle_bg)
                .stroke(Stroke::new(1.0_f32, theme.card_border))
                .rounding(Rounding::same(12.0))
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::bold_text(
                            format!("新版本 v{}", info.version),
                            13.5,
                            theme.readable(theme.green),
                        ));
                        let mut meta_parts = Vec::new();
                        if !info.updated_at.trim().is_empty() {
                            meta_parts.push(info.updated_at.clone());
                        }
                        if !info.size_mb.trim().is_empty() {
                            meta_parts.push(info.size_mb.clone());
                        }
                        if !meta_parts.is_empty() {
                            ui.label(theme::body_text(
                                meta_parts.join(" · "),
                                12.0,
                                theme.text_muted,
                            ));
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::hyper_pill_button(
                                ui,
                                theme,
                                Some(Icon::Sparkles),
                                if self.update_downloading {
                                    "正在下载升级..."
                                } else {
                                    "立即下载并升级"
                                },
                                BtnStyle::Primary,
                                !self.update_downloading,
                            )
                            .clicked()
                            {
                                self.trigger_apply_update(info.clone());
                            }
                        });
                    });
                    if !info.changelog.trim().is_empty() {
                        ui.add_space(6.0);
                        ui.label(theme::body_text(
                            info.changelog.clone(),
                            12.0,
                            theme.text_secondary,
                        ));
                    }
                });
        }
    }

    fn ui_about_modal(&mut self, ctx: &egui::Context, theme: &Theme) {
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("about_backdrop"))
            .fixed_pos(screen.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::ZERO,
                    Color32::from_rgba_unmultiplied(0, 0, 0, 110),
                );
                if resp.clicked() {
                    self.show_about = false;
                }
            });

        egui::Window::new("about_modal_win")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(520.0, 0.0))
            .order(egui::Order::Foreground)
            .frame(
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(22.0))
                    .inner_margin(Margin::same(22.0)),
            )
            .show(ctx, |ui| {
                self.ui_about_update_section(ui, theme);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::hyper_pill_button(
                        ui,
                        theme,
                        Some(Icon::Close),
                        "关闭",
                        BtnStyle::Secondary,
                        true,
                    )
                    .clicked()
                    {
                        self.show_about = false;
                    }
                });
            });
    }

    // ==================== BEGINNER GUIDE MODAL ====================
    fn ui_help_modal(&mut self, ctx: &egui::Context, theme: &Theme) {
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("help_backdrop"))
            .fixed_pos(screen.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::ZERO,
                    Color32::from_rgba_unmultiplied(0, 0, 0, 110),
                );
                if resp.clicked() {
                    self.show_help = false;
                }
            });

        egui::Window::new("help_modal_win")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(560.0, 0.0))
            .order(egui::Order::Foreground)
            .frame(
                Frame::none()
                    .fill(theme.card)
                    .stroke(Stroke::new(1.0_f32, theme.card_border))
                    .rounding(Rounding::same(22.0))
                    .inner_margin(Margin::same(22.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    icons::draw_squircle_badge(ui, Icon::Help, theme.blue, 36.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(theme::bold_text(
                            "1 分钟看懂 NetRouteGuard",
                            17.0,
                            theme.text_primary,
                        ));
                        ui.label(theme::body_text(
                            "不用懂网络术语，记住下面 4 件事就够了",
                            12.5,
                            theme.text_secondary,
                        ));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::hyper_pill_button(
                            ui,
                            theme,
                            Some(Icon::Close),
                            "知道了",
                            BtnStyle::Primary,
                            true,
                        )
                        .clicked()
                        {
                            self.show_help = false;
                        }
                    });
                });

                ui.add_space(16.0);
                help_item_card(
                    ui,
                    theme,
                    Icon::Bolt,
                    theme.green,
                    "1. 什么是「直连」？",
                    "不经过任何代理软件，直接用你家/公司的宽带连接。\n适合：微信、国内视频/购物网站、公司内网、NAS 路由器。",
                );
                ui.add_space(10.0);
                help_item_card(
                    ui,
                    theme,
                    Icon::Paperplane,
                    theme.blue,
                    "2. 什么是「走代理」？",
                    "先把网络请求交给本机代理软件（如 Clash / v2rayN），再转发出去。\n适合：GitHub、海外开发者服务、国际学术或海外网站。",
                );
                ui.add_space(10.0);
                help_item_card(
                    ui,
                    theme,
                    Icon::AppGrid,
                    theme.indigo,
                    "3.「应用分流」有什么用？",
                    "让单个软件拥有独立网络通道，互不干扰。\n例如：系统开着代理，但想让某个客户端强制直连，在「应用分流」里设为直连并点「按策略重启」即可。",
                );
                ui.add_space(10.0);
                help_item_card(
                    ui,
                    theme,
                    Icon::Sparkles,
                    theme.teal,
                    "4. 禁 Ping 的网站也能精准识别吗？",
                    "可以！工具不依赖 Ping：先获取真实 IP（自动穿透代理 Fake-IP），再比对内置离线中国大陆 IP 库、.cn 域名与 HTTPS 443/80 端口握手，禁 Ping 网站同样精准区分国内外。",
                );
            });
    }
}

fn format_geo_note(geo: &core::AutoGeoResult) -> String {
    if geo.detect_basis == "内网规则直接匹配" {
        return format!("{} · {}", geo.region_label, geo.detect_basis);
    }
    let ip_part = if geo.resolved_ip.is_empty() {
        "未解析 IP".to_string()
    } else {
        geo.resolved_ip.clone()
    };
    let tcp_part = match (geo.tcp_ok, geo.tcp_ms) {
        (true, Some(ms)) => {
            let proto = if geo.tcp_port == 80 { "HTTP" } else { "HTTPS" };
            format!("{proto} {ms:.0}ms")
        }
        (true, None) => format!("端口 {} 通", geo.tcp_port),
        _ => "直连不可达".to_string(),
    };
    format!("{ip_part} · {} · {tcp_part}", geo.detect_basis)
}

fn dest_region_colors(theme: &Theme, region: &str) -> (Color32, Color32) {
    match region {
        "中国大陆" => (theme.readable(theme.green), theme.tint(theme.green)),
        "内网/局域网" => (theme.readable(theme.teal), theme.tint(theme.teal)),
        "海外/非大陆" => (theme.readable(theme.orange), theme.tint(theme.orange)),
        "经本机代理" => (theme.blue, theme.tint(theme.blue)),
        _ => (theme.text_muted, theme.subtle_bg),
    }
}

fn stat_pill_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    value: &str,
    accent: Color32,
    icon: Icon,
) {
    widgets::hyper_card(ui, theme, |ui| {
        ui.horizontal(|ui| {
            icons::draw_squircle_badge(ui, icon, accent, 38.0);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(theme::body_text(label, 12.0, theme.text_secondary));
                ui.label(theme::bold_text(value, 20.0, accent));
            });
        });
    });
}

fn settings_input_row(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    value: &mut String,
    hint: &str,
) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(175.0, 28.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.label(theme::body_text(label, 12.5, theme.text_secondary));
            },
        );
        Frame::none()
            .fill(theme.subtle_bg)
            .stroke(Stroke::new(1.0_f32, theme.card_border))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::symmetric(12.0, 6.0))
            .show(ui, |ui| {
                ui.add(
                    TextEdit::singleline(value)
                        .frame(false)
                        .hint_text(RichText::new(hint).color(theme.text_muted))
                        .desired_width((ui.available_width() - 28.0).max(200.0)),
                );
            });
    });
    ui.add_space(4.0);
}

fn help_item_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    icon: Icon,
    accent: Color32,
    title: &str,
    desc: &str,
) {
    Frame::none()
        .fill(theme.subtle_bg)
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                icons::draw_squircle_badge(ui, icon, accent, 36.0);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(theme::bold_text(title, 14.0, theme.text_primary));
                    ui.label(theme::body_text(desc, 12.5, theme.text_secondary));
                });
            });
        });
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return s.to_string();
    }
    let head = (max_chars - 3) / 2;
    let tail = max_chars - 3 - head;
    let left: String = chars[..head].iter().collect();
    let right: String = chars[chars.len() - tail..].iter().collect();
    format!("{left}...{right}")
}

fn main() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([980.0, 640.0]);
    if let Some(ic) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(ic));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "NetRouteGuard — 智能网络分流管家",
        options,
        Box::new(|cc| Ok(Box::new(NetRouteGuardApp::new(cc)))),
    )
}
