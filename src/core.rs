use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};
use winreg::enums::*;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const USER_ENV_KEY: &str = "Environment";

pub const PROXY_ENV_KEYS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRule {
    pub pattern: String,
    pub mode: String, // "direct" or "proxy"
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub name: String,
    pub path: String,
    #[serde(default = "default_app_mode")]
    pub mode: String, // "direct" or "proxy"
    #[serde(default = "default_extra_args")]
    pub extra_args: String,
}

fn default_app_mode() -> String {
    "direct".to_string()
}

#[derive(Debug, Clone)]
pub struct ScannedApp {
    pub name: String,
    pub path: String,
    pub source: String,
    pub running: bool,
}

fn default_extra_args() -> String {
    "--no-proxy-server".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub rules: Vec<DomainRule>,
    pub apps: Vec<AppEntry>,
    #[serde(default = "default_true")]
    pub auto_sync_rules: bool,
    #[serde(default)]
    pub dark_mode: bool,
    #[serde(default = "default_true")]
    pub auto_restart_app: bool,
    #[serde(default = "default_true")]
    pub auto_direct_cn_apps: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct DetectedProxy {
    pub host: String,
    pub port: u16,
    pub label: String,
    pub latency_ms: f64,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub file_name: String,
    pub timestamp: u64,
    pub time_display: String,
    pub label: String,
    pub proxy_enable: bool,
    pub proxy_server: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinInetProxy {
    pub proxy_enable: bool,
    pub proxy_server: String,
    pub proxy_override: String,
    pub auto_config_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSnapshot {
    pub timestamp: u64,
    pub user_env: HashMap<String, String>,
    pub wininet: WinInetProxy,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DiagResult {
    pub host: String,
    pub port: u16,
    pub ips: Vec<String>,
    pub dns_error: String,
    pub wininet_path: String,
    pub env_path: String,
    pub proxy_server: String,
    pub proxy_port_alive: bool,
    pub proxy_port_ms: Option<f64>,
    pub direct_ok: bool,
    pub direct_ms: Option<f64>,
    pub direct_msg: String,
    pub tcp_ok: bool,
    pub tcp_ms: Option<f64>,
    pub tcp_port: u16,
    pub region_label: String,
    pub detect_basis: String,
    pub bypassed_fake_ip: bool,
    pub recommended_mode: String,
}

#[derive(Debug, Clone)]
pub struct AutoGeoResult {
    pub pattern: String,
    pub host: String,
    pub resolved_ip: String,
    pub tcp_ok: bool,
    pub tcp_ms: Option<f64>,
    pub tcp_port: u16,
    pub region_label: String,
    pub detect_basis: String,
    pub recommended_mode: String, // "direct" | "proxy"
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TcpConnInfo {
    pub process: String,
    pub pid: u32,
    pub local: String,
    pub remote: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub dest_region: String, // "中国大陆" | "海外/非大陆" | "内网/局域网" | "经本机代理" | "本机内部"
    pub state: String,
    pub route: String, // "走代理" | "直连" | "本地回环"
}

#[derive(Debug, Clone)]
pub struct AppRecommendation {
    pub mode: Option<&'static str>,
    pub short_label: String,
    pub reason: String,
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Writable per-user data directory (`%APPDATA%\NetRouteGuard\`).
/// Can be overridden by `NETROUTEGUARD_DATA_DIR` for isolated tests.
pub fn data_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("NETROUTEGUARD_DATA_DIR") {
        if !custom.is_empty() {
            let p = PathBuf::from(custom);
            let _ = fs::create_dir_all(&p);
            return p;
        }
    }
    let dir = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("NetRouteGuard"))
        .unwrap_or_else(exe_dir);
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn base_dir() -> PathBuf {
    data_dir()
}

pub fn is_installed_mode() -> bool {
    exe_dir().join("unins000.exe").exists()
}

/// Copy legacy portable data files from `src_dir` into `data_dir()` without deleting sources.
/// Only copies files that do not yet exist in `data_dir()` (or overwrites when `overwrite` is true).
pub fn migrate_legacy_data_into(
    src_dir: &Path,
    dst_dir: &Path,
    overwrite: bool,
) -> Result<usize, String> {
    if !src_dir.is_dir() {
        return Err(format!("目录不存在：{}", src_dir.display()));
    }
    if src_dir.eq(dst_dir) {
        return Ok(0);
    }
    let items: [(&str, &str); 4] = [
        ("rules_v3.json", "rules_v3.json"),
        ("geo_cache.json", "geo_cache.json"),
        ("secrets.dpapi.json", "secrets.dpapi.json"),
        ("backups/cloud_cache.enc.json", "backups/cloud_cache.enc.json"),
    ];
    let mut copied = 0usize;
    for (src_rel, dst_rel) in items {
        let s = src_dir.join(src_rel);
        let d = dst_dir.join(dst_rel);
        if !s.is_file() {
            continue;
        }
        if d.exists() && !overwrite {
            continue;
        }
        if let Some(parent) = d.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        fs::copy(&s, &d).map_err(|e| format!("复制 {} 失败: {e}", s.display()))?;
        copied += 1;
    }
    Ok(copied)
}

pub fn migrate_legacy_data_from(src_dir: &Path, overwrite: bool) -> Result<usize, String> {
    let dst = data_dir();
    migrate_legacy_data_into(src_dir, &dst, overwrite)
}

pub fn maybe_auto_migrate_legacy_data() -> usize {
    let dst_cfg = data_dir().join("rules_v3.json");
    if dst_cfg.exists() {
        return 0;
    }
    let exe = exe_dir();
    if exe == data_dir() {
        return 0;
    }
    migrate_legacy_data_from(&exe, false).unwrap_or(0)
}

pub const AUTOSTART_TASK_NAME: &str = "NetRouteGuard_AutoStart";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn autostart_task_exists() -> bool {
    let Ok(out) = Command::new("schtasks")
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    out.status.success()
}

fn build_autostart_task_xml(exe_path: &str, args: &str) -> String {
    let exe_esc = xml_escape(exe_path);
    let args_esc = xml_escape(args);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
           <RegistrationInfo>\r\n\
             <Description>NetRouteGuard elevated autostart (hidden to tray)</Description>\r\n\
           </RegistrationInfo>\r\n\
           <Triggers>\r\n\
             <LogonTrigger>\r\n\
               <Enabled>true</Enabled>\r\n\
             </LogonTrigger>\r\n\
           </Triggers>\r\n\
           <Principals>\r\n\
             <Principal id=\"Author\">\r\n\
               <LogonType>InteractiveToken</LogonType>\r\n\
               <RunLevel>HighestAvailable</RunLevel>\r\n\
             </Principal>\r\n\
           </Principals>\r\n\
           <Settings>\r\n\
             <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
             <AllowHardTerminate>true</AllowHardTerminate>\r\n\
             <StartWhenAvailable>true</StartWhenAvailable>\r\n\
             <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
             <Enabled>true</Enabled>\r\n\
             <Hidden>false</Hidden>\r\n\
             <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
           </Settings>\r\n\
           <Actions Context=\"Author\">\r\n\
             <Exec>\r\n\
               <Command>\"{exe_esc}\"</Command>\r\n\
               <Arguments>{args_esc}</Arguments>\r\n\
             </Exec>\r\n\
           </Actions>\r\n\
         </Task>\r\n"
    )
}

pub fn set_autostart_enabled(enable: bool) -> Result<String, String> {
    if !enable {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行 schtasks 失败: {e}"))?;
        if out.status.success() || !autostart_task_exists() {
            return Ok("已关闭开机自启动".to_string());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "关闭开机自启动失败（可能需要管理员权限）".to_string()
        } else {
            format!("关闭开机自启动失败：{err}")
        });
    }

    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();
    let xml = build_autostart_task_xml(&exe_str, "--start-hidden");
    let xml_path = std::env::temp_dir().join("netrouteguard_autostart_task.xml");
    // Write UTF-16LE with BOM so schtasks reliably parses Unicode usernames/paths
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&xml_path, &bytes).map_err(|e| format!("写入计划任务配置失败: {e}"))?;

    let xml_str = xml_path.to_string_lossy().to_string();
    let out = Command::new("schtasks")
        .args(["/Create", "/TN", AUTOSTART_TASK_NAME, "/XML", &xml_str, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&xml_path);

    let out = out.map_err(|e| format!("执行 schtasks 失败: {e}"))?;
    if out.status.success() {
        Ok("已开启开机自启动（提权计划任务，静默进入托盘）".to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            "创建开机自启动任务失败（请以管理员权限运行后重试）".to_string()
        } else {
            format!("创建开机自启动任务失败：{err}")
        })
    }
}

pub fn relaunch_elevated(args: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let args_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();
    let dir_w: Vec<u16> = exe_dir().as_os_str().encode_wide().chain(std::iter::once(0)).collect();

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            args_w.as_ptr(),
            dir_w.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) > 32 {
        Ok(())
    } else {
        Err("管理员提权请求被取消或失败".to_string())
    }
}

pub fn open_folder(path: &Path) {
    let _ = fs::create_dir_all(path);
    let _ = Command::new("explorer.exe")
        .arg(path)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

pub fn pick_folder(desc: &str) -> Option<String> {
    let desc_esc = desc.replace('\'', "''");
    let ps = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         Add-Type -AssemblyName System.Windows.Forms; \
         $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $d.Description = '{desc_esc}'; \
         $d.ShowNewFolderButton = $false; \
         if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.SelectedPath }}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { None } else { Some(path) }
}

pub fn pick_file(title: &str, filter: &str) -> Option<String> {
    let t_esc = title.replace('\'', "''");
    let f_esc = filter.replace('\'', "''");
    let ps = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         Add-Type -AssemblyName System.Windows.Forms; \
         $d = New-Object System.Windows.Forms.OpenFileDialog; \
         $d.Title = '{t_esc}'; \
         $d.Filter = '{f_esc}'; \
         if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.FileName }}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { None } else { Some(path) }
}

pub fn config_file() -> PathBuf {
    base_dir().join("rules.json")
}

pub fn backup_dir() -> PathBuf {
    base_dir().join("backups")
}

pub fn launcher_dir() -> PathBuf {
    base_dir().join("launchers")
}

#[allow(dead_code)]
pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn broadcast_setting_change() {
    let env_w: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut result: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            3000,
            &mut result,
        );
    }
}

pub fn refresh_wininet_settings() {
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}

pub fn get_env_vars() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for k in PROXY_ENV_KEYS {
        map.insert(k.to_string(), String::new());
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(USER_ENV_KEY, KEY_READ) {
        for (name, val) in key.enum_values().flatten() {
            let upper = name.to_uppercase();
            if PROXY_ENV_KEYS.contains(&upper.as_str()) || upper.contains("PROXY") {
                map.insert(name, val.to_string());
            }
        }
    }
    map
}

pub fn set_env_vars(values: &HashMap<String, String>) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(USER_ENV_KEY, KEY_SET_VALUE | KEY_READ)
        .map_err(|e| format!("打开注册表 Environment 失败: {e}"))?;

    for (name, val) in values {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            let _ = key.delete_value(name);
        } else {
            key.set_value(name, &trimmed)
                .map_err(|e| format!("写入环境变量 {name} 失败: {e}"))?;
        }
    }
    broadcast_setting_change();
    Ok(())
}

pub fn get_wininet_proxy() -> WinInetProxy {
    let mut info = WinInetProxy::default();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(INTERNET_SETTINGS_KEY, KEY_READ) {
        let enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        info.proxy_enable = enable != 0;
        info.proxy_server = key.get_value("ProxyServer").unwrap_or_default();
        info.proxy_override = key.get_value("ProxyOverride").unwrap_or_default();
        info.auto_config_url = key.get_value("AutoConfigURL").unwrap_or_default();
    }
    info
}

pub fn set_wininet_proxy(info: &WinInetProxy, update_pac: bool) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(INTERNET_SETTINGS_KEY, KEY_SET_VALUE | KEY_READ)
        .map_err(|e| format!("打开 Internet Settings 失败: {e}"))?;

    let enable_val: u32 = if info.proxy_enable { 1 } else { 0 };
    key.set_value("ProxyEnable", &enable_val)
        .map_err(|e| format!("设置 ProxyEnable 失败: {e}"))?;
    key.set_value("ProxyServer", &info.proxy_server.trim())
        .map_err(|e| format!("设置 ProxyServer 失败: {e}"))?;
    key.set_value("ProxyOverride", &info.proxy_override.trim())
        .map_err(|e| format!("设置 ProxyOverride 失败: {e}"))?;

    if update_pac {
        let pac = info.auto_config_url.trim();
        if pac.is_empty() {
            let _ = key.delete_value("AutoConfigURL");
        } else {
            key.set_value("AutoConfigURL", &pac)
                .map_err(|e| format!("设置 AutoConfigURL 失败: {e}"))?;
        }
    }

    refresh_wininet_settings();
    Ok(())
}

pub fn load_config() -> AppConfig {
    let path = config_file();
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&text) {
            return cfg;
        }
    }
    let default_cfg = AppConfig {
        rules: vec![DomainRule {
            pattern: "nas.example.com".to_string(),
            mode: "direct".to_string(),
            note: "示例：内网/NAS 直连".to_string(),
        }],
        apps: vec![],
        auto_sync_rules: true,
        dark_mode: false,
        auto_restart_app: true,
        auto_direct_cn_apps: true,
    };
    let _ = save_config(&default_cfg);
    default_cfg
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(config_file(), json).map_err(|e| format!("保存配置失败: {e}"))
}

pub fn create_backup(label: &str) -> Result<PathBuf, String> {
    let dir = backup_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("backup_{ts}_{label}.json"));
    let snap = BackupSnapshot {
        timestamp: ts,
        user_env: get_env_vars(),
        wininet: get_wininet_proxy(),
    };
    let json = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(path)
}

pub fn restore_backup(path: &Path) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let snap: BackupSnapshot = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    set_env_vars(&snap.user_env)?;
    set_wininet_proxy(&snap.wininet, true)?;
    Ok(())
}

pub fn extract_host_port(target: &str) -> (String, u16) {
    let mut s = target.trim().to_string();
    if s.is_empty() {
        return (String::new(), 0);
    }
    let mut default_port = 443u16;
    if let Some(idx) = s.find("://") {
        let scheme = &s[..idx].to_lowercase();
        if scheme == "http" {
            default_port = 80;
        }
        s = s[idx + 3..].to_string();
    }
    if let Some(idx) = s.find('/') {
        s = s[..idx].to_string();
    }
    if let Some(idx) = s.rfind('@') {
        s = s[idx + 1..].to_string();
    }
    if let Some(idx) = s.rfind(':') {
        if let Ok(p) = s[idx + 1..].parse::<u16>() {
            return (s[..idx].to_string(), p);
        }
    }
    (s, default_port)
}

pub fn parse_proxy_host_port(proxy_str: &str) -> (String, u16) {
    let mut s = proxy_str.trim().to_string();
    if s.is_empty() {
        return ("127.0.0.1".to_string(), 7897);
    }
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    if s.contains('=') {
        if let Some(first) = s.split(';').next() {
            if let Some((_, rhs)) = first.split_once('=') {
                s = rhs.to_string();
            }
        }
    }
    if let Some(idx) = s.find('/') {
        s = s[..idx].to_string();
    }
    if let Some(idx) = s.rfind(':') {
        if let Ok(p) = s[idx + 1..].parse::<u16>() {
            return (s[..idx].to_string(), p);
        }
    }
    (s, 7897)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_lowercase();
    let p = pattern.trim().to_lowercase();
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if p == "<local>" {
        return !h.contains('.');
    }
    if p.contains('*') {
        return wildcard_match(&p, &h);
    }
    if let Some(stripped) = p.strip_prefix('.') {
        return h == stripped || h.ends_with(&p);
    }
    h == p || h.ends_with(&format!(".{p}"))
}

pub fn matches_bypass_list(host: &str, list_str: &str, sep: char) -> Option<String> {
    for token in list_str.split(sep) {
        let t = token.trim();
        if !t.is_empty() && match_pattern(host, t) {
            return Some(t.to_string());
        }
    }
    None
}

pub fn sync_rules_to_system(rules: &[DomainRule]) -> Result<(String, String), String> {
    let _ = create_backup("auto_before_sync");
    let mut env = get_env_vars();
    let mut wininet = get_wininet_proxy();

    let mut no_proxy_items: Vec<String> = env
        .get("NO_PROXY")
        .cloned()
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut override_items: Vec<String> = wininet
        .proxy_override
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let proxy_set: HashSet<String> = rules
        .iter()
        .filter(|r| r.mode == "proxy")
        .map(|r| r.pattern.trim().to_lowercase())
        .collect();

    no_proxy_items.retain(|x| !proxy_set.contains(&x.to_lowercase()));
    override_items.retain(|x| !proxy_set.contains(&x.to_lowercase()));

    let mut no_proxy_lower: HashSet<String> = no_proxy_items.iter().map(|s| s.to_lowercase()).collect();
    let mut override_lower: HashSet<String> = override_items.iter().map(|s| s.to_lowercase()).collect();

    for rule in rules.iter().filter(|r| r.mode == "direct") {
        let pat = rule.pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let lower = pat.to_lowercase();
        if !no_proxy_lower.contains(&lower) {
            no_proxy_items.push(pat.to_string());
            no_proxy_lower.insert(lower.clone());
        }
        if !override_lower.contains(&lower) {
            if let Some(pos) = override_items.iter().position(|v| v.eq_ignore_ascii_case("<local>")) {
                override_items.insert(pos, pat.to_string());
            } else {
                override_items.push(pat.to_string());
            }
            override_lower.insert(lower);
        }
    }

    let new_no_proxy = no_proxy_items.join(",");
    let new_override = override_items.join(";");

    env.insert("NO_PROXY".to_string(), new_no_proxy.clone());
    set_env_vars(&env)?;

    wininet.proxy_override = new_override.clone();
    set_wininet_proxy(&wininet, false)?;

    Ok((new_no_proxy, new_override))
}

pub fn tcp_probe(host: &str, port: u16, timeout_ms: u64) -> (bool, Option<f64>, String) {
    let addr_str = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = match addr_str.to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => return (false, None, format!("地址解析失败: {e}")),
    };
    let Some(first) = addrs.first() else {
        return (false, None, "无可用 IP".to_string());
    };
    let t0 = Instant::now();
    match TcpStream::connect_timeout(first, Duration::from_millis(timeout_ms)) {
        Ok(_) => {
            let ms = (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
            (true, Some(ms), "连接成功".to_string())
        }
        Err(e) => (false, None, e.to_string()),
    }
}

pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

pub fn is_china_mainland_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let val = u32::from(v4);
    let ranges = crate::cn_cidrs::CN_IPV4_RANGES;
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    if idx == 0 {
        return false;
    }
    let (start, end) = ranges[idx - 1];
    val >= start && val <= end
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn is_lan_pattern(pattern: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    if matches!(p.as_str(), "localhost" | "<local>" | "127.0.0.1" | "::1")
        || p.ends_with(".local")
        || p.ends_with(".lan")
        || p.ends_with(".internal")
        || p.ends_with(".home.arpa")
        || p.starts_with("127.")
        || p.starts_with("10.")
        || p.starts_with("192.168.")
    {
        return true;
    }
    if let Some(rest) = p.strip_prefix("172.") {
        if let Some((second, _)) = rest.split_once('.') {
            if let Ok(num) = second.parse::<u8>() {
                if (16..=31).contains(&num) {
                    return true;
                }
            }
        }
    }
    if let Ok(ip) = p.parse::<IpAddr>() {
        return is_private_or_loopback_ip(ip);
    }
    false
}

pub fn is_cn_tld(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_lowercase();
    h == "cn"
        || h.ends_with(".cn")
        || h.ends_with(".xn--fiqs8s") // .中国
        || h.ends_with(".xn--55qx5d") // .公司
        || h.ends_with(".xn--io0a7i") // .网络
        || h.ends_with(".中国")
        || h.ends_with(".公司")
        || h.ends_with(".网络")
}

pub fn normalize_probe_host(pattern: &str) -> String {
    let raw = pattern.trim();
    if raw.is_empty() {
        return String::new();
    }
    let (mut host, _) = extract_host_port(raw);
    while let Some(stripped) = host.strip_prefix("*.") {
        host = stripped.to_string();
    }
    if let Some(stripped) = host.strip_prefix('.') {
        host = stripped.to_string();
    }
    host.trim_matches('*').trim().to_string()
}

pub fn build_dns_a_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < buf.len() {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

pub fn parse_dns_a_response(buf: &[u8], expected_tx_id: u16) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if tx_id != expected_tx_id {
        return out;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, pos) else {
            return out;
        };
        if next + 4 > buf.len() {
            return out;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        if next + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlength = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > buf.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                buf[rdata_start],
                buf[rdata_start + 1],
                buf[rdata_start + 2],
                buf[rdata_start + 3],
            );
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        pos = rdata_end;
    }
    out
}

fn udp_dns_query_a(host: &str, dns_server: &str, timeout_ms: u64) -> Vec<Ipv4Addr> {
    let tx_id: u16 = 0x5247 ^ (host.len() as u16);
    let Some(query) = build_dns_a_query(host, tx_id) else {
        return Vec::new();
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let timeout = Some(Duration::from_millis(timeout_ms));
    let _ = sock.set_read_timeout(timeout);
    let _ = sock.set_write_timeout(timeout);
    if sock.send_to(&query, dns_server).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return Vec::new();
    };
    parse_dns_a_response(&buf[..n], tx_id)
}

pub fn resolve_real_ipv4s(host: &str) -> (Vec<String>, bool, String) {
    let mut sys_ips = Vec::new();
    let mut dns_error = String::new();
    let mut saw_fake_ip = false;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return (vec![ip.to_string()], is_fake_ip(ip), String::new());
    }

    match format!("{host}:443").to_socket_addrs() {
        Ok(iter) => {
            let mut seen = HashSet::new();
            for sa in iter {
                let ip = sa.ip();
                if is_private_or_loopback_ip(ip) {
                    let s = ip.to_string();
                    if seen.insert(s.clone()) {
                        sys_ips.push(s);
                    }
                } else if is_fake_ip(ip) {
                    saw_fake_ip = true;
                } else {
                    let s = ip.to_string();
                    if seen.insert(s.clone()) {
                        sys_ips.push(s);
                    }
                }
            }
        }
        Err(e) => dns_error = e.to_string(),
    }

    let has_real_v4 = sys_ips
        .iter()
        .any(|s| s.parse::<Ipv4Addr>().is_ok());

    if has_real_v4 && !saw_fake_ip {
        return (sys_ips, false, String::new());
    }

    // Fallback or Anti-Fake-IP lookup via public domestic UDP DNS (AliDNS / DNSPod)
    let mut direct_v4s = udp_dns_query_a(host, "223.5.5.5:53", 700);
    if direct_v4s.is_empty() {
        direct_v4s = udp_dns_query_a(host, "119.29.29.29:53", 700);
    }
    if direct_v4s.is_empty() && !host.starts_with("www.") && host.matches('.').count() == 1 {
        let www = format!("www.{host}");
        direct_v4s = udp_dns_query_a(&www, "223.5.5.5:53", 700);
        if direct_v4s.is_empty() {
            direct_v4s = udp_dns_query_a(&www, "119.29.29.29:53", 700);
        }
    }

    if !direct_v4s.is_empty() {
        let list: Vec<String> = direct_v4s
            .into_iter()
            .filter(|ip| !is_fake_ip(IpAddr::V4(*ip)))
            .map(|ip| ip.to_string())
            .collect();
        if !list.is_empty() {
            return (list, saw_fake_ip, String::new());
        }
    }

    (sys_ips, saw_fake_ip, dns_error)
}

pub fn tcping_target(target_ip_or_host: &str, preferred_port: u16, timeout_ms: u64) -> (bool, Option<f64>, u16) {
    let first_port = if preferred_port == 0 { 443 } else { preferred_port };
    let (ok, ms, _) = tcp_probe(target_ip_or_host, first_port, timeout_ms);
    if ok {
        return (true, ms, first_port);
    }
    if first_port == 443 {
        let (ok80, ms80, _) = tcp_probe(target_ip_or_host, 80, timeout_ms);
        if ok80 {
            return (true, ms80, 80);
        }
    }
    (false, None, first_port)
}

pub fn classify_ip_region(ip_str: &str) -> (String, String) {
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        if is_private_or_loopback_ip(ip) {
            return ("内网/本地 IP".to_string(), "direct".to_string());
        }
        if is_china_mainland_ip(ip) {
            return ("中国大陆 IP".to_string(), "direct".to_string());
        }
        return ("非中国大陆 IP (海外)".to_string(), "proxy".to_string());
    }
    ("未知归属".to_string(), "proxy".to_string())
}

fn classify_target_region(
    host: &str,
    preferred_ip: Option<&str>,
    bypassed_fake_ip: bool,
) -> (String, String, String) {
    if let Some(ip_str) = preferred_ip {
        let (label, mode) = classify_ip_region(ip_str);
        let basis = if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if is_private_or_loopback_ip(ip) {
                "内网 IP 段命中".to_string()
            } else if is_china_mainland_ip(ip) {
                if bypassed_fake_ip {
                    "穿透 Fake-IP 查得大陆 IP".to_string()
                } else {
                    "离线大陆 IP 库命中".to_string()
                }
            } else if is_cn_tld(host) {
                return (
                    "中国 .cn 域名".to_string(),
                    "direct".to_string(),
                    "中国顶级域 .cn 规则".to_string(),
                );
            } else if bypassed_fake_ip {
                "穿透 Fake-IP 查得海外 IP".to_string()
            } else {
                "非大陆 IP 网段".to_string()
            }
        } else {
            "未知 IP 格式".to_string()
        };
        (label, mode, basis)
    } else if is_cn_tld(host) {
        (
            "中国 .cn 域名".to_string(),
            "direct".to_string(),
            "中国顶级域 .cn 规则".to_string(),
        )
    } else {
        (
            "DNS 未解析 (默认建议走代理)".to_string(),
            "proxy".to_string(),
            "DNS 无法解析真实 IP".to_string(),
        )
    }
}

pub fn auto_check_ip_region(target: &str) -> AutoGeoResult {
    let pattern = target.trim().to_string();
    if is_lan_pattern(&pattern) {
        return AutoGeoResult {
            host: normalize_probe_host(&pattern),
            pattern,
            resolved_ip: "内网网段".to_string(),
            tcp_ok: false,
            tcp_ms: None,
            tcp_port: 0,
            region_label: "内网/局域网".to_string(),
            detect_basis: "内网规则直接匹配".to_string(),
            recommended_mode: "direct".to_string(),
        };
    }

    let (_, parsed_port) = extract_host_port(&pattern);
    let probe_host = normalize_probe_host(&pattern);
    if probe_host.is_empty() {
        return AutoGeoResult {
            pattern,
            host: String::new(),
            resolved_ip: String::new(),
            tcp_ok: false,
            tcp_ms: None,
            tcp_port: 0,
            region_label: "无效域名".to_string(),
            detect_basis: "输入格式无效".to_string(),
            recommended_mode: "proxy".to_string(),
        };
    }

    let (ips, bypassed_fake_ip, _) = resolve_real_ipv4s(&probe_host);
    let preferred_ip = ips
        .iter()
        .find(|s| s.parse::<Ipv4Addr>().is_ok())
        .or_else(|| ips.first())
        .cloned()
        .unwrap_or_default();

    let (region_label, recommended_mode, detect_basis) = classify_target_region(
        &probe_host,
        if preferred_ip.is_empty() {
            None
        } else {
            Some(preferred_ip.as_str())
        },
        bypassed_fake_ip,
    );

    let probe_target = if preferred_ip.is_empty() {
        probe_host.as_str()
    } else {
        preferred_ip.as_str()
    };
    let port = if parsed_port == 0 { 443 } else { parsed_port };
    let (tcp_ok, tcp_ms, tcp_port) = if preferred_ip.is_empty() {
        (false, None, port)
    } else {
        tcping_target(probe_target, port, 1200)
    };

    AutoGeoResult {
        pattern,
        host: probe_host,
        resolved_ip: preferred_ip,
        tcp_ok,
        tcp_ms,
        tcp_port,
        region_label,
        detect_basis,
        recommended_mode,
    }
}

pub fn auto_check_batch(patterns: Vec<String>) -> Vec<AutoGeoResult> {
    let mut results = Vec::with_capacity(patterns.len());
    for chunk in patterns.chunks(8) {
        let handles: Vec<_> = chunk
            .iter()
            .map(|p| {
                let pat = p.clone();
                std::thread::spawn(move || auto_check_ip_region(&pat))
            })
            .collect();
        for h in handles {
            if let Ok(r) = h.join() {
                results.push(r);
            }
        }
    }
    results
}

pub fn diagnose_target(target: &str) -> DiagResult {
    let (host, port) = extract_host_port(target);
    let probe_host = normalize_probe_host(target);
    let effective_host = if host.is_empty() { probe_host.clone() } else { host };
    let effective_port = if port == 0 { 443 } else { port };

    let env = get_env_vars();
    let wininet = get_wininet_proxy();

    let (ips, bypassed_fake_ip, dns_error) = if is_lan_pattern(target) {
        (vec![effective_host.clone()], false, String::new())
    } else {
        resolve_real_ipv4s(&effective_host)
    };

    let no_proxy_match = matches_bypass_list(
        &effective_host,
        env.get("NO_PROXY").map(|s| s.as_str()).unwrap_or(""),
        ',',
    );
    let override_match = matches_bypass_list(&effective_host, &wininet.proxy_override, ';');

    let proxy_server = if !wininet.proxy_server.is_empty() {
        wininet.proxy_server.clone()
    } else {
        env.get("HTTPS_PROXY")
            .filter(|s| !s.is_empty())
            .or_else(|| env.get("HTTP_PROXY").filter(|s| !s.is_empty()))
            .cloned()
            .unwrap_or_default()
    };
    let (proxy_host, proxy_port) = parse_proxy_host_port(&proxy_server);

    let wininet_path = if !wininet.proxy_enable {
        "直连 (系统代理未开启)".to_string()
    } else if let Some(ref m) = override_match {
        format!("直连 (命中 ProxyOverride: {m})")
    } else {
        format!("走代理 ({proxy_server})")
    };

    let env_proxy_val = env
        .get("HTTPS_PROXY")
        .filter(|s| !s.is_empty())
        .or_else(|| env.get("HTTP_PROXY").filter(|s| !s.is_empty()))
        .or_else(|| env.get("ALL_PROXY").filter(|s| !s.is_empty()))
        .cloned();

    let env_path = match env_proxy_val {
        None => "直连 (未设置代理环境变量)".to_string(),
        Some(val) => {
            if let Some(ref m) = no_proxy_match {
                format!("直连 (命中 NO_PROXY: {m})")
            } else {
                format!("走代理 ({val})")
            }
        }
    };

    let preferred_ip = ips
        .iter()
        .find(|s| s.parse::<Ipv4Addr>().is_ok())
        .or_else(|| ips.first());
    let probe_target = preferred_ip
        .map(|s| s.as_str())
        .unwrap_or(effective_host.as_str());

    let (direct_ok, direct_ms, direct_msg) = tcp_probe(probe_target, effective_port, 1600);
    let (proxy_port_alive, proxy_port_ms, _) = tcp_probe(&proxy_host, proxy_port, 800);
    let (tcp_ok, tcp_ms, tcp_port) = if direct_ok {
        (true, direct_ms, effective_port)
    } else {
        tcping_target(probe_target, effective_port, 1200)
    };

    let (region_label, recommended_mode, detect_basis) = if is_lan_pattern(target) {
        (
            "内网/局域网".to_string(),
            "direct".to_string(),
            "内网规则直接匹配".to_string(),
        )
    } else {
        classify_target_region(
            &effective_host,
            preferred_ip.map(|s| s.as_str()),
            bypassed_fake_ip,
        )
    };

    DiagResult {
        host: effective_host,
        port: effective_port,
        ips,
        dns_error,
        wininet_path,
        env_path,
        proxy_server,
        proxy_port_alive,
        proxy_port_ms,
        direct_ok,
        direct_ms,
        direct_msg,
        tcp_ok,
        tcp_ms,
        tcp_port,
        region_label,
        detect_basis,
        bypassed_fake_ip,
        recommended_mode,
    }
}

fn get_process_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let out = Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split("\",\"").collect();
            if parts.len() >= 2 {
                let name = parts[0].trim_start_matches('"').to_string();
                if let Ok(pid) = parts[1].trim_end_matches('"').parse::<u32>() {
                    map.insert(pid, name);
                }
            }
        }
    }
    map
}

pub fn get_active_connections(proxy_host: &str, proxy_port: u16) -> Vec<TcpConnInfo> {
    let proc_map = get_process_map();
    let mut conns = Vec::new();
    let out = Command::new("netstat")
        .args(["-ano", "-p", "TCP"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(o) = out else {
        return conns;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 || parts[0] != "TCP" {
            continue;
        }
        let (local_addr, remote_addr, state, pid_str) = (parts[1], parts[2], parts[3], parts[4]);
        if !matches!(state, "ESTABLISHED" | "SYN_SENT" | "CLOSE_WAIT") {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_name = proc_map.get(&pid).cloned().unwrap_or_else(|| format!("PID:{pid}"));

        let (r_host_raw, r_port) = match remote_addr.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap_or(0)),
            None => (remote_addr, 0),
        };
        let r_host = r_host_raw.trim_start_matches('[').trim_end_matches(']');

        let is_loopback = matches!(r_host, "127.0.0.1" | "::1" | "0.0.0.0" | "::")
            || r_host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);

        let is_proxy_host = !proxy_host.is_empty() && r_host.eq_ignore_ascii_case(proxy_host);

        let route = if r_port == proxy_port && (is_loopback || is_proxy_host) {
            "走代理"
        } else if is_loopback {
            "本地回环"
        } else {
            "直连"
        };

        let dest_region = if route == "走代理" {
            "经本机代理"
        } else if route == "本地回环" {
            "本机内部"
        } else if let Ok(ip) = r_host.parse::<IpAddr>() {
            if is_private_or_loopback_ip(ip) {
                "内网/局域网"
            } else if is_china_mainland_ip(ip) {
                "中国大陆"
            } else if is_fake_ip(ip) {
                "经本机代理"
            } else {
                "海外/非大陆"
            }
        } else {
            "海外/非大陆"
        };

        conns.push(TcpConnInfo {
            process: proc_name,
            pid,
            local: local_addr.to_string(),
            remote: remote_addr.to_string(),
            dest_ip: r_host.to_string(),
            dest_port: r_port,
            dest_region: dest_region.to_string(),
            state: state.to_string(),
            route: route.to_string(),
        });
    }
    conns
}

pub fn is_process_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {image_name}");
    let out = Command::new("tasklist")
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(o) = out else {
        return false;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    let prefix = format!("\"{}\"", image_name.to_lowercase());
    text.lines()
        .any(|line| line.trim().to_lowercase().starts_with(&prefix))
}

pub fn app_companion_domains(proc_name: &str) -> Vec<&'static str> {
    let stem = proc_name
        .trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_lowercase();
    match stem.as_str() {
        "qq" | "qqnt" | "tim" => vec!["*.qq.com", "*.gtimg.cn", "*.qpic.cn", "*.qlogo.cn"],
        "wechat" | "wechatappex" | "weixin" => {
            vec!["*.weixin.qq.com", "*.wx.qq.com", "*.wechat.com", "*.qpic.cn", "*.qq.com"]
        }
        "dingtalk" => vec!["*.dingtalk.com", "*.alicdn.com"],
        "feishu" | "lark" => vec!["*.feishu.cn", "*.larkoffice.com", "*.byteimg.com"],
        "baidunetdisk" => vec!["*.baidu.com", "*.baidupcs.com"],
        "cloudmusic" => vec!["*.163.com", "*.126.net", "*.music.126.net"],
        "qqmusic" => vec!["*.y.qq.com", "*.qq.com", "*.gtimg.cn"],
        "wps" | "wpsoffice" => vec!["*.wps.cn", "*.wpscdn.cn"],
        _ => Vec::new(),
    }
}

pub fn is_proxy_client_process(proc_name: &str) -> bool {
    let stem = proc_name
        .trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_lowercase();
    matches!(
        stem.as_str(),
        "clash"
            | "clash-verge"
            | "clash-verge-service"
            | "mihomo"
            | "verge-mihomo"
            | "v2ray"
            | "v2rayn"
            | "xray"
            | "sing-box"
            | "nekobox"
            | "nekoray"
            | "shadowsocks"
            | "hysteria"
            | "flclash"
            | "sparkle"
    )
}

pub fn is_windows_system_process(proc_name: &str) -> bool {
    let stem = proc_name
        .trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_lowercase();
    stem.starts_with("pid:")
        || matches!(
            stem.as_str(),
            "system"
                | "svchost"
                | "lsass"
                | "services"
                | "wininit"
                | "csrss"
                | "smss"
                | "dwm"
                | "searchhost"
                | "runtimebroker"
                | "sihost"
                | "taskhostw"
                | "widgets"
                | "widgetservice"
                | "msedgewebview2"
                | "smartscreen"
                | "spoolsv"
                | "textinputhost"
        )
}

pub fn is_known_domestic_app(proc_name: &str) -> bool {
    if !app_companion_domains(proc_name).is_empty() {
        return true;
    }
    let stem = proc_name
        .trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_lowercase();
    matches!(
        stem.as_str(),
        "awesun"
            | "sunloginclient"
            | "todesk"
            | "qoder cn"
            | "qoder"
            | "workbuddy-app"
            | "workbuddy"
            | "palminputservice"
            | "sogou"
            | "wechat"
            | "wechatappex"
            | "weixin"
            | "qq"
            | "qqnt"
            | "tim"
            | "dingtalk"
            | "feishu"
            | "lark"
            | "baidunetdisk"
            | "cloudmusic"
            | "qqmusic"
            | "bilibili"
            | "wps"
            | "wpsoffice"
            | "douyin"
            | "kugou"
            | "kwmusic"
            | "xunlei"
            | "thunder"
            | "youdao"
            | "alibaba"
            | "aliworkbench"
    )
}

pub fn is_known_overseas_app(proc_name: &str) -> bool {
    let stem = proc_name
        .trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_lowercase();
    matches!(
        stem.as_str(),
        "telegram"
            | "discord"
            | "slack"
            | "spotify"
            | "claude"
            | "chatgpt"
            | "cursor"
            | "antigravity"
            | "steam"
            | "epicgameslauncher"
            | "copilot"
            | "obsidian"
            | "notion"
            | "zoom"
            | "whatsapp"
            | "signal"
    )
}

pub fn recommend_app_route(
    proc_name: &str,
    cn_cnt: usize,
    lan_cnt: usize,
    overseas_cnt: usize,
    proxy_cnt: usize,
) -> AppRecommendation {
    if is_proxy_client_process(proc_name) {
        return AppRecommendation {
            mode: None,
            short_label: "代理软件本身".to_string(),
            reason: "代理客户端本身无需分流，避免回环".to_string(),
        };
    }
    if overseas_cnt > 0 && overseas_cnt >= cn_cnt {
        return AppRecommendation {
            mode: Some("proxy"),
            short_label: "推荐走代理".to_string(),
            reason: format!("检测到 {overseas_cnt} 条海外目的地流量"),
        };
    }
    if (cn_cnt + lan_cnt) > 0 && overseas_cnt == 0 {
        return AppRecommendation {
            mode: Some("direct"),
            short_label: "推荐直连".to_string(),
            reason: "流量目的地均在中国大陆/内网，默认建议直连".to_string(),
        };
    }
    if overseas_cnt > 0 && cn_cnt > overseas_cnt {
        return AppRecommendation {
            mode: Some("direct"),
            short_label: "国内为主 · 建议直连".to_string(),
            reason: format!("国内 {cn_cnt} 条 / 海外 {overseas_cnt} 条，可直连或按域名分流"),
        };
    }
    if proxy_cnt > 0 && is_known_domestic_app(proc_name) {
        return AppRecommendation {
            mode: Some("direct"),
            short_label: "推荐直连".to_string(),
            reason: "国产常用应用当前走代理，建议切回直连".to_string(),
        };
    }
    if proxy_cnt > 0 && is_known_overseas_app(proc_name) {
        return AppRecommendation {
            mode: Some("proxy"),
            short_label: "推荐走代理".to_string(),
            reason: "海外/国际应用，建议保持走代理".to_string(),
        };
    }
    if proxy_cnt > 0 {
        return AppRecommendation {
            mode: None,
            short_label: "当前经代理转发".to_string(),
            reason: "流量正经由代理端口转发".to_string(),
        };
    }
    AppRecommendation {
        mode: None,
        short_label: "仅本机通信".to_string(),
        reason: "无外网连接".to_string(),
    }
}

fn read_dns_name(buf: &[u8], start: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumps = 0usize;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return if labels.is_empty() {
                None
            } else {
                Some(labels.join("."))
            };
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() || jumps >= 16 {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let end = pos.checked_add(1 + len as usize)?;
        if end > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..end]).to_string());
        pos = end;
    }
    None
}

fn build_dns_ptr_query(ip: Ipv4Addr, tx_id: u16) -> Option<Vec<u8>> {
    let [a, b, c, d] = ip.octets();
    let ptr_host = format!("{d}.{c}.{b}.{a}.in-addr.arpa");
    let mut pkt = build_dns_a_query(&ptr_host, tx_id)?;
    let len = pkt.len();
    if len >= 4 {
        pkt[len - 4..len - 2].copy_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR (12)
    }
    Some(pkt)
}

pub fn parse_dns_ptr_response(buf: &[u8], expected_tx_id: u16) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(buf, pos)?;
        if next + 4 > buf.len() {
            return None;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let next = skip_dns_name(buf, pos)?;
        if next + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlength = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > buf.len() {
            break;
        }
        if rtype == 12 && rclass == 1 {
            if let Some(name) = read_dns_name(buf, rdata_start) {
                return Some(name);
            }
        }
        pos = rdata_end;
    }
    None
}

pub fn resolve_ptr_batch(ips: Vec<String>) -> HashMap<String, String> {
    let mut handles = Vec::new();
    for (idx, ip_str) in ips.into_iter().take(16).enumerate() {
        handles.push(std::thread::spawn(move || {
            let Ok(v4) = ip_str.parse::<Ipv4Addr>() else {
                return None;
            };
            let tx_id: u16 = 0x7100 ^ (idx as u16);
            let query = build_dns_ptr_query(v4, tx_id)?;
            let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
            let to = Some(Duration::from_millis(350));
            let _ = sock.set_read_timeout(to);
            let _ = sock.set_write_timeout(to);
            sock.send_to(&query, "223.5.5.5:53").ok()?;
            let mut buf = [0u8; 512];
            let (n, _) = sock.recv_from(&mut buf).ok()?;
            let host = parse_dns_ptr_response(&buf[..n], tx_id)?;
            Some((ip_str, host))
        }));
    }
    let mut map = HashMap::new();
    for h in handles {
        if let Ok(Some((ip, host))) = h.join() {
            map.insert(ip, host);
        }
    }
    map
}

pub fn is_non_relaunchable_subprocess(proc_name: &str) -> bool {
    let lower = proc_name.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "wechatappex.exe"
            | "widgets.exe"
            | "widgetservice.exe"
            | "svchost.exe"
            | "searchhost.exe"
            | "runtimebroker.exe"
            | "palminputservice.exe"
            | "textinputhost.exe"
    )
}

pub fn launch_app_with_mode(
    exe_path: &str,
    mode: &str,
    extra_args: &str,
    proxy_server: &str,
    kill_existing: bool,
) -> Result<String, String> {
    let p = Path::new(exe_path);
    if !p.exists() {
        return Err(format!("找不到程序: {exe_path}"));
    }
    let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("app.exe");

    if kill_existing {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/IM", file_name])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        for _ in 0..12 {
            if !is_process_running(file_name) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    let mut cmd = Command::new(p);
    if let Some(parent) = p.parent() {
        cmd.current_dir(parent);
    }

    if mode == "proxy" {
        let srv = if proxy_server.trim().is_empty() {
            "127.0.0.1:7897"
        } else {
            proxy_server.trim()
        };
        let proxy_url = if srv.contains("://") {
            srv.to_string()
        } else {
            format!("http://{srv}")
        };
        cmd.env("HTTP_PROXY", &proxy_url);
        cmd.env("HTTPS_PROXY", &proxy_url);
        cmd.env("ALL_PROXY", &proxy_url);
        cmd.env("http_proxy", &proxy_url);
        cmd.env("https_proxy", &proxy_url);
        cmd.env("all_proxy", &proxy_url);
        cmd.env("NO_PROXY", "127.0.0.1,localhost,::1");
        cmd.arg(format!("--proxy-server={srv}"));
    } else {
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            cmd.env_remove(k);
        }
        cmd.env("NO_PROXY", "*");
        cmd.env("no_proxy", "*");
        let mut has_no_proxy_arg = false;
        let mut has_bypass_arg = false;
        for arg in extra_args.split_whitespace() {
            if arg.eq_ignore_ascii_case("--no-proxy-server") {
                has_no_proxy_arg = true;
            }
            if arg.to_ascii_lowercase().starts_with("--proxy-bypass-list") {
                has_bypass_arg = true;
            }
            cmd.arg(arg);
        }
        if has_no_proxy_arg && !has_bypass_arg {
            cmd.arg("--proxy-bypass-list=*");
        }
    }

    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    let mode_label = if mode == "proxy" { "代理模式" } else { "直连模式" };

    cmd.spawn()
        .map(|_| format!("已以{mode_label}启动 {file_name}"))
        .map_err(|e| format!("启动失败: {e}"))
}

pub fn create_mode_shortcut(
    name: &str,
    exe_path: &str,
    mode: &str,
    extra_args: &str,
    proxy_server: &str,
) -> Result<PathBuf, String> {
    let dir = launcher_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let is_proxy = mode == "proxy";
    let tag = if is_proxy { "代理版" } else { "直连版" };
    let safe_name: String = name
        .trim()
        .chars()
        .map(|c| if "\\/:*?\"<>|".contains(c) { '_' } else { c })
        .collect();
    let safe_name = if safe_name.is_empty() { "App".to_string() } else { safe_name };
    let bat_path = dir.join(format!("{safe_name}_{tag}.bat"));

    let bat = if is_proxy {
        let srv = if proxy_server.trim().is_empty() {
            "127.0.0.1:7897"
        } else {
            proxy_server.trim()
        };
        let proxy_url = if srv.contains("://") {
            srv.to_string()
        } else {
            format!("http://{srv}")
        };
        format!(
            "@echo off\r\n\
             set HTTP_PROXY={proxy_url}\r\n\
             set HTTPS_PROXY={proxy_url}\r\n\
             set ALL_PROXY={proxy_url}\r\n\
             set NO_PROXY=127.0.0.1,localhost,::1\r\n\
             start \"\" \"{exe_path}\" --proxy-server={srv}\r\n"
        )
    } else {
        format!(
            "@echo off\r\n\
             set HTTP_PROXY=\r\n\
             set HTTPS_PROXY=\r\n\
             set ALL_PROXY=\r\n\
             set http_proxy=\r\n\
             set https_proxy=\r\n\
             set all_proxy=\r\n\
             set NO_PROXY=*\r\n\
             start \"\" \"{exe_path}\" {extra_args}\r\n"
        )
    };
    fs::write(&bat_path, bat).map_err(|e| e.to_string())?;

    let desktop = std::env::var("USERPROFILE")
        .map(|u| PathBuf::from(u).join("Desktop"))
        .unwrap_or_else(|_| dir.clone());
    let lnk_path = desktop.join(format!("{safe_name} ({tag}).lnk"));

    let esc = |s: &str| s.replace('\'', "''");
    let lnk_s = esc(&lnk_path.display().to_string());
    let bat_s = esc(&bat_path.display().to_string());
    let exe_s = esc(exe_path);

    let ps = format!(
        "$W = New-Object -ComObject WScript.Shell; \
         $S = $W.CreateShortcut('{lnk_s}'); \
         $S.TargetPath = '{bat_s}'; \
         $S.IconLocation = '{exe_s},0'; \
         $S.WindowStyle = 7; \
         $S.Save()"
    );
    Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("创建快捷方式失败: {e}"))?;

    Ok(lnk_path)
}

pub fn scan_local_apps() -> Vec<ScannedApp> {
    let ps_script = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$seen = @{}
$runningSet = @{}
function Add-App($name, $path, $src, $run) {
    if (-not $path) { return }
    $p = $path.Trim().Trim('"')
    if ($p -match '^(.+?\.exe)\b') { $p = $matches[1] } else { return }
    if ($p -like 'C:\Windows\*') { return }
    $leaf = [System.IO.Path]::GetFileName($p).ToLower()
    if ($leaf -match '^(unins|uninstall|setup|update|updater|crashreporter).*\.exe$') { return }
    if (-not (Test-Path $p)) { return }
    $key = $p.ToLower()
    if ($seen.ContainsKey($key)) {
        if ($run) { $seen[$key].Running = $true }
        return
    }
    $n = if ($name) { $name.Trim() } else { [System.IO.Path]::GetFileNameWithoutExtension($p) }
    $seen[$key] = [PSCustomObject]@{ Name=$n; Path=$p; Source=$src; Running=$run }
}

Get-Process | Where-Object { $_.Path } | ForEach-Object {
    $runningSet[$_.Path.ToLower()] = $true
    Add-App $_.ProcessName $_.Path '运行中' $true
}

$sh = New-Object -ComObject WScript.Shell
$lnkDirs = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
    "$env:USERPROFILE\Desktop"
)
foreach ($d in $lnkDirs) {
    if (Test-Path $d) {
        Get-ChildItem $d -Filter '*.lnk' -Recurse | ForEach-Object {
            $sc = $sh.CreateShortcut($_.FullName)
            if ($sc.TargetPath -like '*.exe') {
                $isRun = $runningSet.ContainsKey($sc.TargetPath.ToLower())
                Add-App $_.BaseName $sc.TargetPath '开始菜单/桌面' $isRun
            }
        }
    }
}

$regPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty $regPaths | ForEach-Object {
    if ($_.DisplayName -and $_.DisplayIcon) {
        $isRun = $false
        Add-App $_.DisplayName $_.DisplayIcon '已安装程序' $isRun
    }
}

$seen.Values | Sort-Object @{Expression='Running';Descending=$true}, Name | ForEach-Object {
    "$($_.Name)`t$($_.Path)`t$($_.Source)`t$($_.Running)"
}
"#;

    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let mut list = Vec::new();
    let Ok(o) = out else {
        return list;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 4 {
            list.push(ScannedApp {
                name: parts[0].trim().to_string(),
                path: parts[1].trim().to_string(),
                source: parts[2].trim().to_string(),
                running: parts[3].trim().eq_ignore_ascii_case("true"),
            });
        }
    }
    list
}

pub fn resolve_process_exe_path(pid: u32) -> Option<String> {
    let ps = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $p = (Get-Process -Id {pid} -ErrorAction SilentlyContinue).Path; \
         if ($p) {{ Write-Output $p }}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn detect_local_proxies() -> Vec<DetectedProxy> {
    let candidates: [(u16, &str); 9] = [
        (7897, "Clash Verge / Mihomo"),
        (7890, "Clash"),
        (7891, "Clash SOCKS"),
        (10808, "v2rayN SOCKS"),
        (10809, "v2rayN HTTP"),
        (1080, "通用 SOCKS"),
        (2080, "Sing-box / NekoBox"),
        (8080, "通用 HTTP 代理"),
        (7892, "Mihomo 混合"),
    ];

    let handles: Vec<_> = candidates
        .iter()
        .enumerate()
        .map(|(idx, &(port, label))| {
            let lbl = label.to_string();
            std::thread::spawn(move || {
                let (ok, ms, _) = tcp_probe("127.0.0.1", port, 180);
                if ok {
                    Some((
                        idx,
                        DetectedProxy {
                            host: "127.0.0.1".to_string(),
                            port,
                            label: lbl,
                            latency_ms: ms.unwrap_or(0.0),
                        },
                    ))
                } else {
                    None
                }
            })
        })
        .collect();

    let mut found = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.join() {
            found.push(item);
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.latency_ms.total_cmp(&b.1.latency_ms)));
    found.into_iter().map(|(_, p)| p).collect()
}

fn format_beijing_time(ts_secs: u64) -> String {
    let total = (ts_secs as i64) + 8 * 3600;
    let days = total.div_euclid(86400);
    let secs_of_day = total.rem_euclid(86400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}")
}

fn friendly_backup_label(file_name: &str) -> String {
    let stem = file_name.strip_suffix(".json").unwrap_or(file_name);
    let rest = stem
        .strip_prefix("backup_")
        .and_then(|s| s.split_once('_').map(|(_, lbl)| lbl))
        .unwrap_or("");
    match rest {
        "manual" => "手动备份".to_string(),
        "auto_before_sync" => "同步规则前自动备份".to_string(),
        "before_env_save" => "修改环境变量前".to_string(),
        "before_sysproxy_save" => "修改系统代理前".to_string(),
        "before_clear_env" => "清空代理变量前".to_string(),
        "" => "系统快照".to_string(),
        other => other.to_string(),
    }
}

pub fn list_backups() -> Vec<BackupInfo> {
    let dir = backup_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(snap) = serde_json::from_str::<BackupSnapshot>(&text) {
                list.push(BackupInfo {
                    path,
                    label: friendly_backup_label(&file_name),
                    file_name,
                    timestamp: snap.timestamp,
                    time_display: format_beijing_time(snap.timestamp),
                    proxy_enable: snap.wininet.proxy_enable,
                    proxy_server: snap.wininet.proxy_server,
                });
            }
        }
    }
    list.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    list
}

pub fn delete_backup(path: &Path) -> Result<(), String> {
    fs::remove_file(path).map_err(|e| format!("删除备份失败: {e}"))
}

pub fn pick_exe_file() -> Option<String> {
    let ps = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = '选择需要分流管控的应用程序'
$dlg.Filter = '应用程序 (*.exe)|*.exe|所有文件 (*.*)|*.*'
$dlg.Multiselect = $false
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output $dlg.FileName
}
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn upsert_rule(rules: &mut Vec<DomainRule>, pattern: String, mode: String, note: String) {
    let pat = pattern.trim().to_string();
    if pat.is_empty() {
        return;
    }
    if let Some(existing) = rules.iter_mut().find(|r| r.pattern.eq_ignore_ascii_case(&pat)) {
        existing.mode = mode;
        if !note.trim().is_empty() {
            existing.note = note.trim().to_string();
        }
    } else {
        rules.push(DomainRule {
            pattern: pat,
            mode,
            note: note.trim().to_string(),
        });
    }
}

pub fn preset_rules(kind: &str) -> Vec<DomainRule> {
    match kind {
        "lan" => [
            "localhost",
            "127.0.0.1",
            "192.168.*",
            "10.*",
            "172.16.*",
            "*.local",
            "*.lan",
        ]
        .into_iter()
        .map(|p| DomainRule {
            pattern: p.to_string(),
            mode: "direct".to_string(),
            note: "内网/NAS直连".to_string(),
        })
        .collect(),
        "cn" => [
            "*.baidu.com",
            "*.qq.com",
            "*.weixin.qq.com",
            "*.taobao.com",
            "*.jd.com",
            "*.bilibili.com",
            "*.aliyun.com",
            "*.zhihu.com",
            "*.163.com",
        ]
        .into_iter()
        .map(|p| DomainRule {
            pattern: p.to_string(),
            mode: "direct".to_string(),
            note: "常用国内网站".to_string(),
        })
        .collect(),
        "global" => [
            "github.com",
            "*.githubusercontent.com",
            "google.com",
            "openai.com",
            "youtube.com",
        ]
        .into_iter()
        .map(|p| DomainRule {
            pattern: p.to_string(),
            mode: "proxy".to_string(),
            note: "常用海外/开发".to_string(),
        })
        .collect(),
        _ => Vec::new(),
    }
}

// ==================== VERSION CHECK & SELF-UPDATE ====================

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const VERSION_MANIFEST_URL: &str = "https://loncoo.com/netrouteguard/version.json";
pub const WEBSITE_URL: &str = "https://loncoo.com";
pub const GITHUB_URL: &str = "https://github.com/Chris-Lzy/NetRouteGuard";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteVersionInfo {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, rename = "sizeMB")]
    pub size_mb: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub installer_url: String,
    #[serde(default)]
    pub installer_file_name: String,
    #[serde(default)]
    pub installer_sha256: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub force: bool,
}

pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> [u64; 3] {
        let clean = s.trim().trim_start_matches(['v', 'V']);
        let mut parts = clean.split('.').map(|p| {
            p.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|d| d.parse::<u64>().ok())
                .unwrap_or(0)
        });
        [
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        ]
    };
    parse(a).cmp(&parse(b))
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    compare_semver(remote, current) == std::cmp::Ordering::Greater
}

pub fn open_url(url: &str) {
    let _ = Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

pub fn check_latest_version() -> Result<RemoteVersionInfo, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let url = format!("{VERSION_MANIFEST_URL}?ts={ts}");

    let curl_out = Command::new("curl")
        .args(["-fsSL", "--ssl-revoke-best-effort", "--connect-timeout", "8", "--max-time", "15", &url])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let json_text = match curl_out {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => {
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }
        _ => {
            let ps = format!(
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
                 $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Uri '{url}'; \
                 Write-Output $r.Content"
            );
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("无法连接更新服务器: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if err.is_empty() {
                    "获取版本信息失败，请检查网络连接".to_string()
                } else {
                    format!("获取版本信息失败: {err}")
                });
            }
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
    };

    let info: RemoteVersionInfo = serde_json::from_str(&json_text)
        .map_err(|e| format!("解析版本清单失败: {e}"))?;
    if info.version.trim().is_empty() {
        return Err("服务器返回的版本号为空".to_string());
    }
    Ok(info)
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let out = Command::new("certutil")
        .args(["-hashfile", &path.to_string_lossy(), "SHA256"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Ok(o) = out {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                let trimmed = line.trim().replace(' ', "");
                if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Ok(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    let p_esc = path.to_string_lossy().replace('\'', "''");
    let ps = format!("(Get-FileHash -Path '{p_esc}' -Algorithm SHA256).Hash");
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("SHA256 计算失败: {e}"))?;
    let hash = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase();
    if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(hash)
    } else {
        Err("无法校验下载文件的 SHA256".to_string())
    }
}

pub fn download_and_apply_update(info: &RemoteVersionInfo) -> Result<String, String> {
    let installed = is_installed_mode();
    let use_installer = installed && !info.installer_url.trim().is_empty();
    let dl_url = if use_installer {
        info.installer_url.trim()
    } else {
        info.download_url.trim()
    };
    let expected_sha = if use_installer {
        info.installer_sha256.trim()
    } else {
        info.sha256.trim()
    };
    if dl_url.is_empty() {
        return Err("新版本下载地址为空".to_string());
    }
    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let temp_dir = std::env::temp_dir();
    let safe_ver = info
        .version
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect::<String>();
    let tmp_name = if use_installer {
        if !info.installer_file_name.trim().is_empty() {
            info.installer_file_name.trim().to_string()
        } else {
            format!("NetRouteGuard_Setup_v{safe_ver}.exe")
        }
    } else {
        format!("NetRouteGuard_update_{safe_ver}.exe")
    };
    let tmp_exe = temp_dir.join(tmp_name);
    if tmp_exe.exists() {
        let _ = fs::remove_file(&tmp_exe);
    }

    let tmp_str = tmp_exe.to_string_lossy().to_string();
    let curl_out = Command::new("curl")
        .args([
            "-fsSL",
            "--ssl-revoke-best-effort",
            "--connect-timeout",
            "15",
            "--max-time",
            "180",
            "-o",
            &tmp_str,
            dl_url,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let downloaded = matches!(curl_out, Ok(ref o) if o.status.success())
        && fs::metadata(&tmp_exe).map(|m| m.len() > 100_000).unwrap_or(false);

    if !downloaded {
        let url_esc = dl_url.replace('\'', "''");
        let dst_esc = tmp_str.replace('\'', "''");
        let ps = format!(
            "Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri '{url_esc}' -OutFile '{dst_esc}'"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("下载新版本失败: {e}"))?;
        if !out.status.success() {
            let _ = fs::remove_file(&tmp_exe);
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("下载新版本失败: {err}"));
        }
    }

    let meta = fs::metadata(&tmp_exe).map_err(|e| format!("读取下载文件失败: {e}"))?;
    if meta.len() < 100_000 {
        let _ = fs::remove_file(&tmp_exe);
        return Err("下载的安装包异常（文件过小）".to_string());
    }

    if !expected_sha.is_empty() {
        let actual = compute_file_sha256(&tmp_exe)?;
        if !actual.eq_ignore_ascii_case(expected_sha) {
            let _ = fs::remove_file(&tmp_exe);
            return Err("安装包 SHA256 校验失败，已中止更新".to_string());
        }
    }

    if use_installer {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
        let file_w: Vec<u16> = tmp_exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let args_w: Vec<u16> = "/SILENT /CLOSEAPPLICATIONS\0".encode_utf16().collect();
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                file_w.as_ptr(),
                args_w.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) <= 32 {
            return Err("启动安装更新器失败（UAC 被取消或权限不足）".to_string());
        }
        return Ok(format!("v{} 安装包已校验，即将启动覆盖升级", info.version));
    }

    let cur_str = current_exe.to_string_lossy().to_string();
    let target_name = if !info.file_name.trim().is_empty() {
        info.file_name.trim().to_string()
    } else {
        format!("NetRouteGuard_v{safe_ver}.exe")
    };
    let target_exe = current_exe
        .parent()
        .map(|p| p.join(&target_name))
        .unwrap_or_else(|| current_exe.clone());
    let target_str = target_exe.to_string_lossy().to_string();
    let cleanup_old = if target_str.eq_ignore_ascii_case(&cur_str) {
        String::new()
    } else {
        format!("del /F /Q \"{cur_str}\" > nul 2>&1\r\n")
    };

    let bat_path = temp_dir.join("netrouteguard_updater.bat");
    let bat_content = format!(
        "@echo off\r\n\
         chcp 65001 > nul\r\n\
         set \"SRC={tmp_str}\"\r\n\
         set \"DST={target_str}\"\r\n\
         for /L %%i in (1,1,15) do (\r\n\
             ping 127.0.0.1 -n 2 > nul\r\n\
             move /Y \"%SRC%\" \"%DST%\" > nul 2>&1\r\n\
             if not exist \"%SRC%\" goto :LAUNCH\r\n\
         )\r\n\
         goto :END\r\n\
         :LAUNCH\r\n\
         {cleanup_old}\
         start \"\" \"%DST%\"\r\n\
         :END\r\n\
         del \"%~f0\" > nul 2>&1\r\n"
    );
    fs::write(&bat_path, bat_content.as_bytes())
        .map_err(|e| format!("创建更新脚本失败: {e}"))?;

    Command::new("cmd")
        .args(["/C", &bat_path.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("启动更新器失败: {e}"))?;

    Ok(format!("v{} 已下载并校验完成，即将自动重启替换", info.version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lan_and_wildcard_helpers() {
        assert!(is_lan_pattern("localhost"));
        assert!(is_lan_pattern("192.168.*"));
        assert!(is_lan_pattern("10.*"));
        assert!(is_lan_pattern("172.16.*"));
        assert!(is_lan_pattern("172.31.*"));
        assert!(!is_lan_pattern("172.32.*"));
        assert!(is_lan_pattern("nas.local"));
        assert!(!is_lan_pattern("github.com"));

        assert_eq!(normalize_probe_host("*.baidu.com"), "baidu.com");
        assert_eq!(normalize_probe_host("https://github.com/foo"), "github.com");
        assert_eq!(normalize_probe_host(".qq.com"), "qq.com");
    }

    #[test]
    fn test_legacy_migration_and_data_dir_override() {
        let root = std::env::temp_dir().join(format!(
            "nrg_mig_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let src = root.join("old");
        let dst = root.join("new");
        fs::create_dir_all(src.join("backups")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("rules_v3.json"), "{}").unwrap();
        fs::write(src.join("secrets.dpapi.json"), "{}").unwrap();
        fs::write(src.join("backups/cloud_cache.enc.json"), "enc").unwrap();

        let copied = migrate_legacy_data_into(&src, &dst, false).unwrap();
        assert_eq!(copied, 3);
        assert!(dst.join("rules_v3.json").exists());
        assert!(dst.join("secrets.dpapi.json").exists());
        assert!(dst.join("backups/cloud_cache.enc.json").exists());
        assert!(src.join("rules_v3.json").exists());
        // Calling again with overwrite=false skips already-present files
        assert_eq!(migrate_legacy_data_into(&src, &dst, false).unwrap(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_autostart_xml_escapes_special_chars() {
        let xml = build_autostart_task_xml(r"C:\Program Files\A&B\NetRouteGuard.exe", "--start-hidden");
        assert!(xml.contains("A&amp;B\\NetRouteGuard.exe"));
        assert!(xml.contains("<Arguments>--start-hidden</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
    }

    #[test]
    fn test_fake_ip_and_cn_tld_and_ip_region() {
        assert!(is_fake_ip("198.18.0.12".parse().unwrap()));
        assert!(is_fake_ip("198.19.255.1".parse().unwrap()));
        assert!(!is_fake_ip("223.5.5.5".parse().unwrap()));

        assert!(is_cn_tld("gov.cn"));
        assert!(is_cn_tld("www.tsinghua.edu.cn"));
        assert!(!is_cn_tld("github.com"));

        let (_, m_cn) = classify_ip_region("223.5.5.5");
        assert_eq!(m_cn, "direct");
        let (_, m_overseas) = classify_ip_region("8.8.8.8");
        assert_eq!(m_overseas, "proxy");
        let (_, m_lan) = classify_ip_region("192.168.1.1");
        assert_eq!(m_lan, "direct");
    }

    #[test]
    fn test_dns_packet_encode_and_parse_with_pointer() {
        let q = build_dns_a_query("baidu.com", 0x1234).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        // Construct a minimal synthetic response echoing question + 1 compressed A record (220.181.38.148)
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&[220, 181, 38, 148]);

        let ips = parse_dns_a_response(&resp, 0x1234);
        assert_eq!(ips, vec![Ipv4Addr::new(220, 181, 38, 148)]);
        assert!(parse_dns_a_response(&resp, 0x9999).is_empty());
    }

    #[test]
    fn test_companion_domains_and_subprocess_guards() {
        let qq = app_companion_domains("QQ.exe");
        assert!(qq.contains(&"*.qq.com"));
        assert!(app_companion_domains("unknown_app.exe").is_empty());
        assert!(is_non_relaunchable_subprocess("WeChatAppEx.exe"));
        assert!(is_non_relaunchable_subprocess("PalmInputService.exe"));
        assert!(!is_non_relaunchable_subprocess("QQ.exe"));
    }

    #[test]
    fn test_destination_recommendation_and_ptr_parser() {
        assert!(is_proxy_client_process("clash-verge.exe"));
        assert!(is_proxy_client_process("verge-mihomo.exe"));
        assert!(!is_proxy_client_process("QQ.exe"));

        let rec_proxy_client = recommend_app_route("clash-verge.exe", 5, 0, 5, 0);
        assert_eq!(rec_proxy_client.mode, None);

        let rec_cn = recommend_app_route("custom.exe", 4, 1, 0, 0);
        assert_eq!(rec_cn.mode, Some("direct"));

        let rec_overseas = recommend_app_route("custom.exe", 0, 0, 3, 0);
        assert_eq!(rec_overseas.mode, Some("proxy"));

        let rec_qq_proxy = recommend_app_route("QQ.exe", 0, 0, 0, 2);
        assert_eq!(rec_qq_proxy.mode, Some("direct"));

        // Build synthetic PTR response for 1.1.1.1 -> one.one.one.one
        let mut resp = build_dns_ptr_query(Ipv4Addr::new(1, 1, 1, 1), 0x4242).unwrap();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        let rdata = [3u8, b'o', b'n', b'e', 3, b'o', b'n', b'e', 3, b'c', b'o', b'm', 0];
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        assert_eq!(
            parse_dns_ptr_response(&resp, 0x4242).as_deref(),
            Some("one.one.com")
        );
    }
}
