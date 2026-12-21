use crate::config_v3::{ConfigV3, RouteRule};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value as YamlValue;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};

#[derive(Debug, Clone)]
pub struct ClashSubscription {
    pub uid: String,
    pub name: String,
    pub file: String,
    pub rules_uid: Option<String>,
    pub is_current: bool,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MihomoStatus {
    pub connected: bool,
    pub endpoint_label: String,
    pub version: String,
    pub tun_enabled: bool,
    pub mode: String,
    pub error: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawConnection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub metadata: RawConnMeta,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default, rename = "rulePayload")]
    pub rule_payload: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawConnMeta {
    #[serde(default)]
    pub host: String,
    #[serde(default, rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(default, rename = "processPath")]
    pub process_path: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub network: String,
    #[serde(default, rename = "destinationPort")]
    pub destination_port: String,
}

#[derive(Debug, Clone, Default)]
pub struct AppLiveSummary {
    pub process: String,
    pub conn_count: usize,
    pub proxy_count: usize,
    pub direct_count: usize,
    pub upload: u64,
    pub download: u64,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub sample_chain: String,
    pub sample_rule: String,
    pub conn_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrafficCompareRow {
    pub key: String,
    pub app: String,
    pub glyph: String,
    pub note: String,
    pub cfg_mode: String, // "proxy" | "direct" | "unset"
    pub cfg_slot: String,
    pub cfg_label: String,
    pub live_mode: String, // "proxy" | "direct" | "mixed" | "idle"
    pub live_label: String,
    pub live_meta: String,
    pub matched: bool,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub bytes_text: String,
    pub rule_hit: String,
    pub conn_ids: Vec<String>,
    pub geo_region: String, // "lan" | "china" | "overseas" | "unknown"
    pub geo_label: String,
    pub recommended_fix_mode: String,
    pub recommended_fix_slot: String,
    pub recommended_fix_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReloadBody {
    path: String,
}

pub fn clash_verge_dir() -> PathBuf {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    PathBuf::from(appdata).join("io.github.clash-verge-rev.clash-verge-rev")
}

fn read_controller_config() -> (Option<String>, Option<String>) {
    let cfg_path = clash_verge_dir().join("config.yaml");
    let Ok(text) = fs::read_to_string(cfg_path) else {
        return (None, None);
    };
    let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(&text) else {
        return (None, None);
    };
    let tcp = val
        .get("external-controller")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let secret = val
        .get("secret")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (tcp, secret)
}

pub fn discover_mihomo_pipes() -> Vec<String> {
    let mut pipes = Vec::new();
    if let Ok(entries) = fs::read_dir(r"\\.\pipe\") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_lowercase();
            if lower.starts_with("verge-mihomo-") || lower.contains("mihomo") {
                pipes.push(format!(r"\\.\pipe\{name}"));
            }
        }
    }
    pipes.sort_by(|a, b| {
        let score = |s: &str| {
            if s.contains("production") {
                0
            } else if s.contains("sidecar") {
                1
            } else {
                2
            }
        };
        score(a).cmp(&score(b)).then_with(|| a.cmp(b))
    });
    pipes
}

fn open_pipe_file(pipe_path: &str) -> Result<File, String> {
    let wide: Vec<u16> = std::ffi::OsStr::new(pipe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!("无法打开命名管道 {pipe_path}"));
    }
    Ok(unsafe { File::from_raw_handle(handle as _) })
}

fn decode_chunked(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(rel_end) = bytes[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&bytes[pos..pos + rel_end]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > bytes.len() {
            out.extend_from_slice(&bytes[pos..]);
            break;
        }
        out.extend_from_slice(&bytes[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= bytes.len() && &bytes[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Mihomo 响应格式异常".to_string());
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_raw = &raw[split + 4..];
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head
        .lines()
        .any(|l| l.to_lowercase().contains("transfer-encoding:") && l.to_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body).to_string()))
}

fn http_request_over_stream<S: Read + Write>(
    stream: &mut S,
    method: &str,
    path: &str,
    body: Option<&str>,
    secret: Option<&str>,
) -> Result<(u16, String), String> {
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    );
    if let Some(sec) = secret {
        if !sec.is_empty() {
            req.push_str(&format!("Authorization: Bearer {sec}\r\n"));
        }
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.as_bytes().len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送 Mihomo 请求失败: {e}"))?;
    let _ = stream.flush();

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 8 * 1024 * 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(_) => break,
        }
    }
    parse_http_response(&buf)
}

fn mihomo_request(method: &str, path: &str, body: Option<&str>) -> Result<(String, u16, String), String> {
    let (tcp_addr, secret) = read_controller_config();
    let mut last_err = String::new();

    for pipe in discover_mihomo_pipes() {
        match open_pipe_file(&pipe) {
            Ok(mut f) => match http_request_over_stream(&mut f, method, path, body, secret.as_deref()) {
                Ok((code, resp)) => {
                    let short = pipe.rsplit('\\').next().unwrap_or(&pipe).to_string();
                    return Ok((short, code, resp));
                }
                Err(e) => last_err = e,
            },
            Err(e) => last_err = e,
        }
    }

    if let Some(addr) = tcp_addr {
        if let Ok(sock_addr) = addr.parse() {
            if let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(800)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(1800)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));
                if let Ok((code, resp)) =
                    http_request_over_stream(&mut stream, method, path, body, secret.as_deref())
                {
                    return Ok((addr, code, resp));
                }
            }
        }
    }

    Err(if last_err.is_empty() {
        "未检测到运行中的 Mihomo 命名管道或控制端口".to_string()
    } else {
        last_err
    })
}

pub fn fetch_status() -> MihomoStatus {
    let (endpoint, code, body) = match mihomo_request("GET", "/version", None) {
        Ok(v) => v,
        Err(e) => {
            return MihomoStatus {
                connected: false,
                endpoint_label: "未连接".to_string(),
                version: String::new(),
                tun_enabled: false,
                mode: String::new(),
                error: e,
            };
        }
    };
    if code != 200 {
        return MihomoStatus {
            connected: false,
            endpoint_label: endpoint,
            version: String::new(),
            tun_enabled: false,
            mode: String::new(),
            error: format!("HTTP {code}"),
        };
    }
    let version = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();

    let (tun_enabled, mode) = match mihomo_request("GET", "/configs", None) {
        Ok((_, 200, cfg_body)) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&cfg_body) {
                let tun = v
                    .get("tun")
                    .and_then(|t| t.get("enable"))
                    .and_then(|e| e.as_bool())
                    .unwrap_or(false);
                let mode = v
                    .get("mode")
                    .and_then(|m| m.as_str())
                    .unwrap_or("rule")
                    .to_string();
                (tun, mode)
            } else {
                (false, String::new())
            }
        }
        _ => (false, String::new()),
    };

    MihomoStatus {
        connected: true,
        endpoint_label: endpoint,
        version,
        tun_enabled,
        mode,
        error: String::new(),
    }
}

pub fn fetch_connections() -> Result<Vec<RawConnection>, String> {
    let (_ep, code, body) = mihomo_request("GET", "/connections", None)?;
    if code != 200 {
        return Err(format!("读取 /connections 失败: HTTP {code}"));
    }
    let val: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("解析连接列表失败: {e}"))?;
    let Some(arr) = val.get("connections").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Ok(c) = serde_json::from_value::<RawConnection>(item.clone()) {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn close_connections(ids: &[String]) -> usize {
    let mut closed = 0usize;
    for id in ids.iter().take(40) {
        if id.trim().is_empty() {
            continue;
        }
        let path = format!("/connections/{}", id.trim());
        if let Ok((_, code, _)) = mihomo_request("DELETE", &path, None) {
            if (200..300).contains(&code) {
                closed += 1;
            }
        }
    }
    closed
}

pub fn get_mixed_port() -> u16 {
    let cfg_path = clash_verge_dir().join("config.yaml");
    if let Ok(text) = fs::read_to_string(cfg_path) {
        if let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(&text) {
            if let Some(p) = val.get("mixed-port").and_then(|v| v.as_u64()) {
                if (1..=65535).contains(&p) {
                    return p as u16;
                }
            }
        }
    }
    7897
}

pub fn set_tun_enabled(enable: bool) -> Result<String, String> {
    let body = format!("{{\"tun\":{{\"enable\":{enable}}}}}");
    let (ep, code, resp) = mihomo_request("PATCH", "/configs", Some(&body))?;
    if (200..300).contains(&code) {
        Ok(format!("已通过 {ep} {} TUN", if enable { "开启" } else { "关闭" }))
    } else {
        Err(format!("切换 TUN 失败（HTTP {code}）: {resp}"))
    }
}

pub fn set_system_proxy_enabled(enable: bool) -> Result<String, String> {
    let port = get_mixed_port();
    let mut wininet = crate::core::get_wininet_proxy();
    wininet.proxy_enable = enable;
    if enable {
        wininet.proxy_server = format!("127.0.0.1:{port}");
        if wininet.proxy_override.trim().is_empty() {
            wininet.proxy_override = "localhost;127.*;192.168.*;10.*;172.16.*;*.local;<local>".to_string();
        }
    }
    crate::core::set_wininet_proxy(&wininet, false)?;
    Ok(if enable {
        format!("127.0.0.1:{port}")
    } else {
        "已关闭".to_string()
    })
}

pub fn get_system_proxy_enabled() -> bool {
    crate::core::get_wininet_proxy().proxy_enable
}

/// Linked toggle: turning TUN ON also enables Windows system proxy; OFF disables both.
pub fn set_linked_tun_and_proxy(enable: bool) -> Result<String, String> {
    let sys_res = set_system_proxy_enabled(enable);
    let tun_res = set_tun_enabled(enable);
    match (tun_res, sys_res) {
        (Ok(_), Ok(addr)) => {
            if enable {
                Ok(format!("已一键开启 TUN 与系统代理（{addr}）"))
            } else {
                Ok("已关闭 TUN 与系统代理".to_string())
            }
        }
        (Err(te), Ok(_)) => Err(format!("系统代理已{}，但 TUN 切换失败：{te}", if enable { "开启" } else { "关闭" })),
        (Ok(_), Err(se)) => Err(format!("TUN 已{}，但系统代理切换失败：{se}", if enable { "开启" } else { "关闭" })),
        (Err(te), Err(se)) => Err(format!("TUN 与系统代理切换均失败：{te} / {se}")),
    }
}

/// Synchronous best-effort cleanup when exiting NetRouteGuard.
pub fn shutdown_cleanup_sync() {
    let _ = set_system_proxy_enabled(false);
    let _ = set_tun_enabled(false);
}

pub fn open_clash_verge() -> Result<String, String> {
    let candidates = [
        r"C:\Program Files\Clash Verge\clash-verge.exe".to_string(),
        r"C:\Program Files (x86)\Clash Verge\clash-verge.exe".to_string(),
        std::env::var("LOCALAPPDATA")
            .map(|d| format!(r"{d}\Programs\Clash Verge\clash-verge.exe"))
            .unwrap_or_default(),
    ];
    for path in candidates {
        if !path.is_empty() && Path::new(&path).exists() {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            std::process::Command::new(&path)
                .creation_flags(DETACHED_PROCESS)
                .spawn()
                .map_err(|e| format!("启动 Clash Verge 失败: {e}"))?;
            return Ok("已启动 / 唤醒 Clash Verge".to_string());
        }
    }
    Err("未找到 Clash Verge 安装路径（默认 C:\\Program Files\\Clash Verge\\clash-verge.exe）".to_string())
}

fn parse_groups_from_yaml_file(path: &Path) -> Vec<String> {
    let mut groups = vec!["DIRECT".to_string()];
    let Ok(text) = fs::read_to_string(path) else {
        return groups;
    };
    let mut seen = HashSet::new();
    seen.insert("DIRECT".to_string());

    if let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(&text) {
        if let Some(seq) = val.get("proxy-groups").and_then(|v| v.as_sequence()) {
            for item in seq {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    let n = name.trim().to_string();
                    if !n.is_empty() && seen.insert(n.clone()) {
                        groups.push(n);
                    }
                }
            }
        }
        if groups.len() > 1 {
            return groups;
        }
    }

    // Fallback line-based extraction for profiles with non-standard YAML quoting
    let mut in_pg = false;
    for line in text.lines() {
        if line.starts_with("proxy-groups:") {
            in_pg = true;
            continue;
        }
        if in_pg && line.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
            break;
        }
        if !in_pg {
            continue;
        }
        if let Some(idx) = line.find("name:") {
            let rest = line[idx + 5..].trim();
            let raw = rest.split(',').next().unwrap_or(rest).trim();
            let name = raw.trim_matches(['"', '\'', '}', ' ']).to_string();
            if !name.is_empty() && seen.insert(name.clone()) {
                groups.push(name);
            }
        }
    }
    groups
}

pub fn load_subscriptions() -> Vec<ClashSubscription> {
    let dir = clash_verge_dir();
    let profiles_path = dir.join("profiles.yaml");
    let Ok(text) = fs::read_to_string(&profiles_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(&text) else {
        return Vec::new();
    };
    let current_uid = val
        .get("current")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut subs = Vec::new();
    if let Some(items) = val.get("items").and_then(|v| v.as_sequence()) {
        for item in items {
            let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if kind != "remote" && kind != "local" {
                continue;
            }
            let uid = item.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let file = item.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if uid.is_empty() || file.is_empty() {
                continue;
            }
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| uid.clone());
            let rules_uid = item
                .get("option")
                .and_then(|o| o.get("rules"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let groups = parse_groups_from_yaml_file(&dir.join("profiles").join(&file));
            subs.push(ClashSubscription {
                is_current: uid == current_uid,
                uid,
                name,
                file,
                rules_uid,
                groups,
            });
        }
    }

    // Current subscription first
    subs.sort_by(|a, b| b.is_current.cmp(&a.is_current).then_with(|| a.name.cmp(&b.name)));
    subs
}

/// Auto-fill sensible default proxy group mappings for any unmapped subscription UID.
pub fn ensure_default_mappings(cfg: &mut ConfigV3, subs: &[ClashSubscription]) {
    for sub in subs {
        let pick = |keywords: &[&str], fallback_first_non_direct: bool| -> String {
            for kw in keywords {
                if let Some(found) = sub
                    .groups
                    .iter()
                    .find(|g| g.as_str() != "DIRECT" && g.to_lowercase().contains(&kw.to_lowercase()))
                {
                    return found.clone();
                }
            }
            if fallback_first_non_direct {
                sub.groups
                    .iter()
                    .find(|g| g.as_str() != "DIRECT")
                    .cloned()
                    .unwrap_or_else(|| "DIRECT".to_string())
            } else {
                "DIRECT".to_string()
            }
        };

        for slot in &mut cfg.policy_slots {
            let existing = slot.sub_groups.get(&sub.uid).cloned().unwrap_or_default();
            if !existing.is_empty() && sub.groups.iter().any(|g| g == &existing) {
                continue;
            }
            let mapped = match slot.id.as_str() {
                "direct" => "DIRECT".to_string(),
                "ai" => pick(&["ai", "住宅", "openai", "gpt", "muse"], true),
                "default" => pick(&["兜底", "其他", "自动选择", "通用", "auto"], true),
                "media" => pick(&["youtube", "流媒体", "大流量", "故障转移", "自动"], true),
                "bank" => pick(&["银行", "支付", "券商"], true),
                "social" => pick(&["社交", "telegram", "cdn", "自动"], true),
                _ => pick(&["自动选择", "通用", "兜底"], true),
            };
            slot.sub_groups.insert(sub.uid.clone(), mapped);
        }
    }
}

pub fn target_group_for_rule(cfg: &ConfigV3, rule: &RouteRule, sub_uid: &str) -> String {
    if rule.mode == "direct" {
        return "DIRECT".to_string();
    }
    cfg.policy_slots
        .iter()
        .find(|s| s.id == rule.slot)
        .and_then(|s| s.sub_groups.get(sub_uid))
        .cloned()
        .filter(|g| !g.trim().is_empty())
        .or_else(|| {
            cfg.policy_slots
                .iter()
                .find(|s| s.id == "default")
                .and_then(|s| s.sub_groups.get(sub_uid))
                .cloned()
        })
        .unwrap_or_else(|| "DIRECT".to_string())
}

pub fn build_managed_rules(cfg: &ConfigV3, sub_uid: &str) -> Vec<String> {
    let mut lines = vec![
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string(),
        "DOMAIN-SUFFIX,local,DIRECT".to_string(),
        "DOMAIN-SUFFIX,lan,DIRECT".to_string(),
        "PROCESS-NAME,clash-verge.exe,DIRECT".to_string(),
        "PROCESS-NAME,verge-mihomo.exe,DIRECT".to_string(),
        "PROCESS-NAME,clash-verge-service.exe,DIRECT".to_string(),
    ];
    for r in &cfg.rules {
        if !r.enabled {
            continue;
        }
        let pat = r.pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let rule_type = if r.kind == "app" {
            "PROCESS-NAME"
        } else {
            "DOMAIN-SUFFIX"
        };
        let target = target_group_for_rule(cfg, r, sub_uid);
        lines.push(format!("{rule_type},{pat},{target}"));
    }
    lines
}

pub fn build_yaml_preview(cfg: &ConfigV3, sub_uid: &str) -> String {
    let mut out = vec!["prepend:".to_string()];
    for line in build_managed_rules(cfg, sub_uid) {
        out.push(format!("  - '{line}'"));
    }
    out.push("append: []".to_string());
    out.push("delete: []".to_string());
    out.join("\n")
}

fn write_override_yaml(path: &Path, rules: &[String]) -> Result<(), String> {
    if path.exists() {
        let bak_dir = crate::core::backup_dir();
        let _ = fs::create_dir_all(&bak_dir);
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("rules.yaml");
        let _ = fs::copy(path, bak_dir.join(format!("clash_{fname}.bak")));
    }
    let mut content = String::from("prepend:\n");
    content.push_str("  # BEGIN NetRouteGuard v3 (自动生成，请勿手动编辑区块内条目)\n");
    for r in rules {
        content.push_str(&format!("  - '{}'\n", r.replace('\'', "''")));
    }
    content.push_str("  # END NetRouteGuard v3\n");
    content.push_str("append: []\ndelete: []\n");
    fs::write(path, content).map_err(|e| format!("写入规则覆写文件 {} 失败: {e}", path.display()))
}

fn patch_runtime_clash_yaml(clash_yaml: &Path, managed_rules: &[String]) -> Result<(), String> {
    let text = fs::read_to_string(clash_yaml)
        .map_err(|e| format!("读取 clash-verge.yaml 失败: {e}"))?;
    let bak_dir = crate::core::backup_dir();
    let _ = fs::create_dir_all(&bak_dir);
    let _ = fs::copy(clash_yaml, bak_dir.join("clash-verge.yaml.bak"));

    let begin_mark = "  # BEGIN NetRouteGuard v3";
    let end_mark = "  # END NetRouteGuard v3";

    // Remove previous managed block if present
    let mut cleaned = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.lines() {
        if line.starts_with(begin_mark) {
            skipping = true;
            continue;
        }
        if skipping {
            if line.starts_with(end_mark) {
                skipping = false;
            }
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }

    let mut block = String::new();
    block.push_str(&format!("{begin_mark}\n"));
    for r in managed_rules {
        block.push_str(&format!("  - '{}'\n", r.replace('\'', "''")));
    }
    block.push_str(&format!("{end_mark}\n"));

    let updated = if let Some(idx) = cleaned.find("rules:\n") {
        let insert_at = idx + "rules:\n".len();
        format!("{}{}{}", &cleaned[..insert_at], block, &cleaned[insert_at..])
    } else if let Some(idx) = cleaned.find("rules:\r\n") {
        let insert_at = idx + "rules:\r\n".len();
        format!("{}{}{}", &cleaned[..insert_at], block, &cleaned[insert_at..])
    } else {
        return Err("clash-verge.yaml 中未找到 rules: 段落".to_string());
    };

    fs::write(clash_yaml, updated).map_err(|e| format!("更新 clash-verge.yaml 失败: {e}"))
}

pub fn sync_rules_and_reload(cfg: &ConfigV3, subs: &[ClashSubscription]) -> Result<String, String> {
    if subs.is_empty() {
        return Err("未检测到 Clash Verge 订阅配置".to_string());
    }
    let dir = clash_verge_dir();
    let mut written_count = 0usize;
    let mut current_rules = Vec::new();

    for sub in subs {
        if !cfg.sync_all_subs && !sub.is_current {
            continue;
        }
        let managed = build_managed_rules(cfg, &sub.uid);
        if sub.is_current {
            current_rules = managed.clone();
        }
        if let Some(ref rules_uid) = sub.rules_uid {
            let override_path = dir.join("profiles").join(format!("{rules_uid}.yaml"));
            write_override_yaml(&override_path, &managed)?;
            written_count += 1;
        }
    }

    let clash_yaml = dir.join("clash-verge.yaml");
    if clash_yaml.exists() && !current_rules.is_empty() {
        patch_runtime_clash_yaml(&clash_yaml, &current_rules)?;
        let payload = serde_json::to_string(&ReloadBody {
            path: clash_yaml.to_string_lossy().to_string(),
        })
        .unwrap_or_default();
        match mihomo_request("PUT", "/configs?force=true", Some(&payload)) {
            Ok((ep, code, _)) if (200..300).contains(&code) => {
                return Ok(format!(
                    "已同步 {written_count} 个订阅覆写并通过 {ep} 热重载 Mihomo"
                ));
            }
            Ok((_ep, code, body)) => {
                return Err(format!("已写入覆写文件，但 Mihomo 热重载返回 HTTP {code}: {body}"));
            }
            Err(e) => {
                return Err(format!("已写入覆写文件，但连接 Mihomo 重载失败: {e}"));
            }
        }
    }

    Ok(format!("已同步 {written_count} 个订阅覆写文件"))
}

pub fn aggregate_live_apps(conns: &[RawConnection]) -> HashMap<String, AppLiveSummary> {
    let mut map: HashMap<String, AppLiveSummary> = HashMap::new();
    for c in conns {
        let raw_proc = if !c.metadata.process.trim().is_empty() {
            c.metadata.process.trim().to_string()
        } else {
            Path::new(&c.metadata.process_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .trim()
                .to_string()
        };
        if raw_proc.is_empty() {
            continue;
        }
        let key = raw_proc.to_lowercase();
        let entry = map.entry(key).or_insert_with(|| AppLiveSummary {
            process: raw_proc.clone(),
            ..Default::default()
        });
        entry.conn_count += 1;
        entry.upload += c.upload;
        entry.download += c.download;
        if !c.id.is_empty() {
            entry.conn_ids.push(c.id.clone());
        }
        let is_direct = c
            .chains
            .iter()
            .any(|ch| ch.eq_ignore_ascii_case("DIRECT"))
            || c.chains.is_empty();
        if is_direct {
            entry.direct_count += 1;
        } else {
            entry.proxy_count += 1;
        }
        if !c.metadata.host.is_empty() && !entry.domains.contains(&c.metadata.host) && entry.domains.len() < 8 {
            entry.domains.push(c.metadata.host.clone());
        }
        if !c.metadata.destination_ip.is_empty()
            && !entry.ips.contains(&c.metadata.destination_ip)
            && entry.ips.len() < 8
        {
            entry.ips.push(c.metadata.destination_ip.clone());
        }
        if entry.sample_chain.is_empty() && !c.chains.is_empty() {
            entry.sample_chain = c.chains.join(" ← ");
        }
        if entry.sample_rule.is_empty() && !c.rule.is_empty() {
            entry.sample_rule = if c.rule_payload.is_empty() {
                c.rule.clone()
            } else {
                format!("{},{}", c.rule, c.rule_payload)
            };
        }
    }
    map
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn glyph_of(name: &str) -> String {
    let stem = name.trim_end_matches(".exe").trim_end_matches(".EXE");
    let chars: Vec<char> = stem.chars().filter(|c| c.is_alphanumeric()).collect();
    if chars.len() >= 2 {
        format!("{}{}", chars[0].to_ascii_uppercase(), chars[1].to_ascii_uppercase())
    } else if chars.len() == 1 {
        chars[0].to_ascii_uppercase().to_string()
    } else {
        "AP".to_string()
    }
}

/// Build aligned comparison rows: identical rows pinned FIRST, differing rows BELOW.
pub fn build_traffic_compare(
    cfg: &ConfigV3,
    conns: &[RawConnection],
    active_sub_uid: &str,
    geo_cache: &HashMap<String, crate::geo::GeoEntry>,
) -> Vec<TrafficCompareRow> {
    let live_map = aggregate_live_apps(conns);
    let mut cfg_map: BTreeMap<String, &RouteRule> = BTreeMap::new();
    for r in &cfg.rules {
        if r.kind == "app" && r.enabled {
            cfg_map.insert(r.pattern.trim().to_lowercase(), r);
        }
    }

    let mut keys: Vec<String> = live_map.keys().chain(cfg_map.keys()).cloned().collect();
    keys.sort();
    keys.dedup();

    let mut same_rows = Vec::new();
    let mut diff_rows = Vec::new();

    for key in keys {
        if crate::core::is_proxy_client_process(&key) {
            continue;
        }
        let live = live_map.get(&key);
        let rule = cfg_map.get(&key).copied();
        let app_name = live
            .map(|l| l.process.clone())
            .or_else(|| rule.map(|r| r.pattern.clone()))
            .unwrap_or_else(|| key.clone());

        let (cfg_mode, cfg_slot, cfg_label) = match rule {
            Some(r) if r.mode == "proxy" => (
                "proxy".to_string(),
                r.slot.clone(),
                format!("代理 · {}", cfg.slot_name(&r.slot)),
            ),
            Some(_) => ("direct".to_string(), "direct".to_string(), "直连".to_string()),
            None => (
                "unset".to_string(),
                "direct".to_string(),
                "未配置（默认规则）".to_string(),
            ),
        };

        let (live_mode, live_label, live_meta, domains, ips, bytes_text, rule_hit, conn_ids) =
            match live {
                Some(l) if l.proxy_count > 0 && l.direct_count == 0 => {
                    let grp = target_group_for_rule(
                        cfg,
                        rule.unwrap_or(&RouteRule {
                            id: String::new(),
                            kind: "app".into(),
                            pattern: app_name.clone(),
                            desc: String::new(),
                            mode: "proxy".into(),
                            slot: "default".into(),
                            enabled: true,
                            ai: None,
                        }),
                        active_sub_uid,
                    );
                    let lbl = if rule.map(|r| r.mode == "proxy").unwrap_or(false) {
                        format!("代理 · {}", cfg.slot_name(&cfg_slot))
                    } else {
                        format!("代理（{}）", l.sample_chain.split(" ← ").last().unwrap_or(&grp))
                    };
                    (
                        "proxy".to_string(),
                        lbl,
                        format!("{} 条连接走代理", l.proxy_count),
                        l.domains.clone(),
                        l.ips.clone(),
                        format!("{} ↑ / {} ↓", format_bytes(l.upload), format_bytes(l.download)),
                        l.sample_rule.clone(),
                        l.conn_ids.clone(),
                    )
                }
                Some(l) if l.direct_count > 0 && l.proxy_count == 0 => (
                    "direct".to_string(),
                    "直连".to_string(),
                    format!("{} 条连接直连", l.direct_count),
                    l.domains.clone(),
                    l.ips.clone(),
                    format!("{} ↑ / {} ↓", format_bytes(l.upload), format_bytes(l.download)),
                    l.sample_rule.clone(),
                    l.conn_ids.clone(),
                ),
                Some(l) => (
                    "mixed".to_string(),
                    "混合（代理+直连）".to_string(),
                    format!("{} 条代理 · {} 条直连", l.proxy_count, l.direct_count),
                    l.domains.clone(),
                    l.ips.clone(),
                    format!("{} ↑ / {} ↓", format_bytes(l.upload), format_bytes(l.download)),
                    l.sample_rule.clone(),
                    l.conn_ids.clone(),
                ),
                None => (
                    "idle".to_string(),
                    "当前无活跃连接".to_string(),
                    "启动后自动追踪".to_string(),
                    vec![],
                    vec![],
                    "0 B ↑ / 0 B ↓".to_string(),
                    "等待建立连接".to_string(),
                    vec![],
                ),
            };

        // Evaluate destination geo summary from LAN check + background geo cache
        let mut has_lan = false;
        let mut has_cn = false;
        let mut has_overseas = false;
        let mut sample_loc = String::new();
        for target in domains.iter().chain(ips.iter()) {
            let tk = target.trim().trim_end_matches('.').to_lowercase();
            if crate::geo::is_lan_target(&tk) {
                has_lan = true;
                if sample_loc.is_empty() {
                    sample_loc = "局域网 / 内网".to_string();
                }
            } else if let Some(entry) = geo_cache.get(&tk) {
                match entry.region {
                    crate::geo::GeoRegion::Lan => has_lan = true,
                    crate::geo::GeoRegion::China => has_cn = true,
                    crate::geo::GeoRegion::Overseas => has_overseas = true,
                    crate::geo::GeoRegion::Unknown => {}
                }
                if sample_loc.is_empty() && !entry.location.is_empty() {
                    sample_loc = entry.location.clone();
                }
            }
        }
        let (geo_region, geo_label) = if has_overseas && (has_cn || has_lan) {
            ("overseas".to_string(), "混合（含海外）".to_string())
        } else if has_overseas {
            ("overseas".to_string(), if sample_loc.is_empty() { "海外".to_string() } else { sample_loc })
        } else if has_cn {
            ("china".to_string(), if sample_loc.is_empty() { "中国大陆".to_string() } else { sample_loc })
        } else if has_lan {
            ("lan".to_string(), "局域网 / 内网".to_string())
        } else if domains.is_empty() && ips.is_empty() {
            ("unknown".to_string(), String::new())
        } else {
            ("unknown".to_string(), "查询属地中...".to_string())
        };

        let auto_direct_eligible = cfg.auto_direct_lan_and_cn
            && cfg_mode == "unset"
            && (geo_region == "lan" || geo_region == "china");

        let matched = match (cfg_mode.as_str(), live_mode.as_str()) {
            ("proxy", "proxy") | ("direct", "direct") => true,
            ("proxy", "idle") | ("direct", "idle") => true,
            ("unset", "direct") if auto_direct_eligible => true,
            _ => false,
        };

        let (rec_mode, rec_slot, rec_label) = if cfg_mode == "proxy" {
            ("proxy".to_string(), cfg_slot.clone(), format!("按规则修正（{}）", cfg.slot_name(&cfg_slot)))
        } else if auto_direct_eligible {
            ("direct".to_string(), "direct".to_string(), "属地国内/局域网 · 默认直连".to_string())
        } else if live_mode == "proxy" {
            let slot = if app_name.to_lowercase().contains("chatgpt")
                || app_name.to_lowercase().contains("codex")
                || app_name.to_lowercase().contains("antigravity")
            {
                "ai"
            } else {
                "default"
            };
            ("proxy".to_string(), slot.to_string(), format!("以实际为准：{}", cfg.slot_name(slot)))
        } else {
            ("direct".to_string(), "direct".to_string(), "设为直连并对齐".to_string())
        };

        let note = rule
            .map(|r| if r.desc.trim().is_empty() { "已配置应用规则".to_string() } else { r.desc.clone() })
            .unwrap_or_else(|| {
                if auto_direct_eligible {
                    format!("自动识别属地：{geo_label} · 默认直连")
                } else {
                    "Mihomo 实时发现的未配置进程".to_string()
                }
            });

        let row = TrafficCompareRow {
            key,
            glyph: glyph_of(&app_name),
            app: app_name,
            note,
            cfg_mode,
            cfg_slot,
            cfg_label: if auto_direct_eligible {
                "默认直连（属地识别）".to_string()
            } else {
                cfg_label
            },
            live_mode,
            live_label,
            live_meta,
            matched,
            domains,
            ips,
            bytes_text,
            rule_hit: if rule_hit.is_empty() { "MATCH".to_string() } else { rule_hit },
            conn_ids,
            geo_region,
            geo_label,
            recommended_fix_mode: rec_mode,
            recommended_fix_slot: rec_slot,
            recommended_fix_label: rec_label,
        };

        if matched {
            same_rows.push(row);
        } else {
            diff_rows.push(row);
        }
    }

    same_rows.extend(diff_rows);
    same_rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decoder_handles_basic_chunks() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), b"Wikipedia");
    }

    #[test]
    fn managed_rules_include_anti_loop_guardrails() {
        let cfg = ConfigV3::load();
        let rules = build_managed_rules(&cfg, "dummy");
        assert!(rules.iter().any(|r| r == "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"));
        assert!(rules.iter().any(|r| r == "PROCESS-NAME,clash-verge.exe,DIRECT"));
        assert!(rules.iter().any(|r| r == "PROCESS-NAME,verge-mihomo.exe,DIRECT"));
    }
}
