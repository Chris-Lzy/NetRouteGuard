use crate::config_v3::{ConfigV3, RouteRule};
use crate::subscriptions::SubscriptionStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

#[derive(Debug, Clone)]
pub struct ClashSubscription {
    pub uid: String,
    pub name: String,
    pub is_current: bool,
    pub groups: Vec<String>,
}

impl ClashSubscription {
    pub fn from_store(store: &SubscriptionStore) -> Vec<Self> {
        let mut out: Vec<Self> = store
            .items
            .iter()
            .map(|s| Self {
                uid: s.uid.clone(),
                name: s.name.clone(),
                is_current: s.uid == store.current_uid,
                groups: s.groups.clone(),
            })
            .collect();
        out.sort_by(|a, b| b.is_current.cmp(&a.is_current).then_with(|| a.name.cmp(&b.name)));
        out
    }
}

#[derive(Debug, Clone)]
pub struct MihomoStatus {
    pub connected: bool,
    pub endpoint_label: String,
    pub version: String,
    pub tun_enabled: bool,
    pub mixed_port: Option<u16>,
    pub mode: String,
    pub error: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProxyGroupInfo {
    pub name: String,
    pub kind: String, // "Selector" | "URLTest" | "Fallback" | "LoadBalance"
    pub now: String,
    pub all: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProxySnapshot {
    pub groups: Vec<ProxyGroupInfo>,
    pub delays: HashMap<String, Option<u32>>,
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
    #[allow(dead_code)]
    #[serde(default)]
    pub network: String,
    #[allow(dead_code)]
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
    #[allow(dead_code)]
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
    #[allow(dead_code)]
    pub recommended_fix_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReloadBody {
    path: String,
}

/// Read-only location of Clash Verge Rev user data (used only for one-click migration / Geo copy).
pub fn clash_verge_dir() -> PathBuf {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    PathBuf::from(appdata).join("io.github.clash-verge-rev.clash-verge-rev")
}

pub fn is_external_clash_verge_running() -> bool {
    let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq clash-verge.exe", "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    text.contains("\"clash-verge.exe\"")
}

pub fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
        return Err(format!("内嵌 Mihomo 管道未就绪 ({pipe_path})"));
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
    let is_chunked = head.lines().any(|l| {
        let low = l.to_lowercase();
        low.contains("transfer-encoding:") && low.contains("chunked")
    });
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
) -> Result<(u16, String), String> {
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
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

/// Talk exclusively to NetRouteGuard's own isolated embedded Mihomo named pipe.
fn mihomo_request(method: &str, path: &str, body: Option<&str>) -> Result<(String, u16, String), String> {
    let pipe = crate::core_engine::nrg_pipe_path();
    let mut f = open_pipe_file(&pipe)?;
    let (code, resp) = http_request_over_stream(&mut f, method, path, body)?;
    let short = pipe.rsplit('\\').next().unwrap_or(&pipe).to_string();
    Ok((short, code, resp))
}

pub fn fetch_status() -> MihomoStatus {
    let (endpoint, code, body) = match mihomo_request("GET", "/version", None) {
        Ok(v) => v,
        Err(e) => {
            return MihomoStatus {
                connected: false,
                endpoint_label: "未启动".to_string(),
                version: String::new(),
                tun_enabled: false,
                mixed_port: None,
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
            mixed_port: None,
            mode: String::new(),
            error: format!("HTTP {code}"),
        };
    }
    let version = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();

    let (tun_enabled, mixed_port, mode) = match mihomo_request("GET", "/configs", None) {
        Ok((_, 200, cfg_body)) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&cfg_body) {
                let tun = v
                    .get("tun")
                    .and_then(|t| t.get("enable"))
                    .and_then(|e| e.as_bool())
                    .unwrap_or(false);
                let mp = v
                    .get("mixed-port")
                    .and_then(|p| p.as_u64())
                    .filter(|&p| (1..=65535).contains(&p))
                    .map(|p| p as u16);
                let mode = v
                    .get("mode")
                    .and_then(|m| m.as_str())
                    .unwrap_or("rule")
                    .to_string();
                (tun, mp, mode)
            } else {
                (false, None, String::new())
            }
        }
        _ => (false, None, String::new()),
    };

    MihomoStatus {
        connected: true,
        endpoint_label: endpoint,
        version,
        tun_enabled,
        mixed_port,
        mode,
        error: String::new(),
    }
}

pub fn query_live_tun_enabled() -> Option<bool> {
    let (_, code, body) = mihomo_request("GET", "/configs", None).ok()?;
    if code != 200 {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|e| e.as_bool()))
}

pub fn reload_runtime_config(runtime_path: &Path) -> Result<(), String> {
    let payload = serde_json::to_string(&ReloadBody {
        path: runtime_path.to_string_lossy().to_string(),
    })
    .unwrap_or_default();
    let (_ep, code, body) = mihomo_request("PUT", "/configs?force=true", Some(&payload))?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("热重载 Mihomo 失败（HTTP {code}）: {body}"))
    }
}

pub fn set_mode(mode: &str) -> Result<(), String> {
    let clean = match mode {
        "global" | "direct" | "rule" => mode,
        _ => return Err(format!("不支持的代理模式：{mode}")),
    };
    let body = format!("{{\"mode\":\"{clean}\"}}");
    let (_ep, code, resp) = mihomo_request("PATCH", "/configs", Some(&body))?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("切换代理模式失败（HTTP {code}）: {resp}"))
    }
}

pub fn set_tun_enabled(enable: bool) -> Result<String, String> {
    let body = format!("{{\"tun\":{{\"enable\":{enable}}}}}");
    let (ep, code, resp) = mihomo_request("PATCH", "/configs", Some(&body))?;
    if !(200..300).contains(&code) {
        return Err(format!("切换 TUN 失败（HTTP {code}）: {resp}"));
    }
    let mut verified = None;
    for attempt in 0..8 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(120));
        }
        if let Some(cur) = query_live_tun_enabled() {
            verified = Some(cur);
            if cur == enable {
                return Ok(format!(
                    "已通过 {ep} {} TUN",
                    if enable { "开启" } else { "关闭" }
                ));
            }
        }
    }
    Err(format!(
        "已下发 TUN={} 请求，但回读仍为 {:?}",
        enable, verified
    ))
}

pub fn set_system_proxy_with_port(enable: bool, port: u16, bypass: &str) -> Result<String, String> {
    let mut wininet = crate::core::get_wininet_proxy();
    wininet.proxy_enable = enable;
    if enable {
        let p = if port == 0 { 7892 } else { port };
        wininet.proxy_server = format!("127.0.0.1:{p}");
        let bp = bypass.trim();
        if !bp.is_empty() {
            wininet.proxy_override = bp.to_string();
        } else if wininet.proxy_override.trim().is_empty() {
            wininet.proxy_override =
                "localhost;127.*;192.168.*;10.*;172.16.*;*.local;<local>".to_string();
        }
    }
    crate::core::set_wininet_proxy(&wininet, false)?;
    let actual = get_system_proxy_enabled();
    if actual != enable {
        return Err(format!("写入系统代理={enable} 后回读仍为 {actual}"));
    }
    Ok(if enable {
        format!("127.0.0.1:{port}")
    } else {
        "已关闭".to_string()
    })
}

pub fn get_system_proxy_enabled() -> bool {
    crate::core::get_wininet_proxy().proxy_enable
}

pub fn is_system_proxy_pointing_to(port: u16) -> bool {
    let w = crate::core::get_wininet_proxy();
    w.proxy_enable && w.proxy_server.trim() == format!("127.0.0.1:{port}")
}

pub fn parse_proxies_snapshot(body: &str) -> Result<ProxySnapshot, String> {
    let val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("解析 /proxies 响应失败: {e}"))?;
    let Some(map) = val.get("proxies").and_then(|v| v.as_object()) else {
        return Ok(ProxySnapshot::default());
    };
    let mut groups = Vec::new();
    let mut delays = HashMap::new();

    for (name, item) in map {
        let kind = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let last_delay = item
            .get("history")
            .and_then(|h| h.as_array())
            .and_then(|arr| arr.last())
            .and_then(|e| e.get("delay"))
            .and_then(|d| d.as_u64())
            .filter(|&d| d > 0)
            .map(|d| d as u32);
        delays.insert(name.clone(), last_delay);

        if matches!(
            kind.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance"
        ) {
            let now = item
                .get("now")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let all = item
                .get("all")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            groups.push(ProxyGroupInfo {
                name: name.clone(),
                kind,
                now,
                all,
            });
        }
    }

    groups.sort_by(|a, b| {
        let rank = |g: &ProxyGroupInfo| {
            if g.name == "GLOBAL" {
                2
            } else if g.kind == "Selector" {
                0
            } else {
                1
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });

    Ok(ProxySnapshot { groups, delays })
}

pub fn fetch_proxies() -> Result<ProxySnapshot, String> {
    let (_ep, code, body) = mihomo_request("GET", "/proxies", None)?;
    if code != 200 {
        return Err(format!("读取 /proxies 失败：HTTP {code}"));
    }
    parse_proxies_snapshot(&body)
}

pub fn select_proxy(group: &str, node: &str) -> Result<(), String> {
    let path = format!("/proxies/{}", url_encode_segment(group));
    let body = serde_json::json!({ "name": node }).to_string();
    let (_ep, code, resp) = mihomo_request("PUT", &path, Some(&body))?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("切换节点失败（HTTP {code}）: {resp}"))
    }
}

pub fn test_proxy_delay(name: &str, test_url: &str, timeout_ms: u32) -> Result<u32, String> {
    let enc_name = url_encode_segment(name);
    let enc_url = url_encode_segment(if test_url.trim().is_empty() {
        "https://www.gstatic.com/generate_204"
    } else {
        test_url.trim()
    });
    let path = format!("/proxies/{enc_name}/delay?timeout={timeout_ms}&url={enc_url}");
    let (_ep, code, body) = mihomo_request("GET", &path, None)?;
    if code != 200 {
        return Err(format!("测速失败（HTTP {code}）"));
    }
    let val: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("解析测速结果失败: {e}"))?;
    val.get("delay")
        .and_then(|d| d.as_u64())
        .map(|d| d as u32)
        .ok_or_else(|| "节点超时或不可达".to_string())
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
        let path = format!("/connections/{}", url_encode_segment(id.trim()));
        if let Ok((_, code, _)) = mihomo_request("DELETE", &path, None) {
            if (200..300).contains(&code) {
                closed += 1;
            }
        }
    }
    closed
}

#[allow(dead_code)]
pub fn open_clash_verge() -> Result<String, String> {
    let candidates = [
        r"C:\Program Files\Clash Verge\clash-verge.exe".to_string(),
        r"C:\Program Files (x86)\Clash Verge\clash-verge.exe".to_string(),
        std::env::var("LOCALAPPDATA")
            .map(|d| format!(r"{d}\Programs\Clash Verge\clash-verge.exe"))
            .unwrap_or_default(),
    ];
    for p in candidates {
        if !p.is_empty() && Path::new(&p).exists() {
            std::process::Command::new(&p)
                .creation_flags(DETACHED_PROCESS)
                .spawn()
                .map_err(|e| format!("启动 Clash Verge 失败: {e}"))?;
            return Ok("已启动 Clash Verge".to_string());
        }
    }
    Err("未找到 Clash Verge 安装路径".to_string())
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
        "PROCESS-NAME,NetRouteGuard.exe,DIRECT".to_string(),
        "PROCESS-NAME,mihomo.exe,DIRECT".to_string(),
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
    let mut out = vec!["rules:".to_string()];
    for line in build_managed_rules(cfg, sub_uid) {
        out.push(format!("  - '{line}'"));
    }
    out.join("\n")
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
        if !c.metadata.host.is_empty()
            && !entry.domains.contains(&c.metadata.host)
            && entry.domains.len() < 8
        {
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
        format!(
            "{}{}",
            chars[0].to_ascii_uppercase(),
            chars[1].to_ascii_uppercase()
        )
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
        if crate::core::is_proxy_client_process(&key) || key == "netrouteguard.exe" {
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
                        format!(
                            "代理（{}）",
                            l.sample_chain.split(" ← ").last().unwrap_or(&grp)
                        )
                    };
                    (
                        "proxy".to_string(),
                        lbl,
                        format!("{} 条连接走代理", l.proxy_count),
                        l.domains.clone(),
                        l.ips.clone(),
                        format!(
                            "{} ↑ / {} ↓",
                            format_bytes(l.upload),
                            format_bytes(l.download)
                        ),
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
                    format!(
                        "{} ↑ / {} ↓",
                        format_bytes(l.upload),
                        format_bytes(l.download)
                    ),
                    l.sample_rule.clone(),
                    l.conn_ids.clone(),
                ),
                Some(l) => (
                    "mixed".to_string(),
                    "混合（代理+直连）".to_string(),
                    format!("{} 条代理 · {} 条直连", l.proxy_count, l.direct_count),
                    l.domains.clone(),
                    l.ips.clone(),
                    format!(
                        "{} ↑ / {} ↓",
                        format_bytes(l.upload),
                        format_bytes(l.download)
                    ),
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
            (
                "overseas".to_string(),
                if sample_loc.is_empty() {
                    "海外".to_string()
                } else {
                    sample_loc
                },
            )
        } else if has_cn {
            (
                "china".to_string(),
                if sample_loc.is_empty() {
                    "中国大陆".to_string()
                } else {
                    sample_loc
                },
            )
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
            (
                "proxy".to_string(),
                cfg_slot.clone(),
                format!("按规则修正（{}）", cfg.slot_name(&cfg_slot)),
            )
        } else if auto_direct_eligible {
            (
                "direct".to_string(),
                "direct".to_string(),
                "属地国内/局域网 · 默认直连".to_string(),
            )
        } else if live_mode == "proxy" {
            let slot = if app_name.to_lowercase().contains("chatgpt")
                || app_name.to_lowercase().contains("codex")
                || app_name.to_lowercase().contains("antigravity")
            {
                "ai"
            } else {
                "default"
            };
            (
                "proxy".to_string(),
                slot.to_string(),
                format!("以实际为准：{}", cfg.slot_name(slot)),
            )
        } else {
            (
                "direct".to_string(),
                "direct".to_string(),
                "设为直连并对齐".to_string(),
            )
        };

        let note = rule
            .map(|r| {
                if r.desc.trim().is_empty() {
                    "已配置应用规则".to_string()
                } else {
                    r.desc.clone()
                }
            })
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
            rule_hit: if rule_hit.is_empty() {
                "MATCH".to_string()
            } else {
                rule_hit
            },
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
        assert!(rules
            .iter()
            .any(|r| r == "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"));
        assert!(rules
            .iter()
            .any(|r| r == "PROCESS-NAME,NetRouteGuard.exe,DIRECT"));
        assert!(rules.iter().any(|r| r == "PROCESS-NAME,mihomo.exe,DIRECT"));
    }

    #[test]
    fn url_encode_handles_unicode_and_spaces() {
        assert_eq!(
            url_encode_segment("🤖 AI·住宅"),
            "%F0%9F%A4%96%20AI%C2%B7%E4%BD%8F%E5%AE%85"
        );
        assert_eq!(url_encode_segment("Auto_01-US.v2~a"), "Auto_01-US.v2~a");
    }

    #[test]
    fn parse_proxies_extracts_groups_and_delays() {
        let body = r#"{
          "proxies": {
            "DIRECT": {"type": "Direct", "history": []},
            "NodeUS": {"type": "Vmess", "history": [{"delay": 128}]},
            "AI": {"type": "Selector", "now": "NodeUS", "all": ["NodeUS", "DIRECT"], "history": [{"delay": 95}]}
          }
        }"#;
        let snap = parse_proxies_snapshot(body).unwrap();
        assert_eq!(snap.groups.len(), 1);
        assert_eq!(snap.groups[0].name, "AI");
        assert_eq!(snap.groups[0].now, "NodeUS");
        assert_eq!(snap.delays.get("NodeUS"), Some(&Some(128)));
        assert_eq!(snap.delays.get("DIRECT"), Some(&None));
    }
}
