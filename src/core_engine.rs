use crate::config_v3::ConfigV3;
use crate::subscriptions::SubscriptionItem;
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::net::TcpListener;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const GEO_FILES: [&str; 4] = ["Country.mmdb", "ASN.mmdb", "geoip.dat", "geosite.dat"];

pub const MIHOMO_PINNED_VERSION: &str = "v1.19.35";
pub const MIHOMO_RELEASE_ASSET: &str = "mihomo-windows-amd64-compatible-v1.19.35.zip";
pub const MIHOMO_RELEASE_URL: &str =
    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip";
pub const MIHOMO_RELEASE_API_URL: &str =
    "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.35";

pub fn core_dir() -> PathBuf {
    let d = crate::core::data_dir().join("core");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn runtime_dir() -> PathBuf {
    let d = crate::core::data_dir().join("runtime");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn logs_dir() -> PathBuf {
    let d = crate::core::data_dir().join("logs");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn managed_core_exe() -> PathBuf {
    core_dir().join("mihomo.exe")
}

pub fn runtime_yaml_path() -> PathBuf {
    runtime_dir().join("runtime.yaml")
}

pub fn core_log_path() -> PathBuf {
    logs_dir().join("core.log")
}

/// Deterministic per-user isolated named pipe path (never collides with `verge-mihomo-*`).
pub fn nrg_pipe_path() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in user.to_lowercase().bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(r"\\.\pipe\netrouteguard-mihomo-{hash:016x}")
}

pub fn find_available_port(preferred: u16) -> u16 {
    let start = if preferred == 0 { 7892 } else { preferred };
    for offset in 0u16..50 {
        let p = start.saturating_add(offset);
        if p == 0 {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    start
}

pub fn is_port_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn rotate_log_if_needed(path: &Path, max_bytes: u64) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() < max_bytes {
        return;
    }
    let bak = path.with_file_name(format!(
        "{}.1",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("core.log")
    ));
    let _ = fs::remove_file(&bak);
    let _ = fs::rename(path, &bak);
}

#[derive(Debug, Clone)]
pub struct CoreAssetsStatus {
    pub exe_path: Option<PathBuf>,
    pub geo_present: usize,
    pub geo_total: usize,
    pub missing_geo: Vec<String>,
}

fn candidate_local_core_sources() -> Vec<PathBuf> {
    let mut list = vec![
        crate::core::exe_dir().join("core").join("mihomo.exe"),
        PathBuf::from(r"C:\Program Files\Clash Verge\verge-mihomo.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Clash Verge\verge-mihomo.exe"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        list.push(PathBuf::from(format!(
            r"{local}\Programs\Clash Verge\verge-mihomo.exe"
        )));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for seg in path_env.split(';') {
            let trimmed = seg.trim();
            if !trimmed.is_empty() {
                list.push(PathBuf::from(trimmed).join("mihomo.exe"));
            }
        }
    }
    list
}

fn candidate_geo_dirs() -> Vec<PathBuf> {
    let mut list = vec![
        crate::core::exe_dir().join("core"),
        crate::mihomo::clash_verge_dir(),
        PathBuf::from(r"C:\Program Files\Clash Verge\resources"),
        PathBuf::from(r"C:\Program Files (x86)\Clash Verge\resources"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        list.push(PathBuf::from(format!(
            r"{local}\Programs\Clash Verge\resources"
        )));
    }
    list
}

pub fn check_core_assets(custom_path: &str) -> CoreAssetsStatus {
    let custom = custom_path.trim();
    let exe_path = if !custom.is_empty() && Path::new(custom).is_file() {
        Some(PathBuf::from(custom))
    } else if managed_core_exe().is_file() {
        Some(managed_core_exe())
    } else {
        let bundled = crate::core::exe_dir().join("core").join("mihomo.exe");
        if bundled.is_file() {
            Some(bundled)
        } else {
            None
        }
    };

    let cdir = core_dir();
    let mut missing = Vec::new();
    for g in GEO_FILES {
        if !cdir.join(g).is_file() {
            missing.push(g.to_string());
        }
    }
    CoreAssetsStatus {
        exe_path,
        geo_present: GEO_FILES.len() - missing.len(),
        geo_total: GEO_FILES.len(),
        missing_geo: missing,
    }
}

/// Ensure `mihomo.exe` and Geo data exist inside `%APPDATA%\NetRouteGuard\core\`.
/// Copies from existing local Clash Verge / PATH / bundled `core\` directory (never runs in-place).
pub fn ensure_local_core_copied(custom_path: &str) -> Result<PathBuf, String> {
    let dst_dir = core_dir();
    let custom = custom_path.trim();
    if !custom.is_empty() {
        let cp = Path::new(custom);
        if cp.is_file() {
            let _ = copy_missing_geo_files(&dst_dir);
            return Ok(cp.to_path_buf());
        }
    }

    let target = managed_core_exe();
    if !target.is_file() {
        for src in candidate_local_core_sources() {
            if src.is_file() && src != target {
                let tmp = dst_dir.join("mihomo.exe.nrg.tmp");
                fs::copy(&src, &tmp)
                    .map_err(|e| format!("复制内核 {} 失败: {e}", src.display()))?;
                if fs::rename(&tmp, &target).is_err() {
                    fs::copy(&src, &target)
                        .map_err(|e| format!("保存内核 {} 失败: {e}", target.display()))?;
                    let _ = fs::remove_file(&tmp);
                }
                break;
            }
        }
    }
    let _ = copy_missing_geo_files(&dst_dir);

    if target.is_file() {
        Ok(target)
    } else {
        Err("未在本机找到 Mihomo 内核，请在「关于与更新 / 内核管理」中点击一键下载或手动导入".to_string())
    }
}

fn copy_missing_geo_files(dst_dir: &Path) -> usize {
    let mut copied = 0usize;
    let src_dirs = candidate_geo_dirs();
    for g in GEO_FILES {
        let dst = dst_dir.join(g);
        if dst.is_file() {
            continue;
        }
        for sd in &src_dirs {
            let s = sd.join(g);
            if s.is_file() && s != dst {
                if fs::copy(&s, &dst).is_ok() {
                    copied += 1;
                    break;
                }
            }
        }
    }
    copied
}

pub fn import_core_from_file(src_path: &Path) -> Result<String, String> {
    if !src_path.is_file() {
        return Err(format!("文件不存在：{}", src_path.display()));
    }
    let ext = src_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let dst_dir = core_dir();
    let dst_exe = managed_core_exe();

    if ext == "exe" {
        fs::copy(src_path, &dst_exe).map_err(|e| format!("复制内核失败: {e}"))?;
        let _ = copy_missing_geo_files(&dst_dir);
        return Ok(format!("已导入内核到 {}", dst_exe.display()));
    }
    if ext == "zip" {
        extract_mihomo_zip(src_path, &dst_dir)?;
        let _ = copy_missing_geo_files(&dst_dir);
        return Ok(format!("已解压导入内核到 {}", dst_exe.display()));
    }
    Err("仅支持导入 .exe 或 .zip 格式的 Mihomo 内核文件".to_string())
}

fn extract_mihomo_zip(zip_path: &Path, dst_dir: &Path) -> Result<(), String> {
    let stage = dst_dir.join("_extract_tmp");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("创建解压目录失败: {e}"))?;

    let z_esc = zip_path.to_string_lossy().replace('\'', "''");
    let s_esc = stage.to_string_lossy().replace('\'', "''");
    let ps = format!("Expand-Archive -LiteralPath '{z_esc}' -DestinationPath '{s_esc}' -Force");
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("解压压缩包失败: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_dir_all(&stage);
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("解压内核压缩包失败: {err}"));
    }

    let mut found_exe = None;
    if let Ok(entries) = fs::read_dir(&stage) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .and_then(|x| x.to_str())
                    .map(|x| x.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            {
                found_exe = Some(p);
                break;
            }
        }
    }
    let Some(exe_src) = found_exe else {
        let _ = fs::remove_dir_all(&stage);
        return Err("压缩包内未找到 mihomo 可执行文件".to_string());
    };
    let dst_exe = dst_dir.join("mihomo.exe");
    fs::copy(&exe_src, &dst_exe).map_err(|e| format!("写入 mihomo.exe 失败: {e}"))?;
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

fn fetch_pinned_asset_sha256(fallback_proxy_port: Option<u16>) -> Option<String> {
    let mut args = vec![
        "-fsSL".to_string(),
        "--ssl-revoke-best-effort".to_string(),
        "--connect-timeout".to_string(),
        "10".to_string(),
        "--max-time".to_string(),
        "20".to_string(),
        "-H".to_string(),
        "User-Agent: NetRouteGuard/4.0".to_string(),
    ];
    if let Some(p) = fallback_proxy_port {
        args.push("--proxy".to_string());
        args.push(format!("http://127.0.0.1:{p}"));
    }
    args.push(MIHOMO_RELEASE_API_URL.to_string());
    let out = Command::new("curl")
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let assets = val.get("assets")?.as_array()?;
    for a in assets {
        if a.get("name").and_then(|v| v.as_str()) == Some(MIHOMO_RELEASE_ASSET) {
            if let Some(digest) = a.get("digest").and_then(|v| v.as_str()) {
                let hex = digest.strip_prefix("sha256:").unwrap_or(digest).trim();
                if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(hex.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn download_file(url: &str, dst: &Path, proxy_port: Option<u16>) -> Result<(), String> {
    let dst_str = dst.to_string_lossy().to_string();
    let mut cfg = format!(
        "url = \"{}\"\nlocation\nsilent\nshow-error\nfail\nssl-revoke-best-effort\nconnect-timeout = 15\nmax-time = 240\noutput = \"{}\"\n",
        url.replace('\\', "\\\\").replace('"', "\\\""),
        dst_str.replace('\\', "/")
    );
    if let Some(p) = proxy_port {
        cfg.push_str(&format!("proxy = \"http://127.0.0.1:{p}\"\n"));
    }
    let mut child = Command::new("curl")
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("启动 curl 失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待下载完成失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("下载失败：{err}"));
    }
    Ok(())
}

/// Download pinned `MetaCubeX/mihomo` release archive, verify SHA-256 against GitHub API digest, and extract.
pub fn download_pinned_mihomo(
    mirror_prefix: &str,
    fallback_proxy_port: Option<u16>,
) -> Result<String, String> {
    let prefix = mirror_prefix.trim().trim_end_matches('/');
    let dl_url = if prefix.is_empty() {
        MIHOMO_RELEASE_URL.to_string()
    } else {
        format!("{prefix}/{MIHOMO_RELEASE_URL}")
    };
    let tmp_zip = std::env::temp_dir().join(format!("nrg_{MIHOMO_RELEASE_ASSET}"));
    let _ = fs::remove_file(&tmp_zip);

    if let Err(first_err) = download_file(&dl_url, &tmp_zip, None) {
        if let Some(p) = fallback_proxy_port {
            download_file(&dl_url, &tmp_zip, Some(p))
                .map_err(|e| format!("{first_err}；代理重试也失败：{e}"))?;
        } else {
            return Err(first_err);
        }
    }

    let len = fs::metadata(&tmp_zip).map(|m| m.len()).unwrap_or(0);
    if len < 5_000_000 {
        let _ = fs::remove_file(&tmp_zip);
        return Err("下载的内核压缩包异常（体积过小）".to_string());
    }

    // Verify SHA-256 against official GitHub release metadata digest when reachable
    let expected = fetch_pinned_asset_sha256(None)
        .or_else(|| fallback_proxy_port.and_then(|p| fetch_pinned_asset_sha256(Some(p))));
    if let Some(exp) = expected {
        let bytes = fs::read(&tmp_zip).map_err(|e| format!("读取压缩包校验失败: {e}"))?;
        let actual = crate::subscriptions::sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(&exp) {
            let _ = fs::remove_file(&tmp_zip);
            return Err(format!(
                "Mihomo 压缩包 SHA-256 校验失败（期望 {exp}，实际 {actual}）"
            ));
        }
    } else {
        let _ = fs::remove_file(&tmp_zip);
        return Err(
            "无法获取官方 GitHub Release SHA-256 校验摘要，出于安全考虑已中止；请稍后重试或手动导入本地内核"
                .to_string(),
        );
    }

    let res = extract_mihomo_zip(&tmp_zip, &core_dir());
    let _ = fs::remove_file(&tmp_zip);
    res?;
    let _ = copy_missing_geo_files(&core_dir());
    Ok(format!("已下载并校验 Mihomo {MIHOMO_PINNED_VERSION}"))
}

fn default_dns_mapping() -> YamlValue {
    let yaml = r#"
enable: true
ipv6: true
enhanced-mode: fake-ip
fake-ip-range: 198.18.0.1/16
fake-ip-filter:
  - localhost
  - +.lan
  - +.local
  - +.msftconnecttest.com
  - +.msftncsi.com
  - time.*.com
  - ntp.*.com
  - geosite:private
  - geosite:cn
default-nameserver:
  - 223.5.5.5
  - 119.29.29.29
proxy-server-nameserver:
  - https://doh.pub/dns-query
  - https://dns.alidns.com/dns-query
nameserver:
  - https://dns.alidns.com/dns-query
  - https://doh.pub/dns-query
"#;
    serde_yaml_ng::from_str(yaml).unwrap_or(YamlValue::Null)
}

fn default_sniffer_mapping() -> YamlValue {
    let yaml = r#"
enable: true
force-dns-mapping: true
parse-pure-ip: true
override-destination: true
sniff:
  TLS:
    ports: [443, 8443]
  HTTP:
    ports: [80, 8080, 8880]
  QUIC:
    ports: [443, 8443]
"#;
    serde_yaml_ng::from_str(yaml).unwrap_or(YamlValue::Null)
}

fn ensure_dns_fake_ip_filter(dns_val: &mut YamlValue) {
    let Some(map) = dns_val.as_mapping_mut() else {
        return;
    };
    let key = YamlValue::String("fake-ip-filter".to_string());
    let seq = map
        .entry(key)
        .or_insert_with(|| YamlValue::Sequence(Vec::new()));
    if let Some(arr) = seq.as_sequence_mut() {
        let existing: HashSet<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
            .collect();
        for required in ["localhost", "+.lan", "+.local"] {
            if !existing.contains(required) {
                arr.push(YamlValue::String(required.to_string()));
            }
        }
    }
}

/// Build the complete standalone runtime YAML for the embedded Mihomo core.
pub fn build_runtime_yaml(
    sub_yaml_text: &str,
    cfg: &ConfigV3,
    sub_uid: &str,
    mixed_port: u16,
    pipe_path: &str,
    tun_enable: bool,
) -> Result<String, String> {
    let root_val: YamlValue = serde_yaml_ng::from_str(sub_yaml_text)
        .map_err(|e| format!("解析当前订阅 YAML 失败: {e}"))?;
    let mut map: Mapping = match root_val {
        YamlValue::Mapping(m) => m,
        _ => return Err("订阅 YAML 顶层必须是键值对映射".to_string()),
    };

    // Strip conflicting inbound/controller keys owned by NetRouteGuard
    for k in [
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "external-controller",
        "external-controller-unix",
        "secret",
    ] {
        map.remove(&YamlValue::String(k.to_string()));
    }

    let mode = match cfg.core.mode.as_str() {
        "global" | "direct" | "rule" => cfg.core.mode.as_str(),
        _ => "rule",
    };
    let stack = match cfg.core.tun_stack.as_str() {
        "system" | "gvisor" | "mixed" | "mips" => cfg.core.tun_stack.as_str(),
        _ => "mixed",
    };

    map.insert("mixed-port".into(), YamlValue::from(mixed_port as u64));
    map.insert("allow-lan".into(), YamlValue::Bool(cfg.core.allow_lan));
    map.insert("bind-address".into(), YamlValue::String("*".to_string()));
    map.insert("ipv6".into(), YamlValue::Bool(cfg.core.ipv6));
    map.insert("mode".into(), YamlValue::String(mode.to_string()));
    map.insert("log-level".into(), YamlValue::String("info".to_string()));
    map.insert("unified-delay".into(), YamlValue::Bool(true));
    map.insert(
        "external-controller".into(),
        YamlValue::String(String::new()),
    );
    map.insert(
        "external-controller-pipe".into(),
        YamlValue::String(pipe_path.to_string()),
    );
    map.insert("find-process-mode".into(), YamlValue::String("strict".to_string()));

    let mut tun = Mapping::new();
    tun.insert("enable".into(), YamlValue::Bool(tun_enable));
    tun.insert("stack".into(), YamlValue::String(stack.to_string()));
    tun.insert("auto-route".into(), YamlValue::Bool(true));
    tun.insert("strict-route".into(), YamlValue::Bool(false));
    tun.insert("auto-detect-interface".into(), YamlValue::Bool(true));
    tun.insert(
        "dns-hijack".into(),
        YamlValue::Sequence(vec![YamlValue::String("any:53".to_string())]),
    );
    tun.insert("mtu".into(), YamlValue::from(1500u64));
    map.insert("tun".into(), YamlValue::Mapping(tun));

    map.insert("sniffer".into(), default_sniffer_mapping());

    if let Some(dns_val) = map.get_mut(&YamlValue::String("dns".to_string())) {
        ensure_dns_fake_ip_filter(dns_val);
    } else {
        map.insert("dns".into(), default_dns_mapping());
    }

    // Prepend NetRouteGuard managed rules (anti-loop + user rules) in front of subscription rules
    let mut managed = crate::mihomo::build_managed_rules(cfg, sub_uid);
    for self_proc in ["NetRouteGuard.exe", "mihomo.exe"] {
        let rule = format!("PROCESS-NAME,{self_proc},DIRECT");
        if !managed.iter().any(|r| r.eq_ignore_ascii_case(&rule)) {
            managed.insert(0, rule);
        }
    }

    let mut final_rules: Vec<YamlValue> = managed
        .into_iter()
        .map(YamlValue::String)
        .collect();
    if let Some(existing) = map
        .get(&YamlValue::String("rules".to_string()))
        .and_then(|v| v.as_sequence())
    {
        for r in existing {
            final_rules.push(r.clone());
        }
    }
    map.insert("rules".into(), YamlValue::Sequence(final_rules));

    serde_yaml_ng::to_string(&YamlValue::Mapping(map))
        .map_err(|e| format!("序列化运行态 YAML 失败: {e}"))
}

pub fn validate_runtime_yaml(core_exe: &Path, yaml_path: &Path) -> Result<(), String> {
    let out = Command::new(core_exe)
        .args([
            "-t",
            "-d",
            &core_dir().to_string_lossy(),
            "-f",
            &yaml_path.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行内核配置校验失败: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = format!("{stdout} {stderr}").trim().to_string();
        Err(format!("Mihomo 配置校验未通过：{detail}"))
    }
}

struct JobGuard(HANDLE);
unsafe impl Send for JobGuard {}
unsafe impl Sync for JobGuard {}

impl JobGuard {
    fn create_kill_on_close() -> Option<Self> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }

    fn assign(&self, child: &Child) {
        unsafe {
            let _ = AssignProcessToJobObject(self.0, child.as_raw_handle() as HANDLE);
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EngineSnapshot {
    pub running: bool,
    pub active_port: u16,
    pub pipe_path: String,
    pub pid: Option<u32>,
    pub core_exe: Option<PathBuf>,
    pub last_error: String,
    pub restart_count: u32,
}

struct EngineInner {
    child: Option<Child>,
    job: Option<JobGuard>,
    should_run: bool,
    active_port: u16,
    pipe_path: String,
    core_exe: Option<PathBuf>,
    last_error: String,
    restart_count: u32,
}

#[derive(Clone)]
pub struct CoreManager {
    inner: Arc<Mutex<EngineInner>>,
    stop_watchdog: Arc<AtomicBool>,
}

impl CoreManager {
    pub fn new() -> Self {
        let mgr = Self {
            inner: Arc::new(Mutex::new(EngineInner {
                child: None,
                job: None,
                should_run: false,
                active_port: 7892,
                pipe_path: nrg_pipe_path(),
                core_exe: None,
                last_error: String::new(),
                restart_count: 0,
            })),
            stop_watchdog: Arc::new(AtomicBool::new(false)),
        };
        mgr.spawn_watchdog();
        mgr
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut running = false;
        let mut pid = None;
        if let Some(ref mut ch) = guard.child {
            match ch.try_wait() {
                Ok(None) => {
                    running = true;
                    pid = Some(ch.id());
                }
                _ => {
                    guard.child = None;
                }
            }
        }
        EngineSnapshot {
            running,
            active_port: guard.active_port,
            pipe_path: guard.pipe_path.clone(),
            pid,
            core_exe: guard.core_exe.clone(),
            last_error: guard.last_error.clone(),
            restart_count: guard.restart_count,
        }
    }

    pub fn write_and_validate_runtime(
        &self,
        cfg: &ConfigV3,
        sub: &SubscriptionItem,
        sub_yaml_text: &str,
        core_exe: &Path,
        port: u16,
        tun_enable: bool,
    ) -> Result<PathBuf, String> {
        let pipe = nrg_pipe_path();
        let yaml = build_runtime_yaml(sub_yaml_text, cfg, &sub.uid, port, &pipe, tun_enable)?;
        let check_path = runtime_dir().join("runtime_check.yaml");
        fs::write(&check_path, &yaml).map_err(|e| format!("写入校验配置失败: {e}"))?;
        if let Err(e) = validate_runtime_yaml(core_exe, &check_path) {
            let _ = fs::remove_file(&check_path);
            return Err(e);
        }
        let target = runtime_yaml_path();
        if fs::rename(&check_path, &target).is_err() {
            fs::write(&target, &yaml).map_err(|e| format!("写入运行态配置失败: {e}"))?;
            let _ = fs::remove_file(&check_path);
        }
        Ok(target)
    }

    pub fn start_with_subscription(
        &self,
        cfg: &ConfigV3,
        sub: &SubscriptionItem,
        sub_yaml_path: &Path,
        tun_enable: bool,
    ) -> Result<u16, String> {
        let core_exe = ensure_local_core_copied(&cfg.core.custom_core_path)?;
        let sub_yaml_text = fs::read_to_string(sub_yaml_path)
            .map_err(|e| format!("读取激活订阅 YAML 失败: {e}"))?;

        // Stop previous child before probing preferred port cleanly
        self.stop();

        let port = find_available_port(cfg.core.mixed_port);
        let runtime_path =
            self.write_and_validate_runtime(cfg, sub, &sub_yaml_text, &core_exe, port, tun_enable)?;

        self.spawn_child(&core_exe, &runtime_path, port)?;

        // Restore saved selected nodes for this subscription once pipe is ready
        if !sub.selected_nodes.is_empty() {
            for (grp, node) in &sub.selected_nodes {
                let _ = crate::mihomo::select_proxy(grp, node);
            }
        }
        Ok(port)
    }

    pub fn hot_reload_with_subscription(
        &self,
        cfg: &ConfigV3,
        sub: &SubscriptionItem,
        sub_yaml_path: &Path,
        tun_enable: bool,
    ) -> Result<u16, String> {
        let snap = self.snapshot();
        if !snap.running {
            return self.start_with_subscription(cfg, sub, sub_yaml_path, tun_enable);
        }
        let core_exe = snap
            .core_exe
            .unwrap_or_else(managed_core_exe);
        let sub_yaml_text = fs::read_to_string(sub_yaml_path)
            .map_err(|e| format!("读取激活订阅 YAML 失败: {e}"))?;
        let runtime_path = self.write_and_validate_runtime(
            cfg,
            sub,
            &sub_yaml_text,
            &core_exe,
            snap.active_port,
            tun_enable,
        )?;
        crate::mihomo::reload_runtime_config(&runtime_path)?;
        if !sub.selected_nodes.is_empty() {
            for (grp, node) in &sub.selected_nodes {
                let _ = crate::mihomo::select_proxy(grp, node);
            }
        }
        Ok(snap.active_port)
    }

    fn spawn_child(&self, core_exe: &Path, runtime_path: &Path, port: u16) -> Result<(), String> {
        let log_path = core_log_path();
        rotate_log_if_needed(&log_path, MAX_LOG_BYTES);
        let log_file = File::options()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok();
        let stdout_cfg = log_file
            .as_ref()
            .and_then(|f| f.try_clone().ok())
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);
        let stderr_cfg = log_file
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);

        let child = Command::new(core_exe)
            .args([
                "-d",
                &core_dir().to_string_lossy(),
                "-f",
                &runtime_path.to_string_lossy(),
            ])
            .stdout(stdout_cfg)
            .stderr(stderr_cfg)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("启动 Mihomo 内核失败: {e}"))?;

        let job = JobGuard::create_kill_on_close();
        if let Some(ref j) = job {
            j.assign(&child);
        }

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.child = Some(child);
            g.job = job;
            g.should_run = true;
            g.active_port = port;
            g.core_exe = Some(core_exe.to_path_buf());
            g.last_error.clear();
            g.restart_count = 0;
        }

        // Wait up to 4.5s for named pipe API readiness
        let deadline = Instant::now() + Duration::from_millis(4500);
        while Instant::now() < deadline {
            if crate::mihomo::fetch_status().connected {
                return Ok(());
            }
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut ch) = g.child {
                    if let Ok(Some(status)) = ch.try_wait() {
                        let msg = format!("Mihomo 内核启动后立即退出（{status}），请查看 logs\\core.log");
                        g.child = None;
                        g.should_run = false;
                        g.last_error = msg.clone();
                        return Err(msg);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err("Mihomo 内核启动超时，控制管道未就绪".to_string())
    }

    pub fn stop(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.should_run = false;
        if let Some(mut child) = g.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        g.job = None;
    }

    pub fn shutdown_watchdog(&self) {
        self.stop_watchdog.store(true, Ordering::SeqCst);
        self.stop();
    }

    fn spawn_watchdog(&self) {
        let inner = self.inner.clone();
        let stop_flag = self.stop_watchdog.clone();
        std::thread::spawn(move || {
            let backoffs = [2u64, 5, 15];
            while !stop_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(2));
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let need_restart = {
                    let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.should_run {
                        None
                    } else if let Some(ref mut ch) = g.child {
                        match ch.try_wait() {
                            Ok(None) => None,
                            Ok(Some(code)) => {
                                g.child = None;
                                if g.restart_count >= backoffs.len() as u32 {
                                    g.should_run = false;
                                    g.last_error = format!(
                                        "Mihomo 内核连续崩溃（{code}），已停止自动重启"
                                    );
                                    None
                                } else {
                                    let delay = backoffs[g.restart_count as usize];
                                    g.restart_count += 1;
                                    let exe = g.core_exe.clone();
                                    let port = g.active_port;
                                    g.last_error = format!("内核异常退出（{code}），{delay}s 后自动重启");
                                    exe.map(|e| (e, port, delay))
                                }
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    }
                };

                if let Some((exe, port, delay)) = need_restart {
                    std::thread::sleep(Duration::from_secs(delay));
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let rt = runtime_yaml_path();
                    if !rt.is_file() {
                        continue;
                    }
                    let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.should_run {
                        continue;
                    }
                    let log_file = File::options()
                        .create(true)
                        .append(true)
                        .open(core_log_path())
                        .ok();
                    let stdout_cfg = log_file
                        .as_ref()
                        .and_then(|f| f.try_clone().ok())
                        .map(Stdio::from)
                        .unwrap_or_else(Stdio::null);
                    let stderr_cfg = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);
                    if let Ok(ch) = Command::new(&exe)
                        .args([
                            "-d",
                            &core_dir().to_string_lossy(),
                            "-f",
                            &rt.to_string_lossy(),
                        ])
                        .stdout(stdout_cfg)
                        .stderr(stderr_cfg)
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn()
                    {
                        let job = JobGuard::create_kill_on_close();
                        if let Some(ref j) = job {
                            j.assign(&ch);
                        }
                        g.child = Some(ch);
                        g.job = job;
                        g.active_port = port;
                        g.last_error.clear();
                    }
                }
            }
        });
    }
}

impl Drop for CoreManager {
    fn drop(&mut self) {
        // Only stop when the last Arc reference disappears.
        if Arc::strong_count(&self.inner) == 1 {
            self.stop_watchdog.store(true, Ordering::SeqCst);
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_yaml_injects_port_pipe_tun_and_guardrails() {
        let sub = "\
proxies:
  - {name: n1, type: ss, server: 1.2.3.4, port: 443}
proxy-groups:
  - {name: Auto, type: select, proxies: [n1]}
rules:
  - MATCH,Auto
";
        let cfg = ConfigV3::load();
        let out = build_runtime_yaml(
            sub,
            &cfg,
            "s1",
            7892,
            r"\\.\pipe\netrouteguard-mihomo-test",
            true,
        )
        .unwrap();
        let val: YamlValue = serde_yaml_ng::from_str(&out).unwrap();
        assert_eq!(val.get("mixed-port").and_then(|v| v.as_u64()), Some(7892));
        assert_eq!(
            val.get("external-controller").and_then(|v| v.as_str()),
            Some("")
        );
        assert_eq!(
            val.get("external-controller-pipe").and_then(|v| v.as_str()),
            Some(r"\\.\pipe\netrouteguard-mihomo-test")
        );
        assert_eq!(
            val.get("tun")
                .and_then(|t| t.get("enable"))
                .and_then(|e| e.as_bool()),
            Some(true)
        );
        let rules = val.get("rules").and_then(|v| v.as_sequence()).unwrap();
        assert!(rules
            .iter()
            .any(|r| r.as_str() == Some("PROCESS-NAME,NetRouteGuard.exe,DIRECT")));
        assert!(rules
            .iter()
            .any(|r| r.as_str() == Some("PROCESS-NAME,mihomo.exe,DIRECT")));
        assert_eq!(rules.last().and_then(|v| v.as_str()), Some("MATCH,Auto"));
    }

    #[test]
    fn find_available_port_skips_occupied_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied = listener.local_addr().unwrap().port();
        assert!(!is_port_free(occupied));
        let picked = find_available_port(occupied);
        assert_ne!(picked, occupied);
    }

    #[test]
    fn log_rotation_renames_when_over_limit() {
        let dir = std::env::temp_dir().join(format!("nrg_log_rot_{}", crate::subscriptions::next_sub_uid()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("core.log");
        fs::write(&log, vec![b'a'; 200]).unwrap();
        rotate_log_if_needed(&log, 100);
        assert!(!log.exists());
        assert!(dir.join("core.log.1").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
