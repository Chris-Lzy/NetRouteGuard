use crate::secrets::SecretStore;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value as YamlValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_SUB_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB hard cap

pub const SECRET_SUB_URL_PREFIX: &str = "sub_url:";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionUsage {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionItem {
    pub uid: String,
    pub name: String,
    /// "remote" | "local"
    pub kind: String,
    /// File name inside `<data_dir>/subscriptions/`
    pub file: String,
    #[serde(default = "default_update_interval")]
    pub update_interval_mins: u64,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub last_updated_ts: u64,
    #[serde(default)]
    pub usage: SubscriptionUsage,
    /// Persisted proxy group -> selected node name for this subscription.
    #[serde(default)]
    pub selected_nodes: BTreeMap<String, String>,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub has_remote_url: bool,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub groups: Vec<String>,
}

fn default_update_interval() -> u64 {
    1440
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionStore {
    #[serde(default)]
    pub current_uid: String,
    #[serde(default)]
    pub items: Vec<SubscriptionItem>,
}

pub fn subscriptions_dir() -> PathBuf {
    let d = crate::core::data_dir().join("subscriptions");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn index_file() -> PathBuf {
    subscriptions_dir().join("index.json")
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

pub fn next_sub_uid() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("s_{nanos:x}")
}

pub fn secret_url_key(uid: &str) -> String {
    format!("{SECRET_SUB_URL_PREFIX}{uid}")
}

pub fn parse_groups_from_yaml_text(text: &str) -> Vec<String> {
    let mut groups = vec!["DIRECT".to_string()];
    let mut seen = HashSet::new();
    seen.insert("DIRECT".to_string());

    if let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(text) {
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
        if in_pg
            && line
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic())
                .unwrap_or(false)
        {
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

/// Validate that a subscription YAML parses cleanly and defines `proxies` or `proxy-providers`.
pub fn validate_subscription_yaml(text: &str) -> Result<Vec<String>, String> {
    if text.trim().is_empty() {
        return Err("订阅内容为空".to_string());
    }
    let val: YamlValue =
        serde_yaml_ng::from_str(text).map_err(|e| format!("订阅 YAML 解析失败: {e}"))?;
    let has_proxies = val
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let has_providers = val
        .get("proxy-providers")
        .and_then(|v| v.as_mapping())
        .map(|m| !m.is_empty())
        .unwrap_or(false);
    if !has_proxies && !has_providers {
        return Err("订阅 YAML 缺少有效的 proxies 或 proxy-providers 节点".to_string());
    }
    Ok(parse_groups_from_yaml_text(text))
}

#[derive(Debug, Clone, Default)]
pub struct ParsedSubHeaders {
    pub usage: SubscriptionUsage,
    pub title: Option<String>,
    pub update_interval_hours: Option<u64>,
}

pub fn parse_subscription_userinfo(header_val: &str) -> SubscriptionUsage {
    let mut u = SubscriptionUsage::default();
    for part in header_val.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let num = v.trim().parse::<u64>().unwrap_or(0);
        match key.as_str() {
            "upload" => u.upload = num,
            "download" => u.download = num,
            "total" => u.total = num,
            "expire" => u.expire = num,
            _ => {}
        }
    }
    u
}

fn decode_percent_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

pub fn parse_profile_title(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed.strip_prefix("base64:") {
        if let Ok(decoded) = B64.decode(b64.trim()) {
            let s = String::from_utf8_lossy(&decoded).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    Some(trimmed.to_string())
}

fn parse_content_disposition_filename(val: &str) -> Option<String> {
    for part in val.split(';') {
        let p = part.trim();
        let Some((raw_k, raw_v)) = p.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let orig = raw_v.trim();
        if key == "filename*" {
            let unquoted = orig.trim_matches('"');
            let cleaned = unquoted
                .strip_prefix("UTF-8''")
                .or_else(|| unquoted.strip_prefix("utf-8''"))
                .unwrap_or(unquoted);
            let decoded = decode_percent_utf8(cleaned);
            if !decoded.is_empty() {
                return Some(decoded.trim_end_matches(".yaml").trim_end_matches(".yml").to_string());
            }
        } else if key == "filename" {
            let cleaned = orig.trim_matches('"').trim_matches('\'').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.trim_end_matches(".yaml").trim_end_matches(".yml").to_string());
            }
        }
    }
    None
}

pub fn parse_response_headers(raw: &str) -> ParsedSubHeaders {
    let mut parsed = ParsedSubHeaders::default();
    // Use the final HTTP header block (after any redirects)
    let mut last_block = raw;
    for chunk in raw.split("\r\n\r\n").chain(std::iter::empty()) {
        if chunk.trim_start().starts_with("HTTP/") {
            last_block = chunk;
        }
    }
    for line in last_block.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "subscription-userinfo" => parsed.usage = parse_subscription_userinfo(val),
            "profile-title" => {
                if let Some(t) = parse_profile_title(val) {
                    parsed.title = Some(t);
                }
            }
            "content-disposition" if parsed.title.is_none() => {
                parsed.title = parse_content_disposition_filename(val);
            }
            "profile-update-interval" => {
                if let Ok(hours) = val.parse::<u64>() {
                    if hours > 0 {
                        parsed.update_interval_hours = Some(hours);
                    }
                }
            }
            _ => {}
        }
    }
    parsed
}

fn fetch_url_via_curl(
    url: &str,
    proxy_port: Option<u16>,
) -> Result<(String, ParsedSubHeaders), String> {
    let url_clean = url.trim();
    if !(url_clean.starts_with("http://") || url_clean.starts_with("https://")) {
        return Err("订阅地址必须以 http:// 或 https:// 开头".to_string());
    }
    if url_clean.contains('\r') || url_clean.contains('\n') {
        return Err("订阅地址包含非法换行符".to_string());
    }

    let tmp_dir = std::env::temp_dir();
    let tag = next_sub_uid();
    let hdr_path = tmp_dir.join(format!("nrg_sub_{tag}.hdr"));
    let body_path = tmp_dir.join(format!("nrg_sub_{tag}.yaml"));

    // Pass URL and headers through stdin (-K -) so tokens never leak on command line.
    let safe_url = url_clean.replace('\\', "\\\\").replace('"', "\\\"");
    let mut cfg = format!(
        "url = \"{safe_url}\"\n\
         location\n\
         silent\n\
         show-error\n\
         fail\n\
         ssl-revoke-best-effort\n\
         connect-timeout = 12\n\
         max-time = 35\n\
         max-filesize = {MAX_SUB_BYTES}\n\
         user-agent = \"clash.meta/v1.19.35 NetRouteGuard/4.0\"\n\
         dump-header = \"{}\"\n\
         output = \"{}\"\n",
        hdr_path.to_string_lossy().replace('\\', "/"),
        body_path.to_string_lossy().replace('\\', "/")
    );
    if let Some(p) = proxy_port {
        cfg.push_str(&format!("proxy = \"http://127.0.0.1:{p}\"\n"));
    }

    use std::io::Write;
    let mut child = Command::new("curl")
        .args(["-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("启动 curl 失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待 curl 响应失败: {e}"))?;

    let hdr_text = fs::read_to_string(&hdr_path).unwrap_or_default();
    let body_meta = fs::metadata(&body_path).ok();
    let body_bytes = if body_meta
        .as_ref()
        .map(|m| m.len() <= MAX_SUB_BYTES)
        .unwrap_or(false)
    {
        fs::read(&body_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let _ = fs::remove_file(&hdr_path);
    let _ = fs::remove_file(&body_path);

    if let Some(m) = body_meta {
        if m.len() > MAX_SUB_BYTES {
            return Err("订阅响应超过 8 MiB 安全上限，已拒绝加载".to_string());
        }
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "拉取订阅失败（请检查网络或代理设置）".to_string()
        } else {
            format!("拉取订阅失败：{err}")
        });
    }
    if body_bytes.is_empty() {
        return Err("订阅服务器返回空内容".to_string());
    }

    let body_text = String::from_utf8_lossy(&body_bytes).to_string();
    let headers = parse_response_headers(&hdr_text);
    Ok((body_text, headers))
}

/// Fetch subscription URL: tries direct first, then falls back to local Mihomo mixed port if running.
pub fn fetch_remote_subscription(
    url: &str,
    fallback_proxy_port: Option<u16>,
) -> Result<(String, ParsedSubHeaders), String> {
    match fetch_url_via_curl(url, None) {
        Ok(res) => Ok(res),
        Err(first_err) => {
            if let Some(p) = fallback_proxy_port {
                fetch_url_via_curl(url, Some(p))
                    .map_err(|proxy_err| format!("{first_err}；经本地代理重试也失败：{proxy_err}"))
            } else {
                Err(first_err)
            }
        }
    }
}

impl SubscriptionStore {
    pub fn load() -> Self {
        let path = index_file();
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(mut store) = serde_json::from_str::<SubscriptionStore>(&text) {
                store.refresh_missing_groups();
                if store.current_uid.is_empty() {
                    if let Some(first) = store.items.first() {
                        store.current_uid = first.uid.clone();
                    }
                }
                return store;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = subscriptions_dir();
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("序列化订阅索引失败: {e}"))?;
        let tmp = dir.join("index.json.nrg.tmp");
        fs::write(&tmp, &json).map_err(|e| format!("写入订阅临时索引失败: {e}"))?;
        if fs::rename(&tmp, index_file()).is_err() {
            fs::write(index_file(), &json).map_err(|e| format!("保存订阅索引失败: {e}"))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }

    pub fn active(&self) -> Option<&SubscriptionItem> {
        self.items
            .iter()
            .find(|s| s.uid == self.current_uid)
            .or_else(|| self.items.first())
    }

    pub fn active_yaml_path(&self) -> Option<PathBuf> {
        let item = self.active()?;
        let p = subscriptions_dir().join(&item.file);
        if p.is_file() { Some(p) } else { None }
    }

    pub fn refresh_missing_groups(&mut self) {
        let dir = subscriptions_dir();
        for item in &mut self.items {
            if item.groups.len() <= 1 {
                if let Ok(text) = fs::read_to_string(dir.join(&item.file)) {
                    item.groups = parse_groups_from_yaml_text(&text);
                }
            }
        }
    }

    pub fn add_remote(
        &mut self,
        secrets: &mut SecretStore,
        name_opt: &str,
        url: &str,
        fallback_proxy_port: Option<u16>,
    ) -> Result<SubscriptionItem, String> {
        let (yaml_text, headers) = fetch_remote_subscription(url, fallback_proxy_port)?;
        let groups = validate_subscription_yaml(&yaml_text)?;
        let uid = next_sub_uid();
        let file = format!("{uid}.yaml");
        let name = if !name_opt.trim().is_empty() {
            name_opt.trim().to_string()
        } else {
            headers.title.unwrap_or_else(|| "远程订阅".to_string())
        };
        let hash = sha256_hex(yaml_text.as_bytes());
        fs::write(subscriptions_dir().join(&file), &yaml_text)
            .map_err(|e| format!("写入订阅文件失败: {e}"))?;
        secrets.set(&secret_url_key(&uid), url.trim())?;

        let item = SubscriptionItem {
            uid: uid.clone(),
            name,
            kind: "remote".to_string(),
            file,
            update_interval_mins: headers
                .update_interval_hours
                .map(|h| h.saturating_mul(60))
                .unwrap_or(1440),
            auto_update: true,
            last_updated_ts: now_secs(),
            usage: headers.usage,
            selected_nodes: BTreeMap::new(),
            last_error: String::new(),
            has_remote_url: true,
            content_sha256: hash,
            groups,
        };
        self.items.push(item.clone());
        if self.current_uid.is_empty() {
            self.current_uid = uid;
        }
        self.save()?;
        Ok(item)
    }

    pub fn import_local_yaml(
        &mut self,
        name_opt: &str,
        src_path: &Path,
    ) -> Result<SubscriptionItem, String> {
        let yaml_text = fs::read_to_string(src_path)
            .map_err(|e| format!("读取本地 YAML 失败: {e}"))?;
        let groups = validate_subscription_yaml(&yaml_text)?;
        let uid = next_sub_uid();
        let file = format!("{uid}.yaml");
        let fallback_name = src_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("本地配置");
        let name = if !name_opt.trim().is_empty() {
            name_opt.trim().to_string()
        } else {
            fallback_name.to_string()
        };
        let hash = sha256_hex(yaml_text.as_bytes());
        fs::write(subscriptions_dir().join(&file), &yaml_text)
            .map_err(|e| format!("保存本地订阅失败: {e}"))?;

        let item = SubscriptionItem {
            uid: uid.clone(),
            name,
            kind: "local".to_string(),
            file,
            update_interval_mins: 0,
            auto_update: false,
            last_updated_ts: now_secs(),
            usage: SubscriptionUsage::default(),
            selected_nodes: BTreeMap::new(),
            last_error: String::new(),
            has_remote_url: false,
            content_sha256: hash,
            groups,
        };
        self.items.push(item.clone());
        if self.current_uid.is_empty() {
            self.current_uid = uid;
        }
        self.save()?;
        Ok(item)
    }

    pub fn update_remote(
        &mut self,
        secrets: &SecretStore,
        uid: &str,
        fallback_proxy_port: Option<u16>,
    ) -> Result<String, String> {
        let idx = self
            .items
            .iter()
            .position(|s| s.uid == uid)
            .ok_or_else(|| "找不到要更新的订阅".to_string())?;
        let url = secrets.get(&secret_url_key(uid));
        if url.trim().is_empty() {
            let msg = "该订阅未保存远程 URL（可能为本地配置）".to_string();
            self.items[idx].last_error = msg.clone();
            let _ = self.save();
            return Err(msg);
        }
        match fetch_remote_subscription(&url, fallback_proxy_port).and_then(|(yaml, hdr)| {
            let groups = validate_subscription_yaml(&yaml)?;
            Ok((yaml, hdr, groups))
        }) {
            Ok((yaml_text, headers, groups)) => {
                let dst = subscriptions_dir().join(&self.items[idx].file);
                let tmp = subscriptions_dir().join(format!("{}.nrg.tmp", self.items[idx].file));
                fs::write(&tmp, &yaml_text).map_err(|e| format!("写入临时订阅失败: {e}"))?;
                if fs::rename(&tmp, &dst).is_err() {
                    fs::write(&dst, &yaml_text).map_err(|e| format!("覆盖订阅文件失败: {e}"))?;
                    let _ = fs::remove_file(&tmp);
                }
                let item = &mut self.items[idx];
                item.groups = groups;
                item.content_sha256 = sha256_hex(yaml_text.as_bytes());
                item.last_updated_ts = now_secs();
                if headers.usage.total > 0 || headers.usage.download > 0 || headers.usage.upload > 0 {
                    item.usage = headers.usage;
                }
                item.last_error.clear();
                let name = item.name.clone();
                self.save()?;
                Ok(format!("已更新订阅「{name}」"))
            }
            Err(e) => {
                self.items[idx].last_error = e.clone();
                let _ = self.save();
                Err(e)
            }
        }
    }

    pub fn delete(&mut self, secrets: &mut SecretStore, uid: &str) -> Result<(), String> {
        let Some(pos) = self.items.iter().position(|s| s.uid == uid) else {
            return Err("找不到要删除的订阅".to_string());
        };
        let removed = self.items.remove(pos);
        let _ = fs::remove_file(subscriptions_dir().join(&removed.file));
        let _ = secrets.set(&secret_url_key(uid), "");
        if self.current_uid == uid {
            self.current_uid = self.items.first().map(|s| s.uid.clone()).unwrap_or_default();
        }
        self.save()
    }

    pub fn set_selected_node(&mut self, uid: &str, group: &str, node: &str) {
        if let Some(item) = self.items.iter_mut().find(|s| s.uid == uid) {
            item.selected_nodes.insert(group.to_string(), node.to_string());
            let _ = self.save();
        }
    }

    pub fn due_remote_uids(&self) -> Vec<String> {
        let now = now_secs();
        self.items
            .iter()
            .filter(|s| {
                s.kind == "remote"
                    && s.auto_update
                    && s.has_remote_url
                    && s.update_interval_mins > 0
                    && now.saturating_sub(s.last_updated_ts) >= s.update_interval_mins * 60
            })
            .map(|s| s.uid.clone())
            .collect()
    }

    /// Read-only one-click import from Clash Verge Rev's `profiles.yaml` and `profiles/`.
    /// Deduplicates by URL (for remote profiles) or content SHA-256 (for local profiles).
    pub fn migrate_from_clash_verge(
        &mut self,
        secrets: &mut SecretStore,
        clash_dir: &Path,
    ) -> Result<(usize, usize), String> {
        self.migrate_from_clash_verge_into(secrets, clash_dir, &subscriptions_dir(), true)
    }

    pub fn migrate_from_clash_verge_into(
        &mut self,
        secrets: &mut SecretStore,
        clash_dir: &Path,
        sub_dir: &Path,
        persist: bool,
    ) -> Result<(usize, usize), String> {
        let _ = fs::create_dir_all(sub_dir);
        let profiles_path = clash_dir.join("profiles.yaml");
        if !profiles_path.is_file() {
            return Err(format!("未找到 Clash Verge 订阅配置：{}", profiles_path.display()));
        }
        let text = fs::read_to_string(&profiles_path)
            .map_err(|e| format!("读取 profiles.yaml 失败: {e}"))?;
        let val: YamlValue =
            serde_yaml_ng::from_str(&text).map_err(|e| format!("解析 profiles.yaml 失败: {e}"))?;
        let cv_current = val.get("current").and_then(|v| v.as_str()).unwrap_or("");
        let Some(items) = val.get("items").and_then(|v| v.as_sequence()) else {
            return Ok((0, 0));
        };

        let existing_urls: HashSet<String> = self
            .items
            .iter()
            .map(|s| secrets.get(&secret_url_key(&s.uid)).trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let existing_hashes: HashSet<String> = self
            .items
            .iter()
            .map(|s| s.content_sha256.clone())
            .filter(|h| !h.is_empty())
            .collect();

        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut new_active_uid: Option<String> = None;

        for raw in items {
            let kind = raw.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if kind != "remote" && kind != "local" {
                continue;
            }
            let src_uid = raw.get("uid").and_then(|v| v.as_str()).unwrap_or("").trim();
            let src_file = raw.get("file").and_then(|v| v.as_str()).unwrap_or("").trim();
            if src_uid.is_empty() || src_file.is_empty() {
                continue;
            }
            let src_yaml_path = clash_dir.join("profiles").join(src_file);
            let Ok(yaml_text) = fs::read_to_string(&src_yaml_path) else {
                skipped += 1;
                continue;
            };
            let url = raw
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let hash = sha256_hex(yaml_text.as_bytes());
            if (!url.is_empty() && existing_urls.contains(&url)) || existing_hashes.contains(&hash)
            {
                skipped += 1;
                continue;
            }
            let name = raw
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| src_uid.to_string());
            let groups = parse_groups_from_yaml_text(&yaml_text);

            let mut usage = SubscriptionUsage::default();
            if let Some(extra) = raw.get("extra") {
                usage.upload = extra.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                usage.download = extra.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                usage.total = extra.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
                usage.expire = extra.get("expire").and_then(|v| v.as_u64()).unwrap_or(0);
            }

            let mut selected_nodes = BTreeMap::new();
            if let Some(sel_seq) = raw.get("selected").and_then(|v| v.as_sequence()) {
                for s in sel_seq {
                    if let (Some(g), Some(n)) = (
                        s.get("name").and_then(|v| v.as_str()),
                        s.get("now").and_then(|v| v.as_str()),
                    ) {
                        if !g.trim().is_empty() && !n.trim().is_empty() {
                            selected_nodes.insert(g.trim().to_string(), n.trim().to_string());
                        }
                    }
                }
            }

            let opt = raw.get("option");
            let update_interval_mins = opt
                .and_then(|o| o.get("update_interval"))
                .and_then(|v| v.as_u64())
                .unwrap_or(if kind == "remote" { 1440 } else { 0 });
            let auto_update = opt
                .and_then(|o| o.get("allow_auto_update"))
                .and_then(|v| v.as_bool())
                .unwrap_or(kind == "remote");
            let updated = raw.get("updated").and_then(|v| v.as_u64()).unwrap_or_else(now_secs);

            // Preserve original Clash Verge UID when unused so existing policy_slots mappings auto-match!
            let uid = if !self.items.iter().any(|x| x.uid == src_uid) {
                src_uid.to_string()
            } else {
                next_sub_uid()
            };
            let dst_file = format!("{uid}.yaml");
            fs::write(sub_dir.join(&dst_file), &yaml_text)
                .map_err(|e| format!("复制订阅 {name} 失败: {e}"))?;

            let has_remote_url = kind == "remote" && !url.is_empty();
            if has_remote_url && persist {
                let _ = secrets.set(&secret_url_key(&uid), &url);
            }

            self.items.push(SubscriptionItem {
                uid: uid.clone(),
                name,
                kind: kind.to_string(),
                file: dst_file,
                update_interval_mins,
                auto_update,
                last_updated_ts: updated,
                usage,
                selected_nodes,
                last_error: String::new(),
                has_remote_url,
                content_sha256: hash,
                groups,
            });
            if src_uid == cv_current {
                new_active_uid = Some(uid);
            }
            imported += 1;
        }

        if let Some(active) = new_active_uid {
            self.current_uid = active;
        } else if self.current_uid.is_empty() {
            if let Some(first) = self.items.first() {
                self.current_uid = first.uid.clone();
            }
        }
        if persist {
            self.save()?;
        }
        Ok((imported, skipped))
    }
}

pub fn format_usage_summary(u: &SubscriptionUsage) -> String {
    let used = u.upload.saturating_add(u.download);
    if u.total == 0 && used == 0 {
        return "暂无流量统计".to_string();
    }
    if u.total == 0 {
        return format!("已用 {}", crate::mihomo::format_bytes(used));
    }
    format!(
        "{} / {}",
        crate::mihomo::format_bytes(used),
        crate::mihomo::format_bytes(u.total)
    )
}

pub fn format_expire_date(ts: u64) -> String {
    if ts == 0 {
        return "长期 / 未知".to_string();
    }
    // Simple UTC+8 civil date conversion (Howard Hinnant's algorithm)
    let secs = ts.saturating_add(8 * 3600) as i64;
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_userinfo_and_headers() {
        let hdr = "HTTP/1.1 302 Found\r\nLocation: https://example.com\r\n\r\n\
                   HTTP/1.1 200 OK\r\n\
                   Subscription-Userinfo: upload=1024; download=2048; total=10240; expire=1799058590\r\n\
                   Profile-Title: base64:5rWL6K+V6K6i6ZiF\r\n\
                   Profile-Update-Interval: 12\r\n\r\n";
        let p = parse_response_headers(hdr);
        assert_eq!(p.usage.upload, 1024);
        assert_eq!(p.usage.download, 2048);
        assert_eq!(p.usage.total, 10240);
        assert_eq!(p.usage.expire, 1799058590);
        assert_eq!(p.title.as_deref(), Some("测试订阅"));
        assert_eq!(p.update_interval_hours, Some(12));
    }

    #[test]
    fn validate_subscription_yaml_rejects_invalid_and_empty() {
        assert!(validate_subscription_yaml("").is_err());
        assert!(validate_subscription_yaml("mode: rule\nrules: []\n").is_err());
        let ok = "proxies:\n  - {name: n1, type: ss, server: 1.2.3.4, port: 443}\nproxy-groups:\n  - {name: Auto, type: select, proxies: [n1]}\n";
        let groups = validate_subscription_yaml(ok).unwrap();
        assert!(groups.contains(&"DIRECT".to_string()));
        assert!(groups.contains(&"Auto".to_string()));
    }

    #[test]
    fn migrate_clash_verge_preserves_uid_selected_and_dedups() {
        let root = std::env::temp_dir().join(format!("nrg_sub_mig_{}", next_sub_uid()));
        let sub_dir = root.join("subs");
        let cv = root.join("cv");
        fs::create_dir_all(cv.join("profiles")).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        let profile_yaml = "proxies:\n  - {name: nodeA, type: ss, server: 1.1.1.1, port: 443}\nproxy-groups:\n  - {name: AI, type: select, proxies: [nodeA]}\n";
        fs::write(cv.join("profiles/abc123.yaml"), profile_yaml).unwrap();
        let profiles_meta = "\
current: abc123
items:
- uid: abc123
  type: remote
  name: 示例订阅
  file: abc123.yaml
  url: https://example.com/sub?token=demo
  selected:
  - name: AI
    now: nodeA
  extra:
    upload: 100
    download: 200
    total: 1000
    expire: 1800000000
  updated: 1790000000
  option:
    update_interval: 60
    allow_auto_update: true
";
        fs::write(cv.join("profiles.yaml"), profiles_meta).unwrap();

        let mut store = SubscriptionStore::default();
        let mut secrets = SecretStore::default();
        let (imp, skip) = store
            .migrate_from_clash_verge_into(&mut secrets, &cv, &sub_dir, false)
            .unwrap();
        assert_eq!((imp, skip), (1, 0));
        assert_eq!(store.current_uid, "abc123");
        assert_eq!(store.items[0].selected_nodes.get("AI").map(String::as_str), Some("nodeA"));
        assert_eq!(store.items[0].usage.total, 1000);
        // Deduplicates on second run
        let (imp2, skip2) = store
            .migrate_from_clash_verge_into(&mut secrets, &cv, &sub_dir, false)
            .unwrap();
        assert_eq!((imp2, skip2), (0, 1));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn expire_date_formats_beijing_date() {
        assert_eq!(format_expire_date(0), "长期 / 未知");
        assert_eq!(format_expire_date(1799058590), "2027-01-04");
    }
}
