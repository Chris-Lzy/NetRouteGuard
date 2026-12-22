use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicySlot {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub locked: bool,
    /// Map of Clash Verge subscription UID -> selected proxy group name (or "DIRECT").
    #[serde(default)]
    pub sub_groups: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiAdvice {
    pub recommend: String, // "proxy" | "direct" | "mixed"
    pub confidence: f32,   // 0.0..=1.0
    #[serde(default)]
    pub policy_slot: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub suggested_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteRule {
    pub id: String,
    /// "app" (PROCESS-NAME) | "domain" (DOMAIN-SUFFIX)
    pub kind: String,
    pub pattern: String,
    #[serde(default)]
    pub desc: String,
    /// "direct" | "proxy"
    pub mode: String,
    /// PolicySlot.id ("direct" when mode == "direct")
    pub slot: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ai: Option<AiAdvice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    #[serde(default = "default_llm_preset")]
    pub preset: String,
    #[serde(default = "default_llm_base_url")]
    pub base_url: String,
    #[serde(default = "default_llm_model")]
    pub model: String,
    #[serde(default = "default_true")]
    pub privacy_guard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    #[serde(default = "default_sync_server")]
    pub server_url: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_true")]
    pub e2ee_enabled: bool,
    #[serde(default = "default_true")]
    pub isolate_secrets: bool,
    #[serde(default)]
    pub local_version: u64,
    #[serde(default)]
    pub cloud_version: u64,
    #[serde(default)]
    pub last_sync_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreSettings {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    /// "rule" | "global" | "direct"
    #[serde(default = "default_mode")]
    pub mode: String,
    /// "mixed" | "system" | "gvisor" | "mips"
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub custom_core_path: String,
    #[serde(default)]
    pub download_mirror_prefix: String,
    #[serde(default = "default_latency_url")]
    pub latency_test_url: String,
    #[serde(default = "default_proxy_bypass")]
    pub proxy_bypass: String,
    #[serde(default)]
    pub proxy_guard: bool,
    #[serde(default = "default_true")]
    pub last_system_proxy_enabled: bool,
    #[serde(default)]
    pub last_tun_enabled: bool,
}

impl Default for CoreSettings {
    fn default() -> Self {
        Self {
            mixed_port: default_mixed_port(),
            allow_lan: false,
            ipv6: true,
            mode: default_mode(),
            tun_stack: default_tun_stack(),
            custom_core_path: String::new(),
            download_mirror_prefix: String::new(),
            latency_test_url: default_latency_url(),
            proxy_bypass: default_proxy_bypass(),
            proxy_guard: false,
            last_system_proxy_enabled: true,
            last_tun_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigV3 {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub policy_slots: Vec<PolicySlot>,
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(default = "default_true")]
    pub sync_all_subs: bool,
    #[serde(default = "default_true")]
    pub auto_direct_lan_and_cn: bool,
    #[serde(default = "default_true")]
    pub auto_off_on_exit: bool,
    #[serde(default = "default_true")]
    pub auto_restart_clash_on_sync: bool,
    #[serde(default = "default_true")]
    pub autostart_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_check_update: bool,
    #[serde(default)]
    pub dark_mode: bool,
    #[serde(default)]
    pub core: CoreSettings,
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub sync: SyncConfig,
}

/// Synced payload (explicitly excludes API keys, tokens, passphrases).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SyncPayload {
    pub schema_version: u32,
    pub policy_slots: Vec<PolicySlot>,
    pub rules: Vec<RouteRule>,
    pub sync_all_subs: bool,
    pub updated_at: u64,
}

fn default_true() -> bool {
    true
}
fn default_schema_version() -> u32 {
    3
}
fn default_mixed_port() -> u16 {
    7892
}
fn default_mode() -> String {
    "rule".to_string()
}
fn default_tun_stack() -> String {
    "mixed".to_string()
}
fn default_latency_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}
fn default_proxy_bypass() -> String {
    "localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;*.local;<local>".to_string()
}
fn default_llm_preset() -> String {
    "mimo".to_string()
}
fn default_llm_base_url() -> String {
    "https://api.xiaomimimo.com/v1".to_string()
}
fn default_llm_model() -> String {
    "mimo-v2.6-flash".to_string()
}
fn default_sync_server() -> String {
    "https://loncoo.com".to_string()
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            preset: default_llm_preset(),
            base_url: default_llm_base_url(),
            model: default_llm_model(),
            privacy_guard: true,
        }
    }
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            server_url: default_sync_server(),
            email: String::new(),
            e2ee_enabled: true,
            isolate_secrets: true,
            local_version: 1,
            cloud_version: 0,
            last_sync_at: "尚未同步".to_string(),
        }
    }
}

pub fn default_policy_slots() -> Vec<PolicySlot> {
    vec![
        PolicySlot {
            id: "ai".to_string(),
            name: "AI 专用 / 住宅".to_string(),
            desc: "ChatGPT、Codex、Antigravity".to_string(),
            locked: false,
            sub_groups: BTreeMap::new(),
        },
        PolicySlot {
            id: "default".to_string(),
            name: "默认代理 / 兜底".to_string(),
            desc: "通用海外流量".to_string(),
            locked: true,
            sub_groups: BTreeMap::new(),
        },
        PolicySlot {
            id: "media".to_string(),
            name: "高速 / 大流量".to_string(),
            desc: "YouTube、下载与流媒体".to_string(),
            locked: false,
            sub_groups: BTreeMap::new(),
        },
        PolicySlot {
            id: "bank".to_string(),
            name: "银行 / 支付".to_string(),
            desc: "金融与证券服务".to_string(),
            locked: false,
            sub_groups: BTreeMap::new(),
        },
        PolicySlot {
            id: "social".to_string(),
            name: "社交 / CDN".to_string(),
            desc: "Telegram、静态资源".to_string(),
            locked: false,
            sub_groups: BTreeMap::new(),
        },
        PolicySlot {
            id: "direct".to_string(),
            name: "直连（固定）".to_string(),
            desc: "国内与内网应用".to_string(),
            locked: true,
            sub_groups: BTreeMap::new(),
        },
    ]
}

fn config_v3_file() -> PathBuf {
    crate::core::base_dir().join("rules_v3.json")
}

pub fn next_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}_{nanos}")
}

fn guess_slot_for_pattern(pattern: &str, mode: &str) -> String {
    if mode != "proxy" {
        return "direct".to_string();
    }
    let p = pattern.to_lowercase();
    if p.contains("chatgpt")
        || p.contains("openai")
        || p.contains("codex")
        || p.contains("antigravity")
        || p.contains("claude")
        || p.contains("googleapis")
        || p.contains("google")
    {
        "ai".to_string()
    } else if p.contains("youtube") || p.contains("netflix") || p.contains("bilibili") {
        "media".to_string()
    } else if p.contains("telegram") || p.contains("twitter") || p.contains("discord") {
        "social".to_string()
    } else {
        "default".to_string()
    }
}

fn migrate_from_v2() -> ConfigV3 {
    let v2 = crate::core::load_config();
    let mut cfg = ConfigV3 {
        schema_version: 3,
        policy_slots: default_policy_slots(),
        rules: Vec::new(),
        sync_all_subs: true,
        auto_direct_lan_and_cn: true,
        auto_off_on_exit: true,
        auto_restart_clash_on_sync: true,
        autostart_enabled: true,
        auto_check_update: true,
        dark_mode: v2.dark_mode,
        core: CoreSettings::default(),
        llm: LlmConfig::default(),
        sync: SyncConfig::default(),
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut idx = 1usize;

    // Seed core AI companion processes so ChatGPT / Codex are covered immediately.
    for (pat, desc, mode, slot) in [
        ("ChatGPT.exe", "OpenAI 桌面端主进程（MSIX）", "proxy", "ai"),
        ("codex.exe", "Codex CLI / Responses WebSocket 子进程", "proxy", "ai"),
        ("Antigravity.exe", "AI IDE 进程", "proxy", "ai"),
    ] {
        let key = format!("app:{}", pat.to_lowercase());
        if seen.insert(key) {
            cfg.rules.push(RouteRule {
                id: format!("r_seed_{idx}"),
                kind: "app".to_string(),
                pattern: pat.to_string(),
                desc: desc.to_string(),
                mode: mode.to_string(),
                slot: slot.to_string(),
                enabled: true,
                ai: None,
            });
            idx += 1;
        }
    }

    for app in v2.apps {
        let exe = std::path::Path::new(&app.path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if exe.is_empty() {
            continue;
        }
        let lower = exe.to_lowercase();
        if crate::core::is_proxy_client_process(&lower)
            || lower.contains("uninstall")
            || lower == "node.exe"
            || lower == "promecefpluginhost.exe"
            || lower == "palminputservice.exe"
            || lower == "wechatappex.exe"
        {
            continue;
        }
        if !seen.insert(format!("app:{lower}")) {
            continue;
        }
        let mode = if app.mode == "proxy" { "proxy" } else { "direct" };
        let slot = guess_slot_for_pattern(&exe, mode);
        cfg.rules.push(RouteRule {
            id: format!("r_mig_{idx}"),
            kind: "app".to_string(),
            pattern: exe,
            desc: app.name,
            mode: mode.to_string(),
            slot,
            enabled: true,
            ai: None,
        });
        idx += 1;
    }

    // Seed loncoo.com as direct (domestic Alibaba Cloud IP 47.104.80.51)
    if seen.insert("domain:loncoo.com".to_string()) {
        cfg.rules.push(RouteRule {
            id: format!("r_seed_{idx}"),
            kind: "domain".to_string(),
            pattern: "loncoo.com".to_string(),
            desc: "国内站点（属地：中国大陆 · 默认直连）".to_string(),
            mode: "direct".to_string(),
            slot: "direct".to_string(),
            enabled: true,
            ai: None,
        });
        idx += 1;
    }

    for r in v2.rules {
        let mut pat = r.pattern.trim().trim_end_matches('/').to_string();
        if pat.is_empty() || pat.contains("qoder.comgateway") {
            continue;
        }
        if let Some(rest) = pat.strip_prefix("*.") {
            pat = rest.to_string();
        }
        let lower = pat.to_lowercase();
        if !seen.insert(format!("domain:{lower}")) {
            continue;
        }
        let mode = if r.mode == "proxy" { "proxy" } else { "direct" };
        let slot = guess_slot_for_pattern(&pat, mode);
        cfg.rules.push(RouteRule {
            id: format!("r_dom_{idx}"),
            kind: "domain".to_string(),
            pattern: pat,
            desc: r.note,
            mode: mode.to_string(),
            slot,
            enabled: true,
            ai: None,
        });
        idx += 1;
    }

    cfg
}

impl ConfigV3 {
    pub fn load() -> Self {
        let path = config_v3_file();
        if path.exists() {
            if let Ok(text) = fs::read_to_string(&path) {
                if let Ok(mut cfg) = serde_json::from_str::<ConfigV3>(&text) {
                    cfg.ensure_core_slots();
                    return cfg;
                }
            }
        }
        let cfg = migrate_from_v2();
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| format!("序列化配置失败: {e}"))?;
        fs::write(config_v3_file(), json).map_err(|e| format!("保存 rules_v3.json 失败: {e}"))
    }

    pub fn ensure_core_slots(&mut self) {
        if !self.policy_slots.iter().any(|s| s.id == "default") {
            self.policy_slots.insert(
                0,
                PolicySlot {
                    id: "default".to_string(),
                    name: "默认代理 / 兜底".to_string(),
                    desc: "通用海外流量".to_string(),
                    locked: true,
                    sub_groups: BTreeMap::new(),
                },
            );
        }
        if !self.policy_slots.iter().any(|s| s.id == "direct") {
            self.policy_slots.push(PolicySlot {
                id: "direct".to_string(),
                name: "直连（固定）".to_string(),
                desc: "国内与内网应用".to_string(),
                locked: true,
                sub_groups: BTreeMap::new(),
            });
        }
        for s in &mut self.policy_slots {
            if s.id == "default" || s.id == "direct" {
                s.locked = true;
            }
        }
    }

    pub fn slot_name(&self, slot_id: &str) -> String {
        self.policy_slots
            .iter()
            .find(|s| s.id == slot_id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| slot_id.to_string())
    }

    pub fn add_slot(&mut self, name: String, desc: String) -> Result<String, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("策略槽位名称不能为空".to_string());
        }
        if self
            .policy_slots
            .iter()
            .any(|s| s.name.trim().eq_ignore_ascii_case(trimmed))
        {
            return Err(format!("已存在同名槽位「{trimmed}」，无需重复添加"));
        }
        let id = next_id("slot");
        let desc_final = if desc.trim().is_empty() {
            "自定义策略槽位".to_string()
        } else {
            desc.trim().to_string()
        };
        let insert_pos = self
            .policy_slots
            .iter()
            .position(|s| s.id == "direct")
            .unwrap_or(self.policy_slots.len());
        self.policy_slots.insert(
            insert_pos,
            PolicySlot {
                id: id.clone(),
                name: trimmed.to_string(),
                desc: desc_final,
                locked: false,
                sub_groups: BTreeMap::new(),
            },
        );
        Ok(id)
    }

    /// Delete a non-locked policy slot and remap all referencing rules back to "default".
    pub fn delete_slot(&mut self, slot_id: &str) -> Result<(String, usize), String> {
        let Some(pos) = self.policy_slots.iter().position(|s| s.id == slot_id) else {
            return Err("找不到要删除的策略槽位".to_string());
        };
        if self.policy_slots[pos].locked || slot_id == "direct" || slot_id == "default" {
            return Err("内置核心槽位不可删除".to_string());
        }
        let removed_name = self.policy_slots.remove(pos).name;
        let mut remapped = 0usize;
        for r in &mut self.rules {
            if r.slot == slot_id {
                r.slot = "default".to_string();
                remapped += 1;
            }
        }
        Ok((removed_name, remapped))
    }

    pub fn to_sync_payload(&self) -> SyncPayload {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        SyncPayload {
            schema_version: self.schema_version,
            policy_slots: self.policy_slots.clone(),
            rules: self.rules.clone(),
            sync_all_subs: self.sync_all_subs,
            updated_at: now,
        }
    }

    pub fn apply_sync_payload(&mut self, payload: SyncPayload) {
        self.policy_slots = payload.policy_slots;
        self.rules = payload.rules;
        self.sync_all_subs = payload.sync_all_subs;
        self.ensure_core_slots();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_add_duplicate_delete_and_remap() {
        let mut cfg = ConfigV3 {
            schema_version: 3,
            policy_slots: default_policy_slots(),
            rules: vec![],
            sync_all_subs: true,
            auto_direct_lan_and_cn: true,
            auto_off_on_exit: true,
            auto_restart_clash_on_sync: true,
            autostart_enabled: true,
            auto_check_update: true,
            dark_mode: false,
            core: CoreSettings::default(),
            llm: LlmConfig::default(),
            sync: SyncConfig::default(),
        };
        let id = cfg.add_slot("开发 / GitHub".into(), "代码仓库".into()).unwrap();
        assert!(cfg.add_slot("开发 / GitHub".into(), "".into()).is_err());
        cfg.rules.push(RouteRule {
            id: "r1".into(),
            kind: "app".into(),
            pattern: "git.exe".into(),
            desc: "".into(),
            mode: "proxy".into(),
            slot: id.clone(),
            enabled: true,
            ai: None,
        });
        assert!(cfg.delete_slot("direct").is_err());
        assert!(cfg.delete_slot("default").is_err());
        let (_name, remapped) = cfg.delete_slot(&id).unwrap();
        assert_eq!(remapped, 1);
        assert_eq!(cfg.rules[0].slot, "default");
    }
}
