use crate::config_v3::{ConfigV3, SyncPayload};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u64,
    pub kdf: String,
    pub cipher: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub sha256: String,
    pub updated_at: u64,
    pub device: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthResponse {
    pub token: String,
    pub email: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub expires_at: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct SyncGetResponse {
    pub version: u64,
    #[serde(default)]
    pub envelope: Option<EncryptedEnvelope>,
}

#[derive(Debug, Clone)]
pub struct SyncDiffRow {
    pub name: String,
    pub left: String,
    pub right: String,
    pub matched: bool,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    if passphrase.trim().is_empty() {
        return Err("请先设置端到端加密口令（E2EE）".to_string());
    }
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Argon2id 密钥派生失败: {e}"))?;
    Ok(key)
}

pub fn encrypt_payload(
    payload: &SyncPayload,
    passphrase: &str,
    version: u64,
) -> Result<EncryptedEnvelope, String> {
    let plain = serde_json::to_vec(payload).map_err(|e| format!("序列化同步数据失败: {e}"))?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(passphrase, &salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| format!("初始化 AES-256-GCM 失败: {e}"))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_ref())
        .map_err(|e| format!("加密失败: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(&plain);
    let sha = format!("{:x}", hasher.finalize());

    let device = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".to_string());
    Ok(EncryptedEnvelope {
        version,
        kdf: "argon2id".to_string(),
        cipher: "aes-256-gcm".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
        sha256: sha,
        updated_at: payload.updated_at,
        device,
    })
}

pub fn decrypt_envelope(env: &EncryptedEnvelope, passphrase: &str) -> Result<SyncPayload, String> {
    let salt = B64.decode(&env.salt_b64).map_err(|_| "盐值 Base64 无效".to_string())?;
    let nonce_bytes = B64
        .decode(&env.nonce_b64)
        .map_err(|_| "Nonce Base64 无效".to_string())?;
    if nonce_bytes.len() != 12 {
        return Err("Nonce 长度异常".to_string());
    }
    let ct = B64
        .decode(&env.ciphertext_b64)
        .map_err(|_| "密文 Base64 无效".to_string())?;

    let key = derive_key(passphrase, &salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| format!("初始化 AES-256-GCM 失败: {e}"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
        .map_err(|_| "解密失败：口令错误或云端密文已损坏".to_string())?;

    if !env.sha256.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(&plain);
        let actual = format!("{:x}", hasher.finalize());
        if !actual.eq_ignore_ascii_case(&env.sha256) {
            return Err("解密后 SHA-256 校验不一致".to_string());
        }
    }
    serde_json::from_slice(&plain).map_err(|e| format!("解析同步内容失败: {e}"))
}

fn local_snapshot_path() -> PathBuf {
    crate::core::base_dir()
        .join("backups")
        .join("cloud_cache.enc.json")
}

pub fn save_local_encrypted_cache(env: &EncryptedEnvelope) -> Result<(), String> {
    let path = local_snapshot_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(env).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| format!("保存本地加密缓存失败: {e}"))
}

pub fn load_local_encrypted_cache() -> Option<EncryptedEnvelope> {
    let text = fs::read_to_string(local_snapshot_path()).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn api_base(server_url: &str) -> String {
    format!(
        "{}/netrouteguard/api",
        server_url.trim().trim_end_matches('/')
    )
}

fn curl_json(
    method: &str,
    url: &str,
    auth_token: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let tmp = std::env::temp_dir().join(format!("nrg_http_{}.json", std::process::id()));
    let mut cfg = format!(
        "url = \"{url}\"\nrequest = \"{method}\"\nheader = \"Content-Type: application/json\"\n"
    );
    if !auth_token.trim().is_empty() {
        let safe = auth_token.trim().replace('"', "");
        cfg.push_str(&format!("header = \"Authorization: Bearer {safe}\"\n"));
    }

    let mut args = vec![
        "-sS".to_string(),
        "--ssl-revoke-best-effort".to_string(),
        "--connect-timeout".to_string(),
        "8".to_string(),
        "--max-time".to_string(),
        "20".to_string(),
        "-K".to_string(),
        "-".to_string(),
        "-w".to_string(),
        "\n%{http_code}".to_string(),
    ];

    if let Some(payload) = body {
        fs::write(&tmp, payload.as_bytes()).map_err(|e| format!("写入请求体失败: {e}"))?;
        args.push("--data-binary".to_string());
        args.push(format!("@{}", tmp.display()));
    }

    let res = Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(cfg.as_bytes());
            }
            child.wait_with_output()
        });
    let _ = fs::remove_file(&tmp);

    let out = res.map_err(|e| format!("调用 curl 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let (resp_body, code_str) = match stdout.rsplit_once('\n') {
        Some((b, c)) => (b.trim().to_string(), c.trim().to_string()),
        None => (stdout.trim().to_string(), "0".to_string()),
    };
    if !out.status.success() {
        return Err(format!(
            "连接 loncoo 服务失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let code = code_str.parse::<u16>().unwrap_or(0);
    Ok((code, resp_body))
}

fn extract_err(body: &str, code: u16) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = v.get("error").and_then(|x| x.as_str()) {
            return msg.to_string();
        }
    }
    format!("HTTP {code}")
}

pub fn auth_register(server_url: &str, email: &str, password: &str) -> Result<AuthResponse, String> {
    let url = format!("{}/auth/register", api_base(server_url));
    let device = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".to_string());
    let body = serde_json::json!({ "email": email.trim(), "password": password, "device": device }).to_string();
    let (code, resp) = curl_json("POST", &url, "", Some(&body))?;
    if code == 200 || code == 201 {
        serde_json::from_str(&resp).map_err(|e| format!("解析注册响应失败: {e}"))
    } else {
        Err(format!("注册失败：{}", extract_err(&resp, code)))
    }
}

pub fn auth_login(server_url: &str, email: &str, password: &str) -> Result<AuthResponse, String> {
    let url = format!("{}/auth/login", api_base(server_url));
    let device = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".to_string());
    let body = serde_json::json!({ "email": email.trim(), "password": password, "device": device }).to_string();
    let (code, resp) = curl_json("POST", &url, "", Some(&body))?;
    if code == 200 {
        serde_json::from_str(&resp).map_err(|e| format!("解析登录响应失败: {e}"))
    } else {
        Err(format!("登录失败：{}", extract_err(&resp, code)))
    }
}

pub fn auth_logout(server_url: &str, auth_token: &str) -> Result<(), String> {
    let url = format!("{}/auth/logout", api_base(server_url));
    let _ = curl_json("POST", &url, auth_token, Some("{}"))?;
    Ok(())
}

pub fn push_to_cloud(
    server_url: &str,
    auth_token: &str,
    base_version: u64,
    env: &EncryptedEnvelope,
) -> Result<(u64, String), String> {
    let url = format!("{}/sync", api_base(server_url));
    let body = serde_json::json!({ "base_version": base_version, "envelope": env }).to_string();
    let (code, resp) = curl_json("PUT", &url, auth_token, Some(&body))?;
    if code == 200 || code == 201 {
        let new_ver = serde_json::from_str::<serde_json::Value>(&resp)
            .ok()
            .and_then(|v| v.get("version").and_then(|x| x.as_u64()))
            .unwrap_or(env.version);
        let mut cached = env.clone();
        cached.version = new_ver;
        let _ = save_local_encrypted_cache(&cached);
        Ok((new_ver, format!("已加密推送至 loncoo.com（v{new_ver}）")))
    } else if code == 409 {
        Err("云端存在更新版本（409 冲突），请先点击「拉取云端」对比后再推送".to_string())
    } else if code == 401 || code == 403 {
        Err("登录已过期或未登录，请先在上方登录 loncoo.com 账号".to_string())
    } else {
        Err(format!("推送失败：{}", extract_err(&resp, code)))
    }
}

pub fn pull_from_cloud(
    server_url: &str,
    auth_token: &str,
) -> Result<(u64, Option<EncryptedEnvelope>), String> {
    let url = format!("{}/sync", api_base(server_url));
    let (code, resp) = curl_json("GET", &url, auth_token, None)?;
    if code == 200 {
        let parsed: SyncGetResponse =
            serde_json::from_str(&resp).map_err(|e| format!("解析云端响应失败: {e}"))?;
        if let Some(ref env) = parsed.envelope {
            let _ = save_local_encrypted_cache(env);
        }
        Ok((parsed.version, parsed.envelope))
    } else if code == 401 || code == 403 {
        Err("登录已过期或未登录，请先登录 loncoo.com 账号".to_string())
    } else {
        Err(format!("拉取失败：{}", extract_err(&resp, code)))
    }
}

/// Build aligned comparison rows: matched items pinned first, mismatched below.
pub fn diff_local_vs_remote(local: &ConfigV3, remote: Option<&SyncPayload>) -> Vec<SyncDiffRow> {
    let fmt_rule = |mode: &str, slot: &str, slots: &[crate::config_v3::PolicySlot]| -> String {
        if mode == "direct" {
            "直连".to_string()
        } else {
            let name = slots
                .iter()
                .find(|s| s.id == slot)
                .map(|s| s.name.as_str())
                .unwrap_or(slot);
            format!("代理 · {name}")
        }
    };

    let mut local_map: BTreeMap<String, String> = BTreeMap::new();
    for r in &local.rules {
        if !r.enabled {
            continue;
        }
        let key = format!("{} ({})", r.pattern, if r.kind == "app" { "进程" } else { "域名" });
        local_map.insert(key, fmt_rule(&r.mode, &r.slot, &local.policy_slots));
    }

    let mut remote_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(rem) = remote {
        for r in &rem.rules {
            if !r.enabled {
                continue;
            }
            let key = format!("{} ({})", r.pattern, if r.kind == "app" { "进程" } else { "域名" });
            remote_map.insert(key, fmt_rule(&r.mode, &r.slot, &rem.policy_slots));
        }
    }

    let mut all_keys: Vec<String> = local_map
        .keys()
        .chain(remote_map.keys())
        .cloned()
        .collect();
    all_keys.sort();
    all_keys.dedup();

    let mut same = Vec::new();
    let mut diff = Vec::new();
    for k in all_keys {
        let l = local_map
            .get(&k)
            .cloned()
            .unwrap_or_else(|| "（本地无此规则）".to_string());
        let r = match remote {
            Some(_) => remote_map
                .get(&k)
                .cloned()
                .unwrap_or_else(|| "（云端暂无此规则）".to_string()),
            None => "（未拉取云端快照）".to_string(),
        };
        let matched = remote.is_some() && l == r;
        let row = SyncDiffRow {
            name: k,
            left: l,
            right: r,
            matched,
        };
        if matched {
            same.push(row);
        } else {
            diff.push(row);
        }
    }
    same.extend(diff);
    same
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_roundtrip_and_wrong_passphrase() {
        let cfg = ConfigV3 {
            schema_version: 3,
            policy_slots: crate::config_v3::default_policy_slots(),
            rules: vec![],
            sync_all_subs: true,
            auto_direct_lan_and_cn: true,
            auto_off_on_exit: true,
            auto_restart_clash_on_sync: true,
            autostart_enabled: true,
            auto_check_update: true,
            dark_mode: false,
            core: Default::default(),
            llm: Default::default(),
            sync: Default::default(),
        };
        let payload = cfg.to_sync_payload();
        let env = encrypt_payload(&payload, "super-secret-pass", 7).expect("encrypt");
        assert_eq!(env.version, 7);
        let dec = decrypt_envelope(&env, "super-secret-pass").expect("decrypt");
        assert_eq!(dec, payload);
        assert!(decrypt_envelope(&env, "wrong-pass").is_err());
    }
}
