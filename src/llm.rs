use crate::config_v3::{AiAdvice, LlmConfig};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct LlmPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub base_url: &'static str,
    pub models: &'static [&'static str],
}

pub const PRESETS: &[LlmPreset] = &[
    LlmPreset {
        id: "mimo",
        label: "小米 MiMo · 按量（默认）",
        base_url: "https://api.xiaomimimo.com/v1",
        models: &["mimo-v2.6-flash", "mimo-v2.6-pro"],
    },
    LlmPreset {
        id: "mimo-tp",
        label: "小米 MiMo · Token Plan",
        base_url: "https://token-plan-cn.xiaomimimo.com/v1",
        models: &["mimo-v2.6-flash", "mimo-v2.6-pro"],
    },
    LlmPreset {
        id: "deepseek",
        label: "DeepSeek",
        base_url: "https://api.deepseek.com/v1",
        models: &["deepseek-chat", "deepseek-reasoner"],
    },
    LlmPreset {
        id: "openai",
        label: "OpenAI",
        base_url: "https://api.openai.com/v1",
        models: &["gpt-5-mini", "gpt-5"],
    },
    LlmPreset {
        id: "ollama",
        label: "Ollama 本地",
        base_url: "http://127.0.0.1:11434/v1",
        models: &["qwen3:8b", "llama3.2:latest"],
    },
];

fn post_chat_completions(cfg: &LlmConfig, api_key: &str, body_json: &Value) -> Result<String, String> {
    let base = cfg.base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("API Base URL 不能为空".to_string());
    }
    let url = format!("{base}/chat/completions");
    let tmp = std::env::temp_dir().join("nrg_llm_req.json");
    let payload = serde_json::to_string(body_json).map_err(|e| e.to_string())?;
    fs::write(&tmp, payload.as_bytes()).map_err(|e| format!("写入临时请求失败: {e}"))?;

    // Pass Authorization header via stdin (-K -) so API key never appears in process args.
    let mut curl_cfg = format!("url = \"{url}\"\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\n");
    if !api_key.trim().is_empty() {
        let safe_key = api_key.trim().replace('"', "");
        curl_cfg.push_str(&format!("header = \"Authorization: Bearer {safe_key}\"\n"));
    }

    let res = Command::new("curl")
        .args([
            "-sS",
            "--ssl-revoke-best-effort",
            "--connect-timeout",
            "10",
            "--max-time",
            "35",
            "-K",
            "-",
            "--data-binary",
            &format!("@{}", tmp.display()),
            "-w",
            "\n%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(curl_cfg.as_bytes());
            }
            child.wait_with_output()
        });
    let _ = fs::remove_file(&tmp);

    let out = res.map_err(|e| format!("调用 curl 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = match stdout.rsplit_once('\n') {
        Some((b, c)) => (b.trim(), c.trim()),
        None => (stdout.trim(), "0"),
    };
    if !out.status.success() {
        return Err(format!(
            "连接大模型接口失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if code != "200" {
        let short = if body.len() > 220 { &body[..220] } else { body };
        return Err(format!("接口返回 HTTP {code}: {short}"));
    }

    let parsed: Value = serde_json::from_str(body).map_err(|e| format!("解析模型响应失败: {e}"))?;
    parsed
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|f| f.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "模型返回内容为空".to_string())
}

pub fn test_connection(cfg: &LlmConfig, api_key: &str) -> Result<String, String> {
    if cfg.preset != "ollama" && api_key.trim().is_empty() {
        return Err("请先填写 API Key（Ollama 本地模型可留空）".to_string());
    }
    let body = json!({
        "model": cfg.model.trim(),
        "messages": [
            {"role": "user", "content": "请只回复 OK"}
        ],
        "max_tokens": 8,
        "temperature": 0.0
    });
    let reply = post_chat_completions(cfg, api_key, &body)?;
    Ok(format!("连接成功（{}）：{}", cfg.model, reply.trim()))
}

fn extract_json_object(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return Some(trimmed.to_string());
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    if end > start {
        Some(trimmed[start..=end].to_string())
    } else {
        None
    }
}

pub fn analyze_app(
    cfg: &LlmConfig,
    api_key: &str,
    process_name: &str,
    domains: &[String],
    ips: &[String],
    extra_hint: &str,
) -> Result<AiAdvice, String> {
    // Deterministic guardrails first (save tokens and prevent self-routing loops)
    if crate::core::is_proxy_client_process(process_name) {
        return Ok(AiAdvice {
            recommend: "direct".to_string(),
            confidence: 1.0,
            policy_slot: "direct".to_string(),
            reason: "本地代理核心进程，必须固定直连以防止回环死循环。".to_string(),
            suggested_rules: vec![format!("PROCESS-NAME,{process_name},DIRECT")],
        });
    }

    if cfg.preset != "ollama" && api_key.trim().is_empty() {
        return Err("请先在大模型设置中填写 API Key（推荐小米 MiMo）".to_string());
    }

    let summary_domains = if domains.is_empty() {
        "无".to_string()
    } else {
        domains.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
    };
    let summary_ips = if ips.is_empty() {
        "无".to_string()
    } else {
        ips.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
    };

    let sys_prompt = "你是 Windows 网络分流顾问。根据进程名、脱敏域名与 IP 摘要判断该应用应该直连(direct)、走代理(proxy)还是按域名混合分流(mixed)。严格只输出一个 JSON 对象，不要 markdown 代码块，字段为: {\"recommend\":\"proxy|direct|mixed\",\"confidence\":0.0-1.0,\"policy_slot\":\"ai|default|media|bank|social|direct\",\"reason\":\"一句简洁中文理由\",\"suggested_rules\":[\"PROCESS-NAME,xxx\"]}。";
    let user_prompt = format!(
        "应用进程: {process_name}\n访问域名摘要: {summary_domains}\n目标 IP 摘要: {summary_ips}\n补充信息: {extra_hint}"
    );

    let body = json!({
        "model": cfg.model.trim(),
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "temperature": 0.1
    });

    let raw = post_chat_completions(cfg, api_key, &body)?;
    let json_str = extract_json_object(&raw)
        .ok_or_else(|| format!("模型未返回有效 JSON：{}", raw.chars().take(120).collect::<String>()))?;
    let val: Value = serde_json::from_str(&json_str).map_err(|e| format!("解析推荐 JSON 失败: {e}"))?;

    let recommend = val
        .get("recommend")
        .and_then(|v| v.as_str())
        .unwrap_or("mixed")
        .to_lowercase();
    let confidence = val
        .get("confidence")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.75)
        .clamp(0.0, 1.0) as f32;
    let policy_slot = val
        .get("policy_slot")
        .and_then(|v| v.as_str())
        .unwrap_or(if recommend == "direct" { "direct" } else { "default" })
        .to_string();
    let reason = val
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("基于进程及域名特征分析")
        .to_string();
    let suggested_rules = val
        .get("suggested_rules")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(AiAdvice {
        recommend,
        confidence,
        policy_slot,
        reason,
        suggested_rules,
    })
}
