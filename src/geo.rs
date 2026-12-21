use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GEO_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GeoRegion {
    Lan,
    China,
    Overseas,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoEntry {
    pub key: String,
    pub region: GeoRegion,
    #[serde(default)]
    pub resolved_ip: String,
    pub location: String,
    #[serde(default)]
    pub isp: String,
    pub updated_at: u64,
}

impl GeoEntry {
    pub fn is_default_direct(&self) -> bool {
        matches!(self.region, GeoRegion::Lan | GeoRegion::China)
    }

    pub fn region_tag(&self) -> &'static str {
        match self.region {
            GeoRegion::Lan => "局域网",
            GeoRegion::China => "国内",
            GeoRegion::Overseas => "海外",
            GeoRegion::Unknown => "未知",
        }
    }
}

fn cache_file() -> PathBuf {
    crate::core::base_dir().join("geo_cache.json")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn load_cache() -> HashMap<String, GeoEntry> {
    let path = cache_file();
    if !path.exists() {
        return HashMap::new();
    }
    let Ok(text) = fs::read_to_string(path) else {
        return HashMap::new();
    };
    let map: HashMap<String, GeoEntry> = serde_json::from_str(&text).unwrap_or_default();
    let now = now_secs();
    map.into_iter()
        .filter(|(_, v)| now.saturating_sub(v.updated_at) <= GEO_TTL_SECS)
        .collect()
}

pub fn save_cache(cache: &HashMap<String, GeoEntry>) {
    if let Ok(json) = serde_json::to_string_pretty(cache) {
        let _ = fs::write(cache_file(), json);
    }
}

pub fn is_extended_lan_ip(ip: IpAddr) -> bool {
    if crate::core::is_private_or_loopback_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // CGNAT 100.64.0.0/10
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn is_lan_target(target: &str) -> bool {
    let t = target.trim().trim_end_matches('.').to_lowercase();
    if t.is_empty() {
        return false;
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return is_extended_lan_ip(ip);
    }
    crate::core::is_lan_pattern(&t)
        || t == "localhost"
        || t.ends_with(".local")
        || t.ends_with(".lan")
        || t.ends_with(".internal")
        || t.ends_with(".home.arpa")
}

/// Resolve real IPv4 via AliDNS DoH (bypasses Clash Verge `any:53` Fake-IP hijacking).
pub fn resolve_ipv4_doh(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return None;
    }
    for endpoint in [
        format!("https://223.5.5.5/resolve?name={h}&type=A"),
        format!("https://dns.alidns.com/resolve?name={h}&type=A"),
    ] {
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--ssl-revoke-best-effort",
                "--connect-timeout",
                "3",
                "--max-time",
                "5",
                &endpoint,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(o) = out else {
            continue;
        };
        if !o.status.success() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(&o.stdout) else {
            continue;
        };
        if let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) {
            for ans in answers {
                let rtype = ans.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
                if rtype == 1 {
                    if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                        if let Ok(ip) = data.trim().parse::<IpAddr>() {
                            if !crate::core::is_fake_ip(ip) {
                                return Some(data.trim().to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Query public IP geolocation (zh-CN) with short timeout. Returns (country_code, location, isp).
fn query_ip_api(ip: &str) -> Option<(String, String, String)> {
    let url = format!(
        "http://ip-api.com/json/{ip}?lang=zh-CN&fields=status,country,countryCode,regionName,city,isp"
    );
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "3",
            "--max-time",
            "4",
            &url,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    if val.get("status").and_then(|v| v.as_str()) != Some("success") {
        return None;
    }
    let cc = val
        .get("countryCode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_uppercase();
    let country = val.get("country").and_then(|v| v.as_str()).unwrap_or("");
    let region = val.get("regionName").and_then(|v| v.as_str()).unwrap_or("");
    let city = val.get("city").and_then(|v| v.as_str()).unwrap_or("");
    let isp = val
        .get("isp")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut parts = Vec::new();
    if !country.is_empty() {
        parts.push(country);
    }
    if !region.is_empty() && region != city {
        parts.push(region);
    }
    if !city.is_empty() {
        parts.push(city);
    }
    let loc = if parts.is_empty() {
        cc.clone()
    } else {
        parts.join(" · ")
    };
    Some((cc, loc, isp))
}

/// Full background geo lookup pipeline for a domain or IP.
pub fn lookup_geo(target: &str) -> GeoEntry {
    let key = target.trim().trim_end_matches('.').to_lowercase();
    let ts = now_secs();

    if is_lan_target(&key) {
        return GeoEntry {
            key: key.clone(),
            region: GeoRegion::Lan,
            resolved_ip: if key.parse::<IpAddr>().is_ok() { key } else { String::new() },
            location: "局域网 / 内网".to_string(),
            isp: String::new(),
            updated_at: ts,
        };
    }

    // Determine real public IP (bypass Fake-IP via DoH when target is domain)
    let mut real_ip = String::new();
    if let Ok(ip) = key.parse::<IpAddr>() {
        if !crate::core::is_fake_ip(ip) {
            real_ip = key.clone();
        }
    } else if let Some(ip_str) = resolve_ipv4_doh(&key) {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if is_extended_lan_ip(ip) {
                return GeoEntry {
                    key,
                    region: GeoRegion::Lan,
                    resolved_ip: ip_str,
                    location: "局域网 / 内网".to_string(),
                    isp: String::new(),
                    updated_at: ts,
                };
            }
        }
        real_ip = ip_str;
    }

    // Fast offline check first
    let offline_cn = if !real_ip.is_empty() {
        real_ip
            .parse::<IpAddr>()
            .map(crate::core::is_china_mainland_ip)
            .unwrap_or(false)
    } else {
        key.ends_with(".cn")
    };

    // Enrich with online ip-api.com for unfamiliar IPs (province/city/ISP)
    if !real_ip.is_empty() {
        if let Some((cc, loc, isp)) = query_ip_api(&real_ip) {
            let region = if cc == "CN" || offline_cn {
                GeoRegion::China
            } else if !cc.is_empty() {
                GeoRegion::Overseas
            } else {
                GeoRegion::Unknown
            };
            return GeoEntry {
                key,
                region,
                resolved_ip: real_ip,
                location: loc,
                isp,
                updated_at: ts,
            };
        }
    }

    if offline_cn {
        return GeoEntry {
            key,
            region: GeoRegion::China,
            resolved_ip: real_ip,
            location: "中国大陆".to_string(),
            isp: String::new(),
            updated_at: ts,
        };
    }

    if !real_ip.is_empty() {
        return GeoEntry {
            key,
            region: GeoRegion::Overseas,
            resolved_ip: real_ip,
            location: "海外 / 非大陆".to_string(),
            isp: String::new(),
            updated_at: ts,
        };
    }

    GeoEntry {
        key,
        region: GeoRegion::Unknown,
        resolved_ip: String::new(),
        location: "待解析".to_string(),
        isp: String::new(),
        updated_at: ts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_targets_detected() {
        assert!(is_lan_target("10.31.3.188"));
        assert!(is_lan_target("192.168.1.1"));
        assert!(is_lan_target("172.16.0.5"));
        assert!(is_lan_target("100.64.0.1"));
        assert!(is_lan_target("127.0.0.1"));
        assert!(is_lan_target("nas.local"));
        assert!(is_lan_target("localhost"));
        assert!(!is_lan_target("loncoo.com"));
        assert!(!is_lan_target("chatgpt.com"));
    }
}
