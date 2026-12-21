use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretStore {
    #[serde(default)]
    entries: HashMap<String, String>,
}

fn secret_file() -> PathBuf {
    crate::core::base_dir().join("secrets.dpapi.json")
}

fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.is_empty() {
        return Ok(Vec::new());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("Windows DPAPI 加密失败".to_string());
    }
    let bytes = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(output.pbData as _);
        vec
    };
    Ok(bytes)
}

fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    if cipher.is_empty() {
        return Ok(Vec::new());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("Windows DPAPI 解密失败".to_string());
    }
    let bytes = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(output.pbData as _);
        vec
    };
    Ok(bytes)
}

impl SecretStore {
    pub fn load() -> Self {
        let path = secret_file();
        if !path.exists() {
            return Self::default();
        }
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| format!("序列化密钥存储失败: {e}"))?;
        fs::write(secret_file(), json).map_err(|e| format!("保存密钥存储失败: {e}"))
    }

    pub fn get(&self, key: &str) -> String {
        let Some(b64) = self.entries.get(key) else {
            return String::new();
        };
        if b64.is_empty() {
            return String::new();
        }
        let Ok(cipher) = B64.decode(b64) else {
            return String::new();
        };
        dpapi_unprotect(&cipher)
            .ok()
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default()
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            self.entries.remove(key);
        } else {
            let enc = dpapi_protect(trimmed.as_bytes())?;
            self.entries.insert(key.to_string(), B64.encode(enc));
        }
        self.save()
    }
}

pub const KEY_LLM_API: &str = "llm_api_key";
pub const KEY_SYNC_TOKEN: &str = "sync_auth_token";
pub const KEY_SYNC_PASSPHRASE: &str = "sync_passphrase";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let sample = "sk-mimo-unit-test-secret-123";
        let enc = dpapi_protect(sample.as_bytes()).expect("protect");
        assert_ne!(enc, sample.as_bytes());
        let dec = dpapi_unprotect(&enc).expect("unprotect");
        assert_eq!(String::from_utf8(dec).unwrap(), sample);
    }
}
