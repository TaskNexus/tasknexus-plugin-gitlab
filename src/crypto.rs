use aes::Aes128;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Aes128CbcEncryptor = cbc::Encryptor<Aes128>;
type Aes128CbcDecryptor = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const FERNET_VERSION: u8 = 0x80;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedOAuthState {
    pub user_id: i64,
    pub project_id: i64,
    pub nonce: String,
    pub expires_at: i64,
}

pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left_byte, &right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let char_count = secret.chars().count();
    if char_count > 6 {
        let prefix: String = secret.chars().take(6).collect();
        format!("{prefix}***")
    } else {
        "***".to_string()
    }
}

pub fn parse_fernet_key(raw_key: &str) -> Result<[u8; 32], String> {
    let trimmed = raw_key.trim();
    let decoded = URL_SAFE
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| "GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY 必须是有效的 Fernet 密钥。".to_string())?;
    if decoded.len() != 32 {
        return Err("GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY 必须是有效的 Fernet 密钥。".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

pub fn fernet_encrypt_with_key(plaintext: &str, key: &[u8; 32]) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let signing_key = &key[..16];
    let mut encryption_key = [0u8; 16];
    encryption_key.copy_from_slice(&key[16..32]);
    let mut initialization_vector = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut initialization_vector);
    let ciphertext = Aes128CbcEncryptor::new(&encryption_key.into(), &initialization_vector.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    let timestamp = Utc::now().timestamp() as u64;
    let mut payload = Vec::with_capacity(1 + 8 + 16 + ciphertext.len() + 32);
    payload.push(FERNET_VERSION);
    payload.extend_from_slice(&timestamp.to_be_bytes());
    payload.extend_from_slice(&initialization_vector);
    payload.extend_from_slice(&ciphertext);
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|error| format!("初始化 Fernet 签名器失败：{error}"))?;
    mac.update(&payload);
    payload.extend_from_slice(&mac.finalize().into_bytes());
    Ok(URL_SAFE.encode(payload))
}

pub fn fernet_decrypt_with_key(ciphertext: &str, key: &[u8; 32]) -> Result<String, String> {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let raw = URL_SAFE
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| "已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string())?;
    if raw.len() < 1 + 8 + 16 + 16 + 32 || raw[0] != FERNET_VERSION {
        return Err("已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string());
    }
    let signing_key = &key[..16];
    let mut encryption_key = [0u8; 16];
    encryption_key.copy_from_slice(&key[16..32]);
    let split_index = raw.len() - 32;
    let (body, expected_mac) = raw.split_at(split_index);
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|error| format!("初始化 Fernet 签名器失败：{error}"))?;
    mac.update(body);
    let actual_mac = mac.finalize().into_bytes();
    if !constant_time_equal(&actual_mac, expected_mac) {
        return Err("已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string());
    }
    let initialization_vector: [u8; 16] = body[9..25]
        .try_into()
        .map_err(|_| "已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string())?;
    let encrypted = &body[25..];
    let decrypted = Aes128CbcDecryptor::new(&encryption_key.into(), &initialization_vector.into())
        .decrypt_padded_vec_mut::<Pkcs7>(encrypted)
        .map_err(|_| "已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string())?;
    String::from_utf8(decrypted)
        .map_err(|_| "已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string())
}

fn derive_state_hmac_key(signing_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"tasknexus:gitlab:oauth-state:");
    hasher.update(signing_secret.as_bytes());
    let digest = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

pub fn create_signed_oauth_state(
    signing_secret: &str,
    user_id: i64,
    project_id: i64,
    ttl_seconds: i64,
) -> Result<String, String> {
    if signing_secret.trim().is_empty() {
        return Err("缺少 OAuth state 签名密钥，无法发起 GitLab 授权。".to_string());
    }
    if project_id <= 0 {
        return Err("请指定有效的项目 ID。".to_string());
    }
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let payload = SignedOAuthState {
        user_id,
        project_id,
        nonce: hex::encode(nonce_bytes),
        expires_at: Utc::now().timestamp() + ttl_seconds,
    };
    let serialized = serde_json::to_vec(&payload)
        .map_err(|error| format!("序列化 OAuth state 失败：{error}"))?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(&serialized);
    let key = derive_state_hmac_key(signing_secret);
    let mut mac = HmacSha256::new_from_slice(&key)
        .map_err(|error| format!("初始化 OAuth state 签名器失败：{error}"))?;
    mac.update(encoded_payload.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{encoded_payload}.{signature}"))
}

pub fn verify_signed_oauth_state(
    signing_secret: &str,
    state_token: &str,
    expected_user_id: Option<i64>,
    current_timestamp: i64,
) -> Result<SignedOAuthState, String> {
    let trimmed = state_token.trim();
    if trimmed.is_empty() {
        return Err("缺少 OAuth state 参数。".to_string());
    }
    let Some((encoded_payload, encoded_signature)) = trimmed.split_once('.') else {
        return Err("OAuth state 无效或已过期，请重新发起绑定。".to_string());
    };
    if encoded_signature.contains('.') {
        return Err("OAuth state 无效或已过期，请重新发起绑定。".to_string());
    }
    let provided_signature = URL_SAFE_NO_PAD
        .decode(encoded_signature)
        .map_err(|_| "OAuth state 无效或已过期，请重新发起绑定。".to_string())?;
    let key = derive_state_hmac_key(signing_secret);
    let mut mac = HmacSha256::new_from_slice(&key)
        .map_err(|error| format!("初始化 OAuth state 签名器失败：{error}"))?;
    mac.update(encoded_payload.as_bytes());
    let expected_signature = mac.finalize().into_bytes();
    if !constant_time_equal(&provided_signature, &expected_signature) {
        return Err("OAuth state 无效或已过期，请重新发起绑定。".to_string());
    }
    let decoded_payload = URL_SAFE_NO_PAD
        .decode(encoded_payload)
        .map_err(|_| "OAuth state 无效或已过期，请重新发起绑定。".to_string())?;
    let state: SignedOAuthState = serde_json::from_slice(&decoded_payload)
        .map_err(|_| "OAuth state 无效或已过期，请重新发起绑定。".to_string())?;
    if state.expires_at < current_timestamp {
        return Err("OAuth state 无效或已过期，请重新发起绑定。".to_string());
    }
    if state.project_id <= 0 {
        return Err("OAuth state 缺少项目信息，请重新发起绑定。".to_string());
    }
    if let Some(user_id) = expected_user_id
        && state.user_id != user_id
    {
        return Err("OAuth state 无效或已过期，请重新发起绑定。".to_string());
    }
    Ok(state)
}

pub async fn encrypt_host_secret(
    http_client: &reqwest::Client,
    host_url: &str,
    plaintext: &str,
) -> Result<String, String> {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/encrypt", host_url.trim_end_matches('/'));
    let response = http_client
        .post(&url)
        .json(&json!({ "plaintext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主加密服务失败：{error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主加密服务返回异常状态（HTTP {}），已拒绝明文存储。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主加密服务响应失败：{error}"))?;
    let ciphertext = parsed
        .get("ciphertext")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "宿主加密服务未返回有效密文，已拒绝明文存储。".to_string())?;
    Ok(ciphertext.to_string())
}

pub async fn decrypt_host_secret(
    http_client: &reqwest::Client,
    host_url: &str,
    ciphertext: &str,
) -> Result<String, String> {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/decrypt", host_url.trim_end_matches('/'));
    let response = http_client
        .post(&url)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主解密服务失败：{error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主解密服务返回异常状态（HTTP {}）。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主解密服务响应失败：{error}"))?;
    let plaintext = parsed
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or_else(|| "宿主解密服务未返回有效明文。".to_string())?;
    Ok(plaintext.trim().to_string())
}

pub async fn encrypt_oauth_token(
    http_client: &reqwest::Client,
    host_url: &str,
    configured_key: Option<&str>,
    plaintext: &str,
) -> Result<String, String> {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(raw_key) = configured_key.map(str::trim).filter(|value| !value.is_empty()) {
        let key = parse_fernet_key(raw_key)?;
        return fernet_encrypt_with_key(trimmed, &key);
    }
    encrypt_host_secret(http_client, host_url, trimmed)
        .await
        .map_err(|error| format!("加密 GitLab OAuth 令牌失败：{error}"))
}

pub async fn decrypt_oauth_token(
    http_client: &reqwest::Client,
    host_url: &str,
    configured_key: Option<&str>,
    ciphertext: &str,
) -> Result<String, String> {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(raw_key) = configured_key.map(str::trim).filter(|value| !value.is_empty()) {
        let key = parse_fernet_key(raw_key)?;
        return fernet_decrypt_with_key(trimmed, &key);
    }
    decrypt_host_secret(http_client, host_url, trimmed)
        .await
        .map_err(|_| "已存储的 GitLab OAuth 令牌无法解密，请重新绑定。".to_string())
}
