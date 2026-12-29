use serde_json::{Map, Value, json};
use sqlx::Row;
use url::Url;

use crate::GitLabPluginState;
use crate::crypto::{decrypt_host_secret, encrypt_host_secret, mask_secret};

pub const PLUGIN_ID: &str = "gitlab";
pub const DEFAULT_BASE_URL: &str = "https://gitlab.com";
pub const DEFAULT_GITLAB_SCOPES: &str = "api read_api read_user create_runner manage_runner k8s_proxy read_repository write_repository read_virtual_registry write_virtual_registry read_observability write_observability ai_features sudo admin_mode read_service_ping openid profile email";

#[derive(Debug, Clone)]
pub struct GitLabProjectCredentials {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub access_token: String,
    pub webhook_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub configured: bool,
    pub has_access_token: bool,
    pub has_webhook_secret: bool,
}

pub fn default_gitlab_project_config() -> Value {
    json!({
        "base_url": DEFAULT_BASE_URL,
        "client_id": "",
        "redirect_uri": "",
        "scopes": DEFAULT_GITLAB_SCOPES
    })
}

pub fn normalize_gitlab_base_url(raw_url: Option<&str>) -> String {
    let trimmed = raw_url.unwrap_or("").trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_BASE_URL.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_host_and_port(raw_url: &str) -> Option<(String, Option<u16>)> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    Some((host, parsed.port()))
}

pub fn is_same_gitlab_host(repository_url: &str, base_url: &str) -> bool {
    let Some(repository_host) = normalize_host_and_port(repository_url) else {
        return false;
    };
    let Some(base_host) = normalize_host_and_port(base_url) else {
        return false;
    };
    repository_host == base_host
}

pub fn normalize_gitlab_project_config(raw_config: &Value) -> Result<Value, String> {
    if raw_config.is_null() || raw_config.as_str() == Some("") {
        return Ok(default_gitlab_project_config());
    }
    let Some(object) = raw_config.as_object() else {
        return Err("GitLab 项目配置必须是 JSON 对象。".to_string());
    };
    let raw_base = object
        .get("base_url")
        .or_else(|| object.get("gitlab_url"))
        .and_then(Value::as_str);
    let base_url = normalize_gitlab_base_url(raw_base);
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return Err("base_url 必须以 http:// 或 https:// 开头。".to_string());
    }
    let client_id = object
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let redirect_uri = object
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !redirect_uri.is_empty()
        && !redirect_uri.starts_with("http://")
        && !redirect_uri.starts_with("https://")
    {
        return Err("redirect_uri 必须以 http:// 或 https:// 开头。".to_string());
    }
    let scopes = match object.get("scopes") {
        None | Some(Value::Null) => DEFAULT_GITLAB_SCOPES.to_string(),
        Some(Value::String(text)) => text.split_whitespace().collect::<Vec<&str>>().join(" "),
        Some(other) => other
            .to_string()
            .split_whitespace()
            .collect::<Vec<&str>>()
            .join(" "),
    };
    Ok(json!({
        "base_url": base_url,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scopes": scopes
    }))
}

pub fn is_gitlab_credentials_complete(config: &Value, client_secret: &str) -> bool {
    let client_id = config
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let redirect_uri = config
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    !client_id.is_empty() && !client_secret.trim().is_empty() && !redirect_uri.is_empty()
}

pub fn build_credentials_from_maps(config: &Value, secrets: &Value) -> GitLabProjectCredentials {
    let base_url = normalize_gitlab_base_url(
        config
            .get("base_url")
            .or_else(|| config.get("gitlab_url"))
            .and_then(Value::as_str),
    );
    let client_id = config
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let redirect_uri = config
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let scopes = match config.get("scopes").and_then(Value::as_str) {
        Some(value) => value.split_whitespace().collect::<Vec<&str>>().join(" "),
        None => DEFAULT_GITLAB_SCOPES.to_string(),
    };
    let client_secret = secrets
        .get("client_secret")
        .or_else(|| secrets.get("client_secret_encrypted"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let access_token = secrets
        .get("access_token")
        .or_else(|| secrets.get("access_token_encrypted"))
        .or_else(|| config.get("access_token"))
        .or_else(|| config.get("token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let webhook_secret = secrets
        .get("webhook_secret")
        .or_else(|| secrets.get("webhook_secret_encrypted"))
        .or_else(|| config.get("webhook_secret"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let configured = !client_id.is_empty() && !client_secret.is_empty() && !redirect_uri.is_empty();
    let has_access_token = !access_token.is_empty();
    let has_webhook_secret = !webhook_secret.is_empty();
    GitLabProjectCredentials {
        base_url,
        client_id,
        client_secret,
        access_token,
        webhook_secret,
        redirect_uri,
        scopes,
        configured,
        has_access_token,
        has_webhook_secret,
    }
}

async fn resolve_secret_from_map(
    http_client: &reqwest::Client,
    host_url: &str,
    secrets: &Value,
    encrypted_key: &str,
    plain_key: &str,
) -> Result<String, String> {
    if let Some(encrypted) = secrets
        .get(encrypted_key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return decrypt_host_secret(http_client, host_url, encrypted).await;
    }
    if let Some(plain) = secrets
        .get(plain_key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Ok(plain.to_string());
    }
    Ok(String::new())
}

pub async fn serialize_config_with_secrets(
    http_client: &reqwest::Client,
    host_url: &str,
    raw_config: &Value,
    raw_secrets: &Value,
) -> Result<Value, String> {
    let normalized = normalize_gitlab_project_config(raw_config)?;
    let client_secret = resolve_secret_from_map(
        http_client,
        host_url,
        raw_secrets,
        "client_secret_encrypted",
        "client_secret",
    )
    .await?;
    let access_token = resolve_secret_from_map(
        http_client,
        host_url,
        raw_secrets,
        "access_token_encrypted",
        "access_token",
    )
    .await?;
    let webhook_secret = resolve_secret_from_map(
        http_client,
        host_url,
        raw_secrets,
        "webhook_secret_encrypted",
        "webhook_secret",
    )
    .await?;
    let mut result = normalized.as_object().cloned().unwrap_or_default();
    let has_client_secret = !client_secret.is_empty();
    let has_access_token = !access_token.is_empty();
    let has_webhook_secret = !webhook_secret.is_empty();
    result.insert("client_secret".to_string(), json!(mask_secret(&client_secret)));
    result.insert("has_client_secret".to_string(), json!(has_client_secret));
    result.insert("access_token".to_string(), json!(mask_secret(&access_token)));
    result.insert("has_access_token".to_string(), json!(has_access_token));
    result.insert("has_token".to_string(), json!(has_access_token));
    result.insert("webhook_secret".to_string(), json!(mask_secret(&webhook_secret)));
    result.insert("has_webhook_secret".to_string(), json!(has_webhook_secret));
    result.insert(
        "configured".to_string(),
        json!(is_gitlab_credentials_complete(&normalized, &client_secret)),
    );
    Ok(Value::Object(result))
}

struct SecretFieldSpec<'a> {
    encrypted_key: &'a str,
    field_names: &'a [&'a str],
    clear_flags: &'a [&'a str],
    keep_flag: &'a str,
}

async fn apply_secret_update(
    http_client: &reqwest::Client,
    host_url: &str,
    incoming_object: &Map<String, Value>,
    next_secrets: &mut Map<String, Value>,
    spec: &SecretFieldSpec<'_>,
) -> Result<(), String> {
    let should_clear = spec.clear_flags.iter().any(|flag| {
        incoming_object
            .get(*flag)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    if should_clear {
        next_secrets.remove(spec.encrypted_key);
        return Ok(());
    }
    let incoming_field = spec
        .field_names
        .iter()
        .find_map(|field| incoming_object.get(*field));
    let Some(incoming_value) = incoming_field else {
        return Ok(());
    };
    let trimmed = incoming_value.as_str().unwrap_or("").trim();
    if !trimmed.is_empty() && !trimmed.ends_with("***") {
        let encrypted = encrypt_host_secret(http_client, host_url, trimmed).await?;
        next_secrets.insert(spec.encrypted_key.to_string(), Value::String(encrypted));
    } else if trimmed.is_empty()
        && !incoming_object
            .get(spec.keep_flag)
            .and_then(Value::as_bool)
            .unwrap_or(true)
    {
        next_secrets.remove(spec.encrypted_key);
    }
    Ok(())
}

pub async fn validate_and_split_config(
    http_client: &reqwest::Client,
    host_url: &str,
    raw_config: &Value,
    existing_config: &Value,
    existing_secrets: &Value,
) -> Result<(Value, Value), String> {
    let Some(incoming_object) = raw_config.as_object() else {
        return Err("GitLab 项目配置必须是 JSON 对象。".to_string());
    };
    let base_existing = normalize_gitlab_project_config(existing_config)?;
    let mut merged = base_existing.as_object().cloned().unwrap_or_default();
    for (key, value) in incoming_object {
        merged.insert(key.clone(), value.clone());
    }
    let normalized_config = normalize_gitlab_project_config(&Value::Object(merged))?;
    let mut next_secrets = existing_secrets.as_object().cloned().unwrap_or_default();

    let specs = [
        SecretFieldSpec {
            encrypted_key: "client_secret_encrypted",
            field_names: &["client_secret"],
            clear_flags: &["clear_client_secret"],
            keep_flag: "keep_existing_secret",
        },
        SecretFieldSpec {
            encrypted_key: "access_token_encrypted",
            field_names: &["access_token", "token"],
            clear_flags: &["clear_access_token", "clear_token"],
            keep_flag: "keep_existing_access_token",
        },
        SecretFieldSpec {
            encrypted_key: "webhook_secret_encrypted",
            field_names: &["webhook_secret"],
            clear_flags: &["clear_webhook_secret"],
            keep_flag: "keep_existing_webhook_secret",
        },
    ];
    for spec in &specs {
        apply_secret_update(
            http_client,
            host_url,
            incoming_object,
            &mut next_secrets,
            spec,
        )
        .await?;
    }

    Ok((normalized_config, Value::Object(next_secrets)))
}

async fn decrypt_db_secrets(
    state: &GitLabPluginState,
    raw_secrets: &Value,
) -> Result<Value, String> {
    let mut secrets = raw_secrets.clone();
    for (encrypted_key, plain_key) in [
        ("client_secret_encrypted", "client_secret"),
        ("access_token_encrypted", "access_token"),
        ("webhook_secret_encrypted", "webhook_secret"),
    ] {
        if let Some(encrypted) = secrets
            .get(encrypted_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
        {
            let plain = decrypt_host_secret(&state.http_client, &state.host_url, &encrypted).await?;
            if let Some(object) = secrets.as_object_mut() {
                object.insert(plain_key.to_string(), Value::String(plain));
            }
        }
    }
    Ok(secrets)
}

pub async fn load_project_credentials(
    state: &GitLabPluginState,
    project_id: i64,
) -> Result<GitLabProjectCredentials, String> {
    let host_config_url = format!(
        "{}/_internal/host/projects/{project_id}/plugins/{PLUGIN_ID}/config",
        state.host_url
    );
    if let Ok(response) = state.http_client.get(&host_config_url).send().await
        && response.status().is_success()
        && let Ok(parsed) = response.json::<Value>().await
    {
        let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
        let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
        let has_data = config.as_object().is_some_and(|map| !map.is_empty())
            || secrets.as_object().is_some_and(|map| !map.is_empty());
        if has_data {
            return Ok(build_credentials_from_maps(&config, &secrets));
        }
    }

    if let Some(pool) = &state.pool {
        let record = sqlx::query(
            "SELECT config, secrets FROM public.projects_projectpluginconfig
             WHERE project_id = $1 AND plugin_id = $2 LIMIT 1",
        )
        .bind(project_id)
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        .map_err(|error| format!("查询项目 GitLab 配置失败：{error}"))?;
        if let Some(row) = record {
            let config: Value = row.try_get("config").unwrap_or_else(|_| json!({}));
            let raw_secrets: Value = row.try_get("secrets").unwrap_or_else(|_| json!({}));
            let secrets = decrypt_db_secrets(state, &raw_secrets).await?;
            return Ok(build_credentials_from_maps(&config, &secrets));
        }
    }

    Ok(build_credentials_from_maps(&json!({}), &json!({})))
}

pub async fn load_global_credentials(
    state: &GitLabPluginState,
) -> Result<GitLabProjectCredentials, String> {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = state.http_client.get(&host_config_url).send().await
        && response.status().is_success()
        && let Ok(parsed) = response.json::<Value>().await
    {
        let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
        let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
        let has_data = config.as_object().is_some_and(|map| !map.is_empty())
            || secrets.as_object().is_some_and(|map| !map.is_empty());
        if has_data {
            return Ok(build_credentials_from_maps(&config, &secrets));
        }
    }

    if let Some(pool) = &state.pool {
        let record = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig
             WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        .map_err(|error| format!("查询全局 GitLab 配置失败：{error}"))?;
        if let Some(row) = record {
            let config: Value = row.try_get("config").unwrap_or_else(|_| json!({}));
            let raw_secrets: Value = row.try_get("secrets").unwrap_or_else(|_| json!({}));
            let secrets = decrypt_db_secrets(state, &raw_secrets).await?;
            return Ok(build_credentials_from_maps(&config, &secrets));
        }
    }

    Ok(build_credentials_from_maps(&json!({}), &json!({})))
}
