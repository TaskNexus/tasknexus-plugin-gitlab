use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use dashmap::DashMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use uuid::Uuid;

const PLUGIN_ID: &str = "gitlab";
const DEFAULT_BASE_URL: &str = "https://gitlab.com";
const PROJECT_SCOPE_PREFIX: &str = "project:";
const STATE_TTL_SECONDS: i64 = 600;
const DEFAULT_GITLAB_SCOPES: &str = "api read_api read_user create_runner manage_runner k8s_proxy read_repository write_repository read_virtual_registry write_virtual_registry read_observability write_observability ai_features sudo admin_mode read_service_ping openid profile email";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLabBinding {
    pub project_id: String,
    pub user_id: String,
    pub base_url: String,
    pub username: String,
    pub display_name: String,
    pub avatar_url: String,
    pub bound: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushEvent {
    pub project_path: String,
    pub branch_ref: String,
    pub commit_sha: String,
    pub author_name: String,
    pub changed_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushFilter {
    #[serde(default)]
    pub branch_patterns: Vec<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingOAuthState {
    user_id: i64,
    project_id: i64,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct GitLabProjectCredentials {
    base_url: String,
    client_id: String,
    client_secret: String,
    access_token: String,
    redirect_uri: String,
    scopes: String,
    configured: bool,
    has_access_token: bool,
}

#[derive(Debug, Clone)]
struct IdentityRow {
    display_name: String,
    avatar_url: String,
    extra: Value,
    updated_at: DateTime<Utc>,
}

pub struct GitLabPluginState {
    pub pool: Option<PgPool>,
    pub host_url: String,
    pub data_dir: Option<PathBuf>,
    pub bindings: DashMap<(String, String), GitLabBinding>,
    oauth_states: DashMap<String, PendingOAuthState>,
    pub http_client: reqwest::Client,
}

impl Default for GitLabPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl GitLabPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let host_url = std::env::var("TASKNEXUS_HOST_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
        Self::with_pg(None, host_url, data_dir)
    }

    pub fn with_pg(pool: Option<PgPool>, host_url: String, data_dir: Option<PathBuf>) -> Self {
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            data_dir,
            bindings: DashMap::new(),
            oauth_states: DashMap::new(),
            http_client: reqwest::Client::builder()
                .timeout(StdDuration::from_secs(15))
                .build()
                .unwrap_or_default(),
        }
    }
}

pub fn verify_gitlab_secret(expected_token: &str, provided_token: &str) -> Result<(), String> {
    if expected_token.is_empty() {
        return Err("未配置 GitLab Webhook 密钥".to_string());
    }
    let expected_bytes = expected_token.as_bytes();
    let provided_bytes = provided_token.as_bytes();
    if expected_bytes.len() != provided_bytes.len() {
        return Err("GitLab Webhook 密钥校验失败".to_string());
    }
    let mut diff: u8 = 0;
    for (left, right) in expected_bytes.iter().zip(provided_bytes.iter()) {
        diff |= left ^ right;
    }
    if diff != 0 {
        return Err("GitLab Webhook 密钥校验失败".to_string());
    }
    Ok(())
}

pub fn extract_branch_name(git_ref: &str) -> Result<String, String> {
    let branch = git_ref
        .strip_prefix("refs/heads/")
        .ok_or_else(|| format!("非分支引用格式：{git_ref}"))?;
    if branch.is_empty() {
        return Err("分支名称不能为空".to_string());
    }
    Ok(branch.to_string())
}

pub fn matches_glob_pattern(pattern: &str, value: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let value_chars: Vec<char> = value.chars().collect();
    let mut table = vec![vec![false; value_chars.len() + 1]; pattern_chars.len() + 1];
    table[0][0] = true;
    for row in 1..=pattern_chars.len() {
        if pattern_chars[row - 1] == '*' {
            table[row][0] = table[row - 1][0];
        }
    }
    for row in 1..=pattern_chars.len() {
        for column in 1..=value_chars.len() {
            if pattern_chars[row - 1] == '*' {
                table[row][column] = table[row - 1][column] || table[row][column - 1];
            } else if pattern_chars[row - 1] == '?'
                || pattern_chars[row - 1] == value_chars[column - 1]
            {
                table[row][column] = table[row - 1][column - 1];
            }
        }
    }
    table[pattern_chars.len()][value_chars.len()]
}

pub fn evaluate_push_event(event: &PushEvent, filter: &PushFilter) -> Result<bool, String> {
    let branch = extract_branch_name(&event.branch_ref)?;
    let branch_matched = filter.branch_patterns.is_empty()
        || filter
            .branch_patterns
            .iter()
            .any(|pattern| matches_glob_pattern(pattern, &branch));
    if !branch_matched {
        return Ok(false);
    }
    if filter.path_prefixes.is_empty() {
        return Ok(true);
    }
    Ok(event.changed_paths.iter().any(|changed| {
        filter
            .path_prefixes
            .iter()
            .any(|prefix| changed.starts_with(prefix))
    }))
}

pub fn evaluate_trigger(
    trigger_key: &str,
    headers: &BTreeMap<String, String>,
    body: &Value,
    config: &Value,
) -> Result<Value, String> {
    if let Some(secret) = config
        .get("secret")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        let provided = headers
            .get("x-gitlab-token")
            .or_else(|| headers.get("X-Gitlab-Token"))
            .map(String::as_str)
            .unwrap_or("");
        verify_gitlab_secret(secret, provided)?;
    }

    let object_kind = body
        .get("object_kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if object_kind != trigger_key {
        return Ok(json!({
            "matched": false,
            "reason": format!("事件类型 {object_kind} 不匹配触发器 {trigger_key}")
        }));
    }

    match trigger_key {
        "push" => {
            let branch_ref = body
                .get("ref")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let branch = extract_branch_name(&branch_ref)?;
            let patterns: Vec<String> = config
                .get("branch_patterns")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let matched = patterns.is_empty()
                || patterns
                    .iter()
                    .any(|pattern| matches_glob_pattern(pattern, &branch));
            Ok(json!({
                "matched": matched,
                "outputs": {
                    "branch": branch,
                    "commit_sha": body.get("after").and_then(Value::as_str).unwrap_or(""),
                    "project_path": body.pointer("/project/path_with_namespace").and_then(Value::as_str).unwrap_or("")
                }
            }))
        }
        "merge_request" => {
            let action = body
                .pointer("/object_attributes/action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let allowed_actions: Vec<String> = config
                .get("actions")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let matched = allowed_actions.is_empty()
                || allowed_actions.iter().any(|item| item == action);
            Ok(json!({
                "matched": matched,
                "outputs": {
                    "action": action,
                    "iid": body.pointer("/object_attributes/iid").cloned().unwrap_or(Value::Null),
                    "source_branch": body.pointer("/object_attributes/source_branch").and_then(Value::as_str).unwrap_or(""),
                    "target_branch": body.pointer("/object_attributes/target_branch").and_then(Value::as_str).unwrap_or("")
                }
            }))
        }
        "tag_push" | "pipeline" | "release" => Ok(json!({
            "matched": true,
            "outputs": {
                "event_type": trigger_key,
                "ref": body.get("ref").and_then(Value::as_str).unwrap_or(""),
                "tag": body.get("tag").and_then(Value::as_str).unwrap_or("")
            }
        })),
        other => Err(format!("不支持的 GitLab 触发器类型：{other}")),
    }
}

fn form_encode_component(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(*byte as char);
            }
            b' ' => output.push('+'),
            _ => output.push_str(&format!("%{:02X}", byte)),
        }
    }
    output
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(*byte as char);
            }
            _ => output.push_str(&format!("%{:02X}", byte)),
        }
    }
    output
}

fn encode_project_path(project_path: &str) -> String {
    percent_encode_path_segment(project_path.trim().trim_matches('/'))
}

fn extract_repo_path_from_url(repo_url: &str) -> String {
    let trimmed = repo_url.trim();
    if let Some(after_scheme) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        if let Some((_, path)) = after_scheme.split_once('/') {
            return path
                .trim_matches('/')
                .strip_suffix(".git")
                .unwrap_or(path.trim_matches('/'))
                .to_string();
        }
    }
    if let Some((_, path)) = trimmed.split_once(':') {
        let cleaned = path.trim_matches('/');
        return cleaned.strip_suffix(".git").unwrap_or(cleaned).to_string();
    }
    trimmed
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or(trimmed.trim_matches('/'))
        .to_string()
}

fn project_identity_scope(project_id: i64) -> String {
    format!("{PROJECT_SCOPE_PREFIX}{project_id}")
}

fn parse_project_id_from_scope(scope: &str) -> Option<i64> {
    scope
        .trim()
        .strip_prefix(PROJECT_SCOPE_PREFIX)
        .and_then(|value| value.parse::<i64>().ok())
}

fn normalize_gitlab_base_url(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_BASE_URL.to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_credentials_from_maps(config: &Value, secrets: &Value) -> GitLabProjectCredentials {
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
    let configured = !client_id.is_empty() && !client_secret.is_empty() && !redirect_uri.is_empty();
    let has_access_token = !access_token.is_empty();
    GitLabProjectCredentials {
        base_url,
        client_id,
        client_secret,
        access_token,
        redirect_uri,
        scopes,
        configured,
        has_access_token,
    }
}

async fn decrypt_via_host(state: &GitLabPluginState, ciphertext: &str) -> String {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url = format!("{}/_internal/host/crypto/decrypt", state.host_url);
    if let Ok(response) = state
        .http_client
        .post(&url)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
    {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                if let Some(plain) = parsed.get("plaintext").and_then(Value::as_str) {
                    return plain.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

async fn encrypt_via_host(state: &GitLabPluginState, plaintext: &str) -> String {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url = format!("{}/_internal/host/crypto/encrypt", state.host_url);
    if let Ok(response) = state
        .http_client
        .post(&url)
        .json(&json!({ "plaintext": trimmed }))
        .send()
        .await
    {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                if let Some(cipher) = parsed.get("ciphertext").and_then(Value::as_str) {
                    return cipher.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

async fn load_project_credentials(
    state: &GitLabPluginState,
    project_id: i64,
) -> GitLabProjectCredentials {
    let host_config_url = format!(
        "{}/_internal/host/projects/{project_id}/plugins/{PLUGIN_ID}/config",
        state.host_url
    );
    if let Ok(response) = state.http_client.get(&host_config_url).send().await {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
                let has_data = config.as_object().is_some_and(|map| !map.is_empty())
                    || secrets.as_object().is_some_and(|map| !map.is_empty());
                if has_data {
                    return build_credentials_from_maps(&config, &secrets);
                }
            }
        }
    }

    if let Some(pool) = &state.pool {
        if let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.projects_projectpluginconfig
             WHERE project_id = $1 AND plugin_id = $2 LIMIT 1",
        )
        .bind(project_id)
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        {
            let config: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
            let mut secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
            for (encrypted_key, plain_key) in [
                ("client_secret_encrypted", "client_secret"),
                ("access_token_encrypted", "access_token"),
            ] {
                if let Some(encrypted) = secrets
                    .get(encrypted_key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                {
                    let plain = decrypt_via_host(state, &encrypted).await;
                    if let Some(object) = secrets.as_object_mut() {
                        object.insert(plain_key.to_string(), Value::String(plain));
                    }
                }
            }
            return build_credentials_from_maps(&config, &secrets);
        }
    }

    build_credentials_from_maps(&json!({}), &json!({}))
}

async fn load_global_credentials(state: &GitLabPluginState) -> GitLabProjectCredentials {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = state.http_client.get(&host_config_url).send().await {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
                let has_data = config.as_object().is_some_and(|map| !map.is_empty())
                    || secrets.as_object().is_some_and(|map| !map.is_empty());
                if has_data {
                    return build_credentials_from_maps(&config, &secrets);
                }
            }
        }
    }

    if let Some(pool) = &state.pool {
        if let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig
             WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        {
            let config: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
            let mut secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
            if let Some(encrypted) = secrets
                .get("access_token_encrypted")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
            {
                let plain = decrypt_via_host(state, &encrypted).await;
                if let Some(object) = secrets.as_object_mut() {
                    object.insert("access_token".to_string(), Value::String(plain));
                }
            }
            return build_credentials_from_maps(&config, &secrets);
        }
    }

    build_credentials_from_maps(&json!({}), &json!({}))
}

fn caller_user_id_opt(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
}

fn caller_role(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_uppercase()
}

fn caller_user_id(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("anonymous")
        .to_string()
}

async fn is_owner_user(pool: &PgPool, user_id: i64, role_header: &str) -> bool {
    if role_header == "OWNER" || role_header == "SUPER_ADMIN" {
        return true;
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT (platform_role = 'OWNER' OR is_superuser) FROM public.users_user WHERE id = $1 LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

async fn list_accessible_projects(
    pool: &PgPool,
    user_id: i64,
    role_header: &str,
) -> Vec<(i64, String)> {
    let rows = if is_owner_user(pool, user_id, role_header).await {
        sqlx::query("SELECT id::bigint AS id, name FROM public.projects_project ORDER BY name ASC, id ASC")
            .fetch_all(pool)
            .await
            .unwrap_or_default()
    } else {
        sqlx::query(
            "SELECT DISTINCT p.id::bigint AS id, p.name
             FROM public.projects_project p
             JOIN public.projects_projectmember m ON m.project_id = p.id
             WHERE m.user_id = $1
             ORDER BY p.name ASC, p.id ASC",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
    };
    rows.into_iter()
        .map(|row| {
            (
                row.try_get::<i64, _>("id").unwrap_or_default(),
                row.try_get::<String, _>("name").unwrap_or_default(),
            )
        })
        .collect()
}

async fn load_accessible_project(
    pool: &PgPool,
    user_id: i64,
    role_header: &str,
    project_id: i64,
) -> Result<(i64, String), String> {
    let project_name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM public.projects_project WHERE id = $1 LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| format!("查询目标项目失败：{error}"))?;
    let Some(name) = project_name else {
        return Err("目标项目不存在。".to_string());
    };
    if is_owner_user(pool, user_id, role_header).await {
        return Ok((project_id, name));
    }
    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.projects_projectmember WHERE project_id = $1 AND user_id = $2)",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    if !is_member {
        return Err("你无权访问该项目。".to_string());
    }
    Ok((project_id, name))
}

fn serialize_gitlab_binding(
    identity: Option<&IdentityRow>,
    project: Option<(i64, &str)>,
    configured: bool,
    config_base_url: &str,
) -> Value {
    let mut map = serde_json::Map::new();
    if let Some((project_id, project_name)) = project {
        map.insert("project_id".to_string(), json!(project_id));
        map.insert("project_name".to_string(), json!(project_name));
    }
    map.insert("configured".to_string(), json!(configured));
    let Some(record) = identity else {
        map.insert("bound".to_string(), json!(false));
        map.insert("base_url".to_string(), json!(config_base_url));
        return Value::Object(map);
    };
    let extra = &record.extra;
    let base_url = extra
        .get("base_url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(config_base_url);
    map.insert("bound".to_string(), json!(true));
    map.insert("base_url".to_string(), json!(base_url));
    map.insert(
        "gitlab_user_id".to_string(),
        json!(extra.get("gitlab_user_id").and_then(Value::as_str).unwrap_or("")),
    );
    map.insert(
        "gitlab_username".to_string(),
        json!(extra.get("gitlab_username").and_then(Value::as_str).unwrap_or("")),
    );
    map.insert(
        "gitlab_name".to_string(),
        json!(
            extra
                .get("gitlab_name")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or(&record.display_name)
        ),
    );
    map.insert("gitlab_avatar_url".to_string(), json!(record.avatar_url));
    map.insert(
        "gitlab_web_url".to_string(),
        json!(extra.get("gitlab_web_url").and_then(Value::as_str).unwrap_or("")),
    );
    map.insert(
        "scope".to_string(),
        json!(extra.get("scope").and_then(Value::as_str).unwrap_or("")),
    );
    map.insert(
        "token_type".to_string(),
        json!(extra.get("token_type").and_then(Value::as_str).unwrap_or("bearer")),
    );
    let expires_at = extra
        .get("expires_at")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| json!(value))
        .unwrap_or(Value::Null);
    let last_refreshed_at = extra
        .get("last_refreshed_at")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| json!(value))
        .unwrap_or(Value::Null);
    map.insert("expires_at".to_string(), expires_at);
    map.insert("last_refreshed_at".to_string(), last_refreshed_at);
    map.insert("updated_at".to_string(), json!(record.updated_at.to_rfc3339()));
    Value::Object(map)
}

async fn load_user_identity(
    pool: &PgPool,
    user_id: i64,
    scope: &str,
) -> Option<IdentityRow> {
    let row = sqlx::query(
        "SELECT scope, display_name, avatar_url, extra, updated_at
         FROM public.users_externaluseridentity
         WHERE user_id = $1 AND provider = $2 AND scope = $3
         LIMIT 1",
    )
    .bind(user_id)
    .bind(PLUGIN_ID)
    .bind(scope)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    Some(IdentityRow {
        display_name: row.try_get("display_name").unwrap_or_default(),
        avatar_url: row.try_get("avatar_url").unwrap_or_default(),
        extra: row.try_get("extra").unwrap_or_else(|_| json!({})),
        updated_at: row
            .try_get::<DateTime<Utc>, _>("updated_at")
            .unwrap_or_else(|_| Utc::now()),
    })
}

pub fn build_router(state: Arc<GitLabPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/components/{component_code}/execute",
            post(internal_execute_component),
        )
        .route(
            "/_internal/triggers/{trigger_key}/handle",
            post(internal_handle_trigger),
        )
        .route("/_internal/mcp/{tool_name}/call", post(internal_call_mcp))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route("/api/auth/gitlab/accounts", get(list_accounts))
        .route("/api/auth/gitlab/login_url", get(get_login_url))
        .route("/api/auth/gitlab/status", get(get_status))
        .route("/api/auth/gitlab/bind", post(bind_account))
        .route("/api/auth/gitlab/unbind", post(unbind_account))
        .route(
            "/api/gitlab/projects/{project_id}/test-token",
            post(test_token),
        )
        .route(
            "/api/gitlab/projects/{project_id}/status",
            get(project_status),
        )
        .route(
            "/api/gitlab/projects/{project_id}/repositories",
            get(list_project_repositories),
        )
        .route(
            "/api/gitlab/projects/{project_id}/repositories/{repository_id}/branches",
            get(list_repository_branches),
        )
        .route(
            "/api/gitlab/projects/{project_id}/repositories/{repository_id}/commits",
            get(list_repository_commits),
        )
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<GitLabPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "gitlab", "version": "1.5.2" }))
}

#[derive(Deserialize)]
struct ProjectQuery {
    project_id: Option<String>,
}

async fn list_accounts(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(pool) = &state.pool {
        let Some(user_id) = caller_user_id_opt(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "请先登录。" })),
            )
                .into_response();
        };
        let role = caller_role(&headers);
        let projects = list_accessible_projects(pool, user_id, &role).await;
        if projects.is_empty() {
            return Json(json!({ "items": [] })).into_response();
        }
        let identity_rows = sqlx::query(
            "SELECT scope, display_name, avatar_url, extra, updated_at
             FROM public.users_externaluseridentity
             WHERE user_id = $1 AND provider = $2",
        )
        .bind(user_id)
        .bind(PLUGIN_ID)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let mut identities_by_project: HashMap<i64, IdentityRow> = HashMap::new();
        for row in identity_rows {
            let scope: String = row.try_get("scope").unwrap_or_default();
            if let Some(project_id) = parse_project_id_from_scope(&scope) {
                identities_by_project.insert(
                    project_id,
                    IdentityRow {
                        display_name: row.try_get("display_name").unwrap_or_default(),
                        avatar_url: row.try_get("avatar_url").unwrap_or_default(),
                        extra: row.try_get("extra").unwrap_or_else(|_| json!({})),
                        updated_at: row
                            .try_get::<DateTime<Utc>, _>("updated_at")
                            .unwrap_or_else(|_| Utc::now()),
                    },
                );
            }
        }

        let mut items = Vec::new();
        for (project_id, project_name) in projects {
            let credentials = load_project_credentials(&state, project_id).await;
            let identity = identities_by_project.get(&project_id);
            if !credentials.configured && identity.is_none() {
                continue;
            }
            items.push(serialize_gitlab_binding(
                identity,
                Some((project_id, &project_name)),
                credentials.configured,
                &credentials.base_url,
            ));
        }
        return Json(json!({ "items": items })).into_response();
    }

    let user_id = caller_user_id(&headers);
    let items: Vec<GitLabBinding> = state
        .bindings
        .iter()
        .filter(|entry| entry.user_id == user_id)
        .map(|entry| entry.clone())
        .collect();
    Json(json!({ "items": items })).into_response()
}

async fn get_login_url(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Response {
    let raw_project_id = query.project_id.unwrap_or_default();
    if let Some(pool) = &state.pool {
        let Some(user_id) = caller_user_id_opt(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "请先登录。" })),
            )
                .into_response();
        };
        let Ok(project_id) = raw_project_id.trim().parse::<i64>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "请指定有效的项目 ID。" })),
            )
                .into_response();
        };
        let role = caller_role(&headers);
        if let Err(error) = load_accessible_project(pool, user_id, &role, project_id).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response();
        }
        let credentials = load_project_credentials(&state, project_id).await;
        let mut missing = Vec::new();
        if credentials.client_id.is_empty() {
            missing.push("Client ID");
        }
        if credentials.client_secret.is_empty() {
            missing.push("Client Secret");
        }
        if credentials.redirect_uri.is_empty() {
            missing.push("Redirect URI");
        }
        if !missing.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "detail": format!("当前项目的 GitLab OAuth 配置不完整，缺少：{}。", missing.join(", "))
                })),
            )
                .into_response();
        }
        let mut state_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut state_bytes);
        let state_token = URL_SAFE_NO_PAD.encode(state_bytes);
        state.oauth_states.insert(
            state_token.clone(),
            PendingOAuthState {
                user_id,
                project_id,
                expires_at: Utc::now() + Duration::seconds(STATE_TTL_SECONDS),
            },
        );
        let mut authorize_url = format!(
            "{}/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&state={}",
            credentials.base_url,
            form_encode_component(&credentials.client_id),
            form_encode_component(&credentials.redirect_uri),
            form_encode_component(&state_token)
        );
        if !credentials.scopes.is_empty() {
            authorize_url.push_str(&format!(
                "&scope={}",
                form_encode_component(&credentials.scopes)
            ));
        }
        return Json(json!({
            "authorize_url": authorize_url,
            "state": state_token,
            "project_id": project_id
        }))
        .into_response();
    }

    let state_token = Uuid::now_v7().simple().to_string();
    Json(json!({
        "authorize_url": format!("https://gitlab.com/oauth/authorize?response_type=code&state={state_token}"),
        "state": state_token,
        "project_id": raw_project_id
    }))
    .into_response()
}

async fn get_status(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Response {
    let raw_project_id = query.project_id.unwrap_or_default();
    if let Some(pool) = &state.pool {
        let Some(user_id) = caller_user_id_opt(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "请先登录。" })),
            )
                .into_response();
        };
        let Ok(project_id) = raw_project_id.trim().parse::<i64>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "请指定有效的项目 ID。" })),
            )
                .into_response();
        };
        let role = caller_role(&headers);
        let (project_id, project_name) =
            match load_accessible_project(pool, user_id, &role, project_id).await {
                Ok(pair) => pair,
                Err(error) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error })))
                        .into_response();
                }
            };
        let credentials = load_project_credentials(&state, project_id).await;
        let identity =
            load_user_identity(pool, user_id, &project_identity_scope(project_id)).await;
        return Json(serialize_gitlab_binding(
            identity.as_ref(),
            Some((project_id, &project_name)),
            credentials.configured,
            &credentials.base_url,
        ))
        .into_response();
    }

    let user_id = caller_user_id(&headers);
    match state.bindings.get(&(user_id, raw_project_id.clone())) {
        Some(binding) => Json(serde_json::to_value(binding.clone()).unwrap()).into_response(),
        None => Json(json!({
            "project_id": raw_project_id,
            "bound": false,
            "username": "",
            "base_url": DEFAULT_BASE_URL
        }))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct BindPayload {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    base_url: String,
}

fn compute_expires_at(token_data: &Value) -> String {
    let Some(expires_in) = token_data
        .get("expires_in")
        .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
    else {
        return String::new();
    };
    let issued_at = token_data
        .get("created_at")
        .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
        .and_then(|timestamp| Utc.timestamp_opt(timestamp, 0).single())
        .unwrap_or_else(Utc::now);
    (issued_at + Duration::seconds(expires_in)).to_rfc3339()
}

async fn bind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<BindPayload>,
) -> Response {
    if let Some(pool) = &state.pool {
        let Some(user_id) = caller_user_id_opt(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "请先登录。" })),
            )
                .into_response();
        };
        let code = payload.code.trim();
        let oauth_state = payload.state.trim();
        if code.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "缺少授权码 code。" })),
            )
                .into_response();
        }
        if oauth_state.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "缺少 OAuth state 参数。" })),
            )
                .into_response();
        }
        let Some((_, pending)) = state.oauth_states.remove(oauth_state) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "OAuth state 无效或已过期，请重新发起绑定。" })),
            )
                .into_response();
        };
        if pending.user_id != user_id || pending.expires_at < Utc::now() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "OAuth state 无效或已过期，请重新发起绑定。" })),
            )
                .into_response();
        }
        let role = caller_role(&headers);
        let (project_id, project_name) =
            match load_accessible_project(pool, user_id, &role, pending.project_id).await {
                Ok(pair) => pair,
                Err(error) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error })))
                        .into_response();
                }
            };
        let credentials = load_project_credentials(&state, project_id).await;
        if !credentials.configured {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "当前项目的 GitLab OAuth 配置不完整。" })),
            )
                .into_response();
        }
        let token_response = match state
            .http_client
            .post(format!("{}/oauth/token", credentials.base_url))
            .header("Accept", "application/json")
            .form(&[
                ("client_id", credentials.client_id.as_str()),
                ("client_secret", credentials.client_secret.as_str()),
                ("code", code),
                ("grant_type", "authorization_code"),
                ("redirect_uri", credentials.redirect_uri.as_str()),
            ])
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": format!("GitLab 令牌请求失败：{error}") })),
                )
                    .into_response();
            }
        };
        let status_code = token_response.status();
        let token_data: Value = token_response.json().await.unwrap_or_else(|_| json!({}));
        if status_code.as_u16() >= 400 || token_data.get("error").is_some() {
            let detail = token_data
                .get("error_description")
                .or_else(|| token_data.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("未知错误");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": format!("GitLab 令牌请求失败：{detail}") })),
            )
                .into_response();
        }
        let access_token = token_data
            .get("access_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if access_token.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "GitLab 令牌响应缺少 access_token。" })),
            )
                .into_response();
        }
        let user_response = match state
            .http_client
            .get(format!("{}/api/v4/user", credentials.base_url))
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": format!("获取 GitLab 用户信息失败：{error}") })),
                )
                    .into_response();
            }
        };
        let user_status = user_response.status();
        let user_info: Value = user_response.json().await.unwrap_or_else(|_| json!({}));
        if user_status.as_u16() >= 400 {
            let detail = user_info
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("获取用户信息失败");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": format!("获取 GitLab 用户信息失败：{detail}") })),
            )
                .into_response();
        }
        let gitlab_user_id = user_info
            .get("id")
            .map(|value| match value {
                Value::Number(number) => number.to_string(),
                Value::String(text) => text.trim().to_string(),
                _ => String::new(),
            })
            .unwrap_or_default();
        if gitlab_user_id.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "GitLab 用户信息响应缺少 id。" })),
            )
                .into_response();
        }
        let scope = project_identity_scope(project_id);
        let external_id = format!("{}#{gitlab_user_id}", credentials.base_url);
        let duplicate: Option<i64> = sqlx::query_scalar(
            "SELECT id::bigint FROM public.users_externaluseridentity
             WHERE provider = $1 AND scope = $2 AND external_id = $3 AND user_id <> $4
             LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .bind(&scope)
        .bind(&external_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if duplicate.is_some() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "该 GitLab 账号已绑定当前项目的其他用户。" })),
            )
                .into_response();
        }

        let gitlab_username = user_info
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let gitlab_name = user_info
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let gitlab_avatar_url: String = user_info
            .get("avatar_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .chars()
            .take(1024)
            .collect();
        let gitlab_web_url = user_info
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let display_name: String = if !gitlab_name.is_empty() {
            gitlab_name.chars().take(128).collect()
        } else {
            gitlab_username.chars().take(128).collect()
        };
        let refresh_token = token_data
            .get("refresh_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let existing_identity = load_user_identity(pool, user_id, &scope).await;
        let encrypted_access = encrypt_via_host(&state, access_token).await;
        let encrypted_refresh = if !refresh_token.is_empty() {
            encrypt_via_host(&state, refresh_token).await
        } else {
            existing_identity
                .as_ref()
                .and_then(|item| item.extra.get("refresh_token_encrypted"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let extra = json!({
            "base_url": credentials.base_url,
            "gitlab_user_id": gitlab_user_id,
            "gitlab_username": gitlab_username,
            "gitlab_name": gitlab_name,
            "gitlab_web_url": gitlab_web_url,
            "scope": token_data.get("scope").and_then(Value::as_str).unwrap_or(&credentials.scopes),
            "token_type": token_data.get("token_type").and_then(Value::as_str).unwrap_or("bearer"),
            "access_token_encrypted": encrypted_access,
            "refresh_token_encrypted": encrypted_refresh,
            "expires_at": compute_expires_at(&token_data),
            "last_refreshed_at": ""
        });
        let updated_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO public.users_externaluseridentity
             (user_id, provider, scope, external_id, union_id, display_name, avatar_url, extra, created_at, updated_at)
             VALUES ($1, $2, $3, $4, '', $5, $6, $7, NOW(), NOW())
             ON CONFLICT (user_id, provider, scope) DO UPDATE
             SET external_id = EXCLUDED.external_id,
                 display_name = EXCLUDED.display_name,
                 avatar_url = EXCLUDED.avatar_url,
                 extra = EXCLUDED.extra,
                 updated_at = NOW()
             RETURNING updated_at",
        )
        .bind(user_id)
        .bind(PLUGIN_ID)
        .bind(&scope)
        .bind(&external_id)
        .bind(&display_name)
        .bind(&gitlab_avatar_url)
        .bind(&extra)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|_| Utc::now());

        let saved_identity = IdentityRow {
            display_name,
            avatar_url: gitlab_avatar_url,
            extra,
            updated_at,
        };
        return Json(serialize_gitlab_binding(
            Some(&saved_identity),
            Some((project_id, &project_name)),
            credentials.configured,
            &credentials.base_url,
        ))
        .into_response();
    }

    let user_id = caller_user_id(&headers);
    let binding = GitLabBinding {
        project_id: payload.project_id.clone(),
        user_id: user_id.clone(),
        base_url: if payload.base_url.is_empty() {
            DEFAULT_BASE_URL.to_string()
        } else {
            payload.base_url
        },
        username: if payload.username.is_empty() {
            "gitlab-user".to_string()
        } else {
            payload.username
        },
        display_name: "GitLab Account".to_string(),
        avatar_url: String::new(),
        bound: true,
        updated_at: Utc::now(),
    };
    state
        .bindings
        .insert((user_id, payload.project_id), binding.clone());
    Json(serde_json::to_value(binding).unwrap()).into_response()
}

#[derive(Deserialize)]
struct UnbindPayload {
    #[serde(default)]
    project_id: Value,
}

fn parse_project_id_value(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

async fn unbind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
    Json(payload): Json<UnbindPayload>,
) -> Response {
    if let Some(pool) = &state.pool {
        let Some(user_id) = caller_user_id_opt(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "detail": "请先登录。" })),
            )
                .into_response();
        };
        let project_id = parse_project_id_value(&payload.project_id).or_else(|| {
            query
                .project_id
                .as_deref()
                .and_then(|text| text.trim().parse::<i64>().ok())
        });
        let Some(project_id) = project_id else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "请指定有效的项目 ID。" })),
            )
                .into_response();
        };
        let role = caller_role(&headers);
        if let Err(error) = load_accessible_project(pool, user_id, &role, project_id).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response();
        }
        let scope = project_identity_scope(project_id);
        let Some(identity) = load_user_identity(pool, user_id, &scope).await else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "当前项目未绑定 GitLab 账号。" })),
            )
                .into_response();
        };
        let credentials = load_project_credentials(&state, project_id).await;
        if credentials.configured {
            let base_url = identity
                .extra
                .get("base_url")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or(&credentials.base_url);
            for key in ["access_token_encrypted", "refresh_token_encrypted"] {
                if let Some(encrypted) = identity.extra.get(key).and_then(Value::as_str) {
                    let plain = decrypt_via_host(&state, encrypted).await;
                    if !plain.is_empty() {
                        let _ = state
                            .http_client
                            .post(format!("{base_url}/oauth/revoke"))
                            .form(&[
                                ("client_id", credentials.client_id.as_str()),
                                ("client_secret", credentials.client_secret.as_str()),
                                ("token", plain.as_str()),
                            ])
                            .send()
                            .await;
                    }
                }
            }
        }
        let _ = sqlx::query(
            "DELETE FROM public.users_externaluseridentity
             WHERE user_id = $1 AND provider = $2 AND scope = $3",
        )
        .bind(user_id)
        .bind(PLUGIN_ID)
        .bind(&scope)
        .execute(pool)
        .await;
        return Json(json!({
            "message": "GitLab 账号已解绑",
            "project_id": project_id
        }))
        .into_response();
    }

    let user_id = caller_user_id(&headers);
    let project_key = payload
        .project_id
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| payload.project_id.to_string());
    state.bindings.remove(&(user_id, project_key.clone()));
    Json(json!({
        "message": "GitLab 账号已解绑",
        "project_id": project_key
    }))
    .into_response()
}

#[derive(Deserialize)]
struct TestTokenPayload {
    base_url: Option<String>,
    access_token: Option<String>,
}

async fn test_token(
    State(state): State<Arc<GitLabPluginState>>,
    Path(project_id): Path<String>,
    Json(payload): Json<TestTokenPayload>,
) -> Response {
    let saved = match project_id.trim().parse::<i64>() {
        Ok(parsed_id) => load_project_credentials(&state, parsed_id).await,
        Err(_) => build_credentials_from_maps(&json!({}), &json!({})),
    };
    let raw_base = payload
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&saved.base_url);
    let base_url = normalize_gitlab_base_url(Some(raw_base));
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "GitLab Base URL 必须以 http:// 或 https:// 开头" })),
        )
            .into_response();
    }
    let incoming_token = payload.access_token.as_deref().unwrap_or("").trim();
    let token = if !incoming_token.is_empty() && !incoming_token.ends_with("***") {
        incoming_token.to_string()
    } else {
        saved.access_token
    };
    if token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "请先填写 Access Token 或先保存项目 Access Token" })),
        )
            .into_response();
    }

    let projects_url = format!(
        "{base_url}/api/v4/projects?membership=true&simple=true&archived=false&per_page=1"
    );
    match state
        .http_client
        .get(&projects_url)
        .header("PRIVATE-TOKEN", &token)
        .send()
        .await
    {
        Ok(response) if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN => {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "detail": "GitLab Access Token 认证失败或缺少 read_api 权限" })),
            )
                .into_response()
        }
        Ok(response) if response.status().is_success() => {
            let header_total = response
                .headers()
                .get("x-total")
                .and_then(|value| value.to_str().ok())
                .and_then(|text| text.parse::<u64>().ok());
            let list_items: Value = response.json().await.unwrap_or_else(|_| json!([]));
            let repository_count = header_total.unwrap_or_else(|| {
                list_items.as_array().map(|items| items.len() as u64).unwrap_or(0)
            });
            let mut username = String::new();
            if let Ok(user_response) = state
                .http_client
                .get(format!("{base_url}/api/v4/user"))
                .header("PRIVATE-TOKEN", &token)
                .send()
                .await
            {
                if user_response.status().is_success() {
                    if let Ok(user_json) = user_response.json::<Value>().await {
                        username = user_json
                            .get("username")
                            .or_else(|| user_json.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                    }
                }
            }
            Json(json!({
                "ok": true,
                "base_url": base_url,
                "repository_count": repository_count,
                "username": username
            }))
            .into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "detail": format!("测试 GitLab Access Token 失败（HTTP {}）", response.status().as_u16())
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "detail": format!("连接 GitLab 服务器失败：{error}") })),
        )
            .into_response(),
    }
}

async fn project_status(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
) -> Response {
    let credentials = load_project_credentials(&state, project_id).await;
    let bound = if let (Some(pool), Some(user_id)) = (&state.pool, caller_user_id_opt(&headers)) {
        load_user_identity(pool, user_id, &project_identity_scope(project_id))
            .await
            .is_some()
    } else {
        false
    };
    Json(json!({
        "project_id": project_id,
        "configured": credentials.configured,
        "has_access_token": credentials.has_access_token,
        "base_url": credentials.base_url,
        "bound": bound
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RepositoryListQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    page: Option<u32>,
    #[serde(default)]
    per_page: Option<u32>,
}

async fn fetch_gitlab_repositories(
    state: &GitLabPluginState,
    base_url: &str,
    access_token: &str,
    search: &str,
    page: u32,
    per_page: u32,
) -> Result<Vec<Value>, (StatusCode, String)> {
    if access_token.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut query_params = vec![
        ("membership", "true".to_string()),
        ("simple", "true".to_string()),
        ("archived", "false".to_string()),
        ("order_by", "last_activity_at".to_string()),
        ("sort", "desc".to_string()),
        ("page", page.max(1).to_string()),
        ("per_page", per_page.clamp(1, 100).to_string()),
    ];
    if !search.trim().is_empty() {
        query_params.push(("search", search.trim().to_string()));
    }
    let response = state
        .http_client
        .get(format!("{base_url}/api/v4/projects"))
        .header("PRIVATE-TOKEN", access_token)
        .query(&query_params)
        .send()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("连接 GitLab 服务器失败：{error}")))?;
    if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN {
        return Err((
            StatusCode::BAD_REQUEST,
            "GitLab Access Token 认证失败或缺少 read_api 权限".to_string(),
        ));
    }
    if !response.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("获取 GitLab 仓库列表失败（HTTP {}）", response.status().as_u16()),
        ));
    }
    let raw_items: Value = response
        .json()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "GitLab 仓库列表响应格式异常".to_string()))?;
    let Some(array) = raw_items.as_array() else {
        return Err((StatusCode::BAD_GATEWAY, "GitLab 仓库列表响应格式异常".to_string()));
    };
    let mut repositories = Vec::new();
    for item in array {
        let repo_url = item
            .get("http_url_to_repo")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if repo_url.is_empty() {
            continue;
        }
        let name = item.get("name").and_then(Value::as_str).unwrap_or("").trim();
        let full_path = item
            .get("path_with_namespace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(if !name.is_empty() { name } else { repo_url });
        let display_name = if !name.is_empty() {
            name
        } else {
            full_path.rsplit('/').next().unwrap_or(full_path)
        };
        repositories.push(json!({
            "id": item.get("id").cloned().unwrap_or(Value::Null),
            "name": display_name,
            "full_path": full_path,
            "repo_url": repo_url,
            "web_url": item.get("web_url").and_then(Value::as_str).unwrap_or("").trim(),
            "default_branch": item.get("default_branch").and_then(Value::as_str).unwrap_or("").trim(),
            "provider": PLUGIN_ID
        }));
    }
    Ok(repositories)
}

async fn list_project_repositories(
    State(state): State<Arc<GitLabPluginState>>,
    Path(project_id): Path<i64>,
    Query(query): Query<RepositoryListQuery>,
) -> Response {
    let credentials = load_project_credentials(&state, project_id).await;
    match fetch_gitlab_repositories(
        &state,
        &credentials.base_url,
        &credentials.access_token,
        query.search.as_deref().unwrap_or(""),
        query.page.unwrap_or(1),
        query.per_page.unwrap_or(50),
    )
    .await
    {
        Ok(repositories) => Json(json!({
            "project_id": project_id,
            "base_url": credentials.base_url,
            "configured": credentials.has_access_token,
            "items": repositories,
            "repositories": repositories
        }))
        .into_response(),
        Err((status, detail)) => (status, Json(json!({ "detail": detail }))).into_response(),
    }
}

#[derive(Deserialize)]
struct BranchesQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    per_page: Option<u32>,
}

async fn list_repository_branches(
    State(state): State<Arc<GitLabPluginState>>,
    Path((project_id, repository_id)): Path<(i64, String)>,
    Query(query): Query<BranchesQuery>,
) -> Response {
    let credentials = load_project_credentials(&state, project_id).await;
    if credentials.access_token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。" })),
        )
            .into_response();
    }
    let encoded_repo = encode_project_path(&repository_id);
    let mut query_params = vec![("per_page", query.per_page.unwrap_or(100).clamp(1, 100).to_string())];
    if let Some(search) = query.search.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        query_params.push(("search", search.to_string()));
    }
    match state
        .http_client
        .get(format!(
            "{}/api/v4/projects/{encoded_repo}/repository/branches",
            credentials.base_url
        ))
        .header("PRIVATE-TOKEN", &credentials.access_token)
        .query(&query_params)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let items: Value = response.json().await.unwrap_or_else(|_| json!([]));
            let branches: Vec<String> = items
                .as_array()
                .map(|array| {
                    array
                        .iter()
                        .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Json(json!({ "items": items, "branches": branches })).into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("获取 GitLab 分支失败（HTTP {}）。", response.status().as_u16()) })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("连接 GitLab 获取分支失败：{error}") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CommitsQuery {
    #[serde(default)]
    ref_name: Option<String>,
    #[serde(default)]
    per_page: Option<u32>,
}

async fn list_repository_commits(
    State(state): State<Arc<GitLabPluginState>>,
    Path((project_id, repository_id)): Path<(i64, String)>,
    Query(query): Query<CommitsQuery>,
) -> Response {
    let credentials = load_project_credentials(&state, project_id).await;
    if credentials.access_token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。" })),
        )
            .into_response();
    }
    let encoded_repo = encode_project_path(&repository_id);
    let mut query_params = vec![("per_page", query.per_page.unwrap_or(20).clamp(1, 100).to_string())];
    if let Some(ref_name) = query.ref_name.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        query_params.push(("ref_name", ref_name.to_string()));
    }
    match state
        .http_client
        .get(format!(
            "{}/api/v4/projects/{encoded_repo}/repository/commits",
            credentials.base_url
        ))
        .header("PRIVATE-TOKEN", &credentials.access_token)
        .query(&query_params)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let items: Value = response.json().await.unwrap_or_else(|_| json!([]));
            Json(json!({ "items": items, "commits": items })).into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("获取 GitLab 提交记录失败（HTTP {}）。", response.status().as_u16()) })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("连接 GitLab 获取提交记录失败：{error}") })),
        )
            .into_response(),
    }
}

async fn resolve_gitlab_credentials(
    state: &GitLabPluginState,
    payload: &Value,
) -> (String, String) {
    let mut base_url = payload
        .get("base_url")
        .or_else(|| payload.get("gitlab_url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let mut token = payload
        .get("token")
        .or_else(|| payload.get("access_token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if base_url.is_empty() || token.is_empty() {
        let project_id = payload
            .get("project_id")
            .or_else(|| payload.get("project"))
            .and_then(parse_project_id_value);
        let loaded = match project_id {
            Some(parsed_id) => load_project_credentials(state, parsed_id).await,
            None => load_global_credentials(state).await,
        };
        if base_url.is_empty() {
            base_url = loaded.base_url;
        }
        if token.is_empty() {
            token = loaded.access_token;
        }
    }
    if base_url.is_empty() {
        base_url = DEFAULT_BASE_URL.to_string();
    }
    (base_url, token)
}

fn resolve_repository_identifier(payload: &Value) -> String {
    if let Some(repository_id) = payload.get("repository_id") {
        if let Some(number) = repository_id.as_i64() {
            return number.to_string();
        }
        if let Some(text) = repository_id.as_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return encode_project_path(trimmed);
            }
        }
    }
    if let Some(path) = payload
        .get("project_path")
        .or_else(|| payload.get("repo_path"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return encode_project_path(path);
    }
    if let Some(repo_url) = payload
        .get("repo_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return encode_project_path(&extract_repo_path_from_url(repo_url));
    }
    String::new()
}

async fn internal_handle_trigger(
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let headers: BTreeMap<String, String> = serde_json::from_value(
        body.get("headers").cloned().unwrap_or_else(|| json!({})),
    )
    .unwrap_or_default();
    let payload = body.get("body").cloned().unwrap_or_else(|| json!({}));
    let config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    match evaluate_trigger(&trigger_key, &headers, &payload, &config) {
        Ok(result) => Json(result).into_response(),
        Err(error) => (StatusCode::UNAUTHORIZED, Json(json!({ "error": error }))).into_response(),
    }
}

async fn internal_execute_component(
    State(state): State<Arc<GitLabPluginState>>,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let (base_url, token) = resolve_gitlab_credentials(&state, &inputs).await;
    let project = resolve_repository_identifier(&inputs);
    let (url, request_body) = match component_code.as_str() {
        "gitlab_create_tag" => (
            format!("{base_url}/api/v4/projects/{project}/repository/tags"),
            json!({
                "tag_name": inputs.get("tag_name").and_then(Value::as_str).unwrap_or(""),
                "ref": inputs.get("ref_name").and_then(Value::as_str).unwrap_or("main")
            }),
        ),
        "gitlab_create_merge_request" => (
            format!("{base_url}/api/v4/projects/{project}/merge_requests"),
            json!({
                "source_branch": inputs.get("source_branch").and_then(Value::as_str).unwrap_or(""),
                "target_branch": inputs.get("target_branch").and_then(Value::as_str).unwrap_or("main"),
                "title": inputs.get("title").and_then(Value::as_str).unwrap_or("")
            }),
        ),
        "gitlab_trigger_pipeline" => (
            format!("{base_url}/api/v4/projects/{project}/pipeline"),
            json!({
                "ref": inputs.get("ref_name").and_then(Value::as_str).unwrap_or("main")
            }),
        ),
        other => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("未知 GitLab 组件：{other}") })),
            )
                .into_response();
        }
    };

    match state
        .http_client
        .post(&url)
        .header("PRIVATE-TOKEN", &token)
        .json(&request_body)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
            Json(parsed).into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("GitLab API 返回异常状态：{}", response.status()) })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("请求 GitLab API 失败：{error}") })),
        )
            .into_response(),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<GitLabPluginState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let (base_url, token) = resolve_gitlab_credentials(&state, &arguments).await;
    let project = resolve_repository_identifier(&arguments);
    let url = match tool_name.as_str() {
        "gitlab_list_branches" => {
            format!("{base_url}/api/v4/projects/{project}/repository/branches")
        }
        "gitlab_get_commit" => {
            let sha = arguments
                .get("commit_sha")
                .and_then(Value::as_str)
                .unwrap_or("HEAD");
            format!("{base_url}/api/v4/projects/{project}/repository/commits/{sha}")
        }
        "gitlab_list_merge_requests" => {
            format!("{base_url}/api/v4/projects/{project}/merge_requests")
        }
        other => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("未知 GitLab MCP 工具：{other}") })),
            )
                .into_response();
        }
    };
    match state
        .http_client
        .get(&url)
        .header("PRIVATE-TOKEN", &token)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let parsed: Value = response.json().await.unwrap_or_else(|_| json!([]));
            Json(parsed).into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("GitLab API 错误：{}", response.status()) })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("连接 GitLab 失败：{error}") })),
        )
            .into_response(),
    }
}

async fn internal_call_service(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("gitlab.repositories", "list_projects" | "list_repositories") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let search = payload.get("search").and_then(Value::as_str).unwrap_or("");
            let page = payload.get("page").and_then(Value::as_u64).unwrap_or(1) as u32;
            let per_page = payload.get("per_page").and_then(Value::as_u64).unwrap_or(50) as u32;
            match fetch_gitlab_repositories(&state, &base_url, &token, search, page, per_page).await
            {
                Ok(items) => {
                    Json(json!({ "items": items, "repositories": items })).into_response()
                }
                Err(_) => Json(json!({ "items": [], "repositories": [] })).into_response(),
            }
        }
        ("gitlab.repositories", "list_branches") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let encoded = resolve_repository_identifier(&payload);
            if encoded.is_empty() || token.is_empty() {
                return Json(json!({ "items": [], "branches": [] })).into_response();
            }
            let url = format!("{base_url}/api/v4/projects/{encoded}/repository/branches?per_page=100");
            match state
                .http_client
                .get(&url)
                .header("PRIVATE-TOKEN", &token)
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let items: Value = response.json().await.unwrap_or_else(|_| json!([]));
                    let branches: Vec<String> = items
                        .as_array()
                        .map(|array| {
                            array
                                .iter()
                                .filter_map(|item| {
                                    item.get("name").and_then(Value::as_str).map(str::to_string)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Json(json!({ "items": items, "branches": branches })).into_response()
                }
                _ => Json(json!({ "items": [], "branches": [] })).into_response(),
            }
        }
        ("gitlab.repositories", "list_tree") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let encoded = resolve_repository_identifier(&payload);
            let mut query_params = vec![
                (
                    "recursive",
                    if payload.get("recursive").and_then(Value::as_bool).unwrap_or(true) {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    },
                ),
                ("per_page", "100".to_string()),
            ];
            if let Some(ref_name) = payload.get("ref").and_then(Value::as_str).filter(|value| !value.is_empty()) {
                query_params.push(("ref", ref_name.to_string()));
            }
            if let Some(path) = payload.get("path").and_then(Value::as_str).filter(|value| !value.is_empty()) {
                query_params.push(("path", path.to_string()));
            }
            match state
                .http_client
                .get(format!("{base_url}/api/v4/projects/{encoded}/repository/tree"))
                .header("PRIVATE-TOKEN", &token)
                .query(&query_params)
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let items: Value = response.json().await.unwrap_or_else(|_| json!([]));
                    Json(json!({ "items": items })).into_response()
                }
                _ => Json(json!({ "items": [] })).into_response(),
            }
        }
        ("gitlab.repositories", "get_file_content") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let encoded = resolve_repository_identifier(&payload);
            let file_path = payload
                .get("file_path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches('/');
            let encoded_path = percent_encode_path_segment(file_path);
            let target_ref = payload
                .get("ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("main");
            match state
                .http_client
                .get(format!(
                    "{base_url}/api/v4/projects/{encoded}/repository/files/{encoded_path}"
                ))
                .header("PRIVATE-TOKEN", &token)
                .query(&[("ref", target_ref)])
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
                    let raw_content = parsed.get("content").and_then(Value::as_str).unwrap_or("");
                    let encoding = parsed.get("encoding").and_then(Value::as_str).unwrap_or("base64");
                    let content = if encoding == "base64" {
                        BASE64_STANDARD
                            .decode(raw_content.as_bytes())
                            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                            .unwrap_or_else(|_| raw_content.to_string())
                    } else {
                        raw_content.to_string()
                    };
                    Json(json!({
                        "file_name": parsed.get("file_name").and_then(Value::as_str).unwrap_or(""),
                        "file_path": parsed.get("file_path").and_then(Value::as_str).unwrap_or(file_path),
                        "ref": target_ref,
                        "last_commit_id": parsed.get("last_commit_id").and_then(Value::as_str).unwrap_or(""),
                        "content": content
                    }))
                    .into_response()
                }
                Ok(response) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("读取 GitLab 文件失败（HTTP {}）。", response.status().as_u16()) })),
                )
                    .into_response(),
                Err(error) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("连接 GitLab 读取文件失败：{error}") })),
                )
                    .into_response(),
            }
        }
        ("gitlab.repositories", "compare_commits") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let encoded = resolve_repository_identifier(&payload);
            let from_ref = payload.get("from").and_then(Value::as_str).unwrap_or("");
            let to_ref = payload.get("to").and_then(Value::as_str).unwrap_or("");
            let url = format!(
                "{base_url}/api/v4/projects/{encoded}/repository/compare?from={}&to={}",
                form_encode_component(from_ref),
                form_encode_component(to_ref)
            );
            match state
                .http_client
                .get(&url)
                .header("PRIVATE-TOKEN", &token)
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
                    Json(parsed).into_response()
                }
                _ => Json(json!({ "commits": [], "diffs": [] })).into_response(),
            }
        }
        ("gitlab.repositories", "create_merge_request") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let encoded = resolve_repository_identifier(&payload);
            let url = format!("{base_url}/api/v4/projects/{encoded}/merge_requests");
            let request_body = json!({
                "source_branch": payload.get("source_branch").and_then(Value::as_str).unwrap_or(""),
                "target_branch": payload.get("target_branch").and_then(Value::as_str).unwrap_or("main"),
                "title": payload.get("title").and_then(Value::as_str).unwrap_or("自动创建合并请求"),
                "description": payload.get("description").and_then(Value::as_str).unwrap_or("")
            });
            match state
                .http_client
                .post(&url)
                .header("PRIVATE-TOKEN", &token)
                .json(&request_body)
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
                    Json(parsed).into_response()
                }
                Ok(response) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("GitLab 创建 MR 失败：{}", response.status()) })),
                )
                    .into_response(),
                Err(error) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("请求 GitLab 失败：{error}") })),
                )
                    .into_response(),
            }
        }
        ("gitlab.oauth", "list_accounts") => list_accounts(State(state), headers).await,
        ("gitlab.oauth", "get_access_token") => {
            let Some(pool) = &state.pool else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "用户尚未绑定当前项目的 GitLab 账号。" })),
                )
                    .into_response();
            };
            let user_id = payload
                .get("user_id")
                .and_then(parse_project_id_value)
                .or_else(|| caller_user_id_opt(&headers));
            let project_id = payload.get("project_id").and_then(parse_project_id_value);
            let (Some(user_id), Some(project_id)) = (user_id, project_id) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "缺少 user_id 或 project_id 参数。" })),
                )
                    .into_response();
            };
            let Some(identity) =
                load_user_identity(pool, user_id, &project_identity_scope(project_id)).await
            else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "用户尚未绑定当前项目的 GitLab 账号。" })),
                )
                    .into_response();
            };
            let encrypted_access = identity
                .extra
                .get("access_token_encrypted")
                .and_then(Value::as_str)
                .unwrap_or("");
            let access_token = decrypt_via_host(&state, encrypted_access).await;
            Json(json!({
                "base_url": identity.extra.get("base_url").and_then(Value::as_str).unwrap_or(""),
                "access_token": access_token,
                "scope": identity.extra.get("scope").and_then(Value::as_str).unwrap_or(""),
                "token_type": identity.extra.get("token_type").and_then(Value::as_str).unwrap_or("bearer"),
                "expires_at": identity.extra.get("expires_at").cloned().unwrap_or(Value::Null),
                "gitlab_user_id": identity.extra.get("gitlab_user_id").and_then(Value::as_str).unwrap_or(""),
                "gitlab_username": identity.extra.get("gitlab_username").and_then(Value::as_str).unwrap_or("")
            }))
            .into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知 GitLab 跨插件服务调用：{service_name}.{method}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn evaluates_push_event_and_verifies_webhook_secret() {
        assert!(verify_gitlab_secret("secret-token-123", "secret-token-123").is_ok());
        assert!(verify_gitlab_secret("secret-token-123", "wrong").is_err());

        let event = PushEvent {
            project_path: "org/app".to_string(),
            branch_ref: "refs/heads/release/1.2".to_string(),
            commit_sha: "abc1234".to_string(),
            author_name: "tester".to_string(),
            changed_paths: vec!["backend/main.rs".to_string()],
        };
        let filter = PushFilter {
            branch_patterns: vec!["release/*".to_string()],
            path_prefixes: vec!["backend/".to_string()],
        };
        assert!(evaluate_push_event(&event, &filter).unwrap());
    }

    #[tokio::test]
    async fn resolves_host_decrypted_token_and_lists_repositories() {
        let mock_gitlab = Router::new().route(
            "/api/v4/projects",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get("private-token").unwrap().to_str().unwrap(),
                    "glpat-decrypted-secret"
                );
                Json(json!([
                    {
                        "id": 71,
                        "name": "gem-web",
                        "path_with_namespace": "gem-tools/gem-web",
                        "http_url_to_repo": "http://git.gem.io/gem-tools/gem-web.git",
                        "web_url": "http://git.gem.io/gem-tools/gem-web",
                        "default_branch": "develop"
                    }
                ]))
            }),
        );
        let gitlab_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gitlab_addr = gitlab_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(gitlab_listener, mock_gitlab).await;
        });

        let gitlab_base_url = format!("http://{gitlab_addr}");
        let mock_host = Router::new().route(
            "/_internal/host/projects/1/plugins/gitlab/config",
            get(move || {
                let base_url = gitlab_base_url.clone();
                async move {
                    Json(json!({
                        "config": {
                            "base_url": base_url,
                            "client_id": "cid-1",
                            "redirect_uri": "http://wf.devops.gem.io/gitlab-callback"
                        },
                        "secrets": {
                            "access_token": "glpat-decrypted-secret",
                            "client_secret": "csec-1"
                        }
                    }))
                }
            }),
        );
        let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_addr = host_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(host_listener, mock_host).await;
        });

        let state = Arc::new(GitLabPluginState::with_pg(
            None,
            format!("http://{host_addr}"),
            None,
        ));
        let service = build_service(state);

        let response = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/gitlab/projects/1/repositories/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["repositories"][0]["full_path"], json!("gem-tools/gem-web"));
    }
}
