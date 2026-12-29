pub mod config;
pub mod crypto;
pub mod triggers;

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
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use url::Url;

pub use crate::config::{
    DEFAULT_BASE_URL, DEFAULT_GITLAB_SCOPES, GitLabProjectCredentials, PLUGIN_ID,
    build_credentials_from_maps, default_gitlab_project_config, is_gitlab_credentials_complete,
    is_same_gitlab_host, load_global_credentials, load_project_credentials,
    normalize_gitlab_base_url, normalize_gitlab_project_config, serialize_config_with_secrets,
    validate_and_split_config,
};
pub use crate::crypto::{
    SignedOAuthState, constant_time_equal, create_signed_oauth_state, decrypt_host_secret,
    decrypt_oauth_token, encrypt_host_secret, encrypt_oauth_token, fernet_decrypt_with_key,
    fernet_encrypt_with_key, mask_secret, parse_fernet_key, verify_signed_oauth_state,
};
pub use crate::triggers::{
    MR_ACTIONS, PIPELINE_STATUSES, PushEvent, PushFilter, RELEASE_ACTIONS, TriggerFailure,
    ZERO_COMMIT_SHA, cleanup_gitlab_project_hook, evaluate_push_event, evaluate_trigger,
    evaluate_trigger_checked, extract_branch_name, get_gitlab_trigger_readiness,
    matches_glob_pattern, matches_path_glob, normalize_trigger_key, sync_gitlab_project_hook,
    trigger_event_flags, validate_trigger_config, verify_gitlab_secret,
};

const PROJECT_SCOPE_PREFIX: &str = "project:";
const STATE_TTL_SECONDS: i64 = 600;
const REFRESH_THRESHOLD_MINUTES: i64 = 5;
const UNCONFIGURED_OAUTH_MESSAGE: &str =
    "当前项目尚未配置 GitLab OAuth，请联系项目管理员在插件配置中完成设置。";
const UNBOUND_ACCOUNT_MESSAGE: &str =
    "当前工作流需要当前项目的 GitLab 授权，请先在个人设置绑定该项目对应的 GitLab 账号。";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProjectRole {
    Reporter = 1,
    Developer = 2,
    Maintainer = 3,
    Owner = 4,
}

impl ProjectRole {
    pub fn parse(raw_role: &str) -> Self {
        match raw_role.trim().to_ascii_uppercase().as_str() {
            "OWNER" | "SUPER_ADMIN" | "SUPERADMIN" => Self::Owner,
            "MAINTAINER" | "ADMIN" => Self::Maintainer,
            "DEVELOPER" => Self::Developer,
            _ => Self::Reporter,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reporter => "REPORTER",
            Self::Developer => "DEVELOPER",
            Self::Maintainer => "MAINTAINER",
            Self::Owner => "OWNER",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    pub user_id: i64,
    pub username: String,
    pub role: String,
}

impl CallerContext {
    pub fn is_platform_owner(&self) -> bool {
        matches!(self.role.as_str(), "OWNER" | "SUPER_ADMIN" | "SUPERADMIN")
    }
}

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

#[derive(Debug, Clone)]
pub struct IdentityRow {
    pub id: Option<i64>,
    pub scope: String,
    pub display_name: String,
    pub avatar_url: String,
    pub extra: Value,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ResolvedGitLabToken {
    base_url: String,
    access_token: String,
    scope: String,
    token_type: String,
    expires_at: String,
    gitlab_user_id: String,
    gitlab_username: String,
    gitlab_email: String,
}

pub struct GitLabPluginState {
    pub pool: Option<PgPool>,
    pub host_url: String,
    pub data_dir: Option<PathBuf>,
    pub bindings: DashMap<(String, String), GitLabBinding>,
    pub identities: DashMap<(i64, i64), IdentityRow>,
    pub consumed_oauth_nonces: DashMap<String, i64>,
    pub oauth_encryption_key: Option<String>,
    pub oauth_state_secret: String,
    pub http_client: reqwest::Client,
}

impl Default for GitLabPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

fn resolve_default_state_secret(configured_key: Option<&str>) -> String {
    if let Some(key) = configured_key.map(str::trim).filter(|value| !value.is_empty()) {
        return key.to_string();
    }
    if let Ok(secret) = std::env::var("JWT_SECRET") {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(token) = std::env::var("PLUGIN_INTERNAL_TOKEN") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "tasknexus-gitlab-oauth-state-default".to_string()
}

impl GitLabPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let host_url = std::env::var("TASKNEXUS_HOST_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
        Self::with_pg(None, host_url, data_dir)
    }

    pub fn with_pg(pool: Option<PgPool>, host_url: String, data_dir: Option<PathBuf>) -> Self {
        let oauth_encryption_key = std::env::var("GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let oauth_state_secret = resolve_default_state_secret(oauth_encryption_key.as_deref());
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            data_dir,
            bindings: DashMap::new(),
            identities: DashMap::new(),
            consumed_oauth_nonces: DashMap::new(),
            oauth_encryption_key,
            oauth_state_secret,
            http_client: reqwest::Client::builder()
                .timeout(StdDuration::from_secs(15))
                .build()
                .unwrap_or_default(),
        }
    }

    pub fn with_oauth_encryption_key(mut self, configured_key: Option<String>) -> Self {
        let normalized = configured_key
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(ref key) = normalized {
            self.oauth_state_secret = key.clone();
        }
        self.oauth_encryption_key = normalized;
        self
    }

    pub fn with_oauth_state_secret(mut self, secret: String) -> Self {
        self.oauth_state_secret = secret;
        self
    }
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

pub fn percent_decode_header_value(raw_value: &str) -> String {
    let bytes = raw_value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (
                hex_digit_value(bytes[index + 1]),
                hex_digit_value(bytes[index + 2]),
            )
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|error| {
        String::from_utf8_lossy(error.as_bytes()).to_string()
    })
}

fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn form_encode_component(input: &str) -> String {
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

pub fn percent_encode_path_segment(input: &str) -> String {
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

pub fn encode_project_path(project_path: &str) -> String {
    percent_encode_path_segment(project_path.trim().trim_matches('/'))
}

fn extract_repository_path_from_url(repository_url: &str) -> String {
    let trimmed = repository_url.trim();
    if (trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ssh://"))
        && let Ok(parsed) = Url::parse(trimmed)
    {
        let cleaned = parsed.path().trim_matches('/');
        return cleaned.strip_suffix(".git").unwrap_or(cleaned).to_string();
    }
    if let Some((_, path)) = trimmed.split_once(':') {
        let cleaned = path.trim_matches('/');
        return cleaned.strip_suffix(".git").unwrap_or(cleaned).to_string();
    }
    let cleaned = trimmed.trim_matches('/');
    cleaned.strip_suffix(".git").unwrap_or(cleaned).to_string()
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

fn parse_project_id_value(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn caller_user_id_optional(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|identifier| *identifier > 0)
}

pub fn require_authenticated_caller(headers: &HeaderMap) -> Result<CallerContext, (StatusCode, String)> {
    let user_id = caller_user_id_optional(headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "请先登录。".to_string()))?;
    let raw_username = headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    let username = percent_decode_header_value(raw_username);
    let raw_role = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    let role = percent_decode_header_value(raw_role)
        .trim()
        .to_ascii_uppercase();
    Ok(CallerContext {
        user_id,
        username,
        role,
    })
}

async fn is_owner_user(pool: &PgPool, user_id: i64, role_header: &str) -> Result<bool, String> {
    if matches!(role_header, "OWNER" | "SUPER_ADMIN" | "SUPERADMIN") {
        return Ok(true);
    }
    let result: Option<bool> = sqlx::query_scalar(
        "SELECT (platform_role = 'OWNER' OR is_superuser) FROM public.users_user WHERE id = $1 LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| format!("校验平台角色失败：{error}"))?;
    Ok(result.unwrap_or(false))
}

async fn require_project_access(
    state: &GitLabPluginState,
    caller: &CallerContext,
    project_id: i64,
    minimum_role: ProjectRole,
) -> Result<(i64, String), (StatusCode, String)> {
    if project_id <= 0 {
        return Err((StatusCode::BAD_REQUEST, "请指定有效的项目 ID。".to_string()));
    }
    if let Some(pool) = &state.pool {
        let project_name: Option<String> = sqlx::query_scalar(
            "SELECT name FROM public.projects_project WHERE id = $1 LIMIT 1",
        )
        .bind(project_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询目标项目失败：{error}"),
            )
        })?;
        let Some(name) = project_name else {
            return Err((StatusCode::NOT_FOUND, "目标项目不存在。".to_string()));
        };
        if is_owner_user(pool, caller.user_id, &caller.role)
            .await
            .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
        {
            return Ok((project_id, name));
        }
        let member_role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM public.projects_projectmember WHERE project_id = $1 AND user_id = $2 LIMIT 1",
        )
        .bind(project_id)
        .bind(caller.user_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("校验项目成员权限失败：{error}"),
            )
        })?;
        let Some(raw_role) = member_role else {
            return Err((StatusCode::FORBIDDEN, "你无权访问该项目。".to_string()));
        };
        let parsed_role = ProjectRole::parse(&raw_role);
        if parsed_role < minimum_role {
            return Err((
                StatusCode::FORBIDDEN,
                format!("权限不足，需要至少 {} 角色。", minimum_role.as_str()),
            ));
        }
        return Ok((project_id, name));
    }

    let caller_project_role = ProjectRole::parse(&caller.role);
    if caller_project_role < minimum_role {
        return Err((
            StatusCode::FORBIDDEN,
            format!("权限不足，需要至少 {} 角色。", minimum_role.as_str()),
        ));
    }
    Ok((project_id, format!("Project #{project_id}")))
}

async fn list_accessible_projects(
    pool: &PgPool,
    caller: &CallerContext,
) -> Result<Vec<(i64, String)>, String> {
    let rows = if is_owner_user(pool, caller.user_id, &caller.role).await? {
        sqlx::query(
            "SELECT id::bigint AS id, name FROM public.projects_project ORDER BY name ASC, id ASC",
        )
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            "SELECT DISTINCT p.id::bigint AS id, p.name
             FROM public.projects_project p
             JOIN public.projects_projectmember m ON m.project_id = p.id
             WHERE m.user_id = $1
             ORDER BY p.name ASC, p.id ASC",
        )
        .bind(caller.user_id)
        .fetch_all(pool)
        .await
    }
    .map_err(|error| format!("查询可访问项目列表失败：{error}"))?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.try_get::<i64, _>("id").unwrap_or_default(),
                row.try_get::<String, _>("name").unwrap_or_default(),
            )
        })
        .collect())
}

fn serialize_gitlab_binding(
    identity: Option<&IdentityRow>,
    project: Option<(i64, &str)>,
    configured: bool,
    config_base_url: &str,
) -> Value {
    let mut map = Map::new();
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
    map.insert(
        "gitlab_email".to_string(),
        json!(extra.get("gitlab_email").and_then(Value::as_str).unwrap_or("")),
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
    state: &GitLabPluginState,
    user_id: i64,
    project_id: Option<i64>,
) -> Result<Option<(IdentityRow, Option<i64>)>, String> {
    if let Some(pool) = &state.pool {
        let row = match project_id {
            Some(identifier) => {
                let scope = project_identity_scope(identifier);
                sqlx::query(
                    "SELECT id::bigint AS id, scope, display_name, avatar_url, extra, updated_at
                     FROM public.users_externaluseridentity
                     WHERE user_id = $1 AND provider = $2 AND scope = $3
                     LIMIT 1",
                )
                .bind(user_id)
                .bind(PLUGIN_ID)
                .bind(&scope)
                .fetch_optional(pool)
                .await
            }
            None => {
                sqlx::query(
                    "SELECT id::bigint AS id, scope, display_name, avatar_url, extra, updated_at
                     FROM public.users_externaluseridentity
                     WHERE user_id = $1 AND provider = $2
                     ORDER BY updated_at DESC
                     LIMIT 1",
                )
                .bind(user_id)
                .bind(PLUGIN_ID)
                .fetch_optional(pool)
                .await
            }
        }
        .map_err(|error| format!("查询 GitLab 账号绑定记录失败：{error}"))?;
        let Some(record) = row else {
            return Ok(None);
        };
        let scope: String = record.try_get("scope").unwrap_or_default();
        let resolved_project_id = project_id.or_else(|| parse_project_id_from_scope(&scope));
        let identity = IdentityRow {
            id: record.try_get("id").ok(),
            scope,
            display_name: record.try_get("display_name").unwrap_or_default(),
            avatar_url: record.try_get("avatar_url").unwrap_or_default(),
            extra: record.try_get("extra").unwrap_or_else(|_| json!({})),
            updated_at: record
                .try_get::<DateTime<Utc>, _>("updated_at")
                .unwrap_or_else(|_| Utc::now()),
        };
        return Ok(Some((identity, resolved_project_id)));
    }

    match project_id {
        Some(identifier) => Ok(state
            .identities
            .get(&(user_id, identifier))
            .map(|entry| (entry.clone(), Some(identifier)))),
        None => {
            let latest = state
                .identities
                .iter()
                .filter(|entry| entry.key().0 == user_id)
                .max_by_key(|entry| entry.value().updated_at)
                .map(|entry| (entry.value().clone(), Some(entry.key().1)));
            Ok(latest)
        }
    }
}

fn consume_oauth_state_token(
    state: &GitLabPluginState,
    state_token: &str,
    expected_user_id: Option<i64>,
) -> Result<SignedOAuthState, String> {
    let now_timestamp = Utc::now().timestamp();
    let verified = verify_signed_oauth_state(
        &state.oauth_state_secret,
        state_token,
        expected_user_id,
        now_timestamp,
    )?;
    state
        .consumed_oauth_nonces
        .retain(|_, expires_at| *expires_at >= now_timestamp);
    if state
        .consumed_oauth_nonces
        .insert(verified.nonce.clone(), verified.expires_at)
        .is_some()
    {
        return Err("OAuth state 已被使用，请重新发起绑定。".to_string());
    }
    Ok(verified)
}

fn compute_expires_at(token_data: &Value) -> String {
    let Some(expires_in) = token_data
        .get("expires_in")
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
    else {
        return String::new();
    };
    let issued_at = token_data
        .get("created_at")
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|timestamp| Utc.timestamp_opt(timestamp, 0).single())
        .unwrap_or_else(Utc::now);
    (issued_at + Duration::seconds(expires_in)).to_rfc3339()
}

fn parse_iso_datetime(value: Option<&Value>) -> Option<DateTime<Utc>> {
    let text = value.and_then(Value::as_str)?.trim();
    if text.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

async fn resolve_user_email(pool: &PgPool, user_id: i64) -> String {
    sqlx::query_scalar::<_, String>("SELECT COALESCE(email, '') FROM public.users_user WHERE id = $1 LIMIT 1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        .trim()
        .to_string()
}

async fn refresh_or_decrypt_identity_token(
    state: &GitLabPluginState,
    user_id: i64,
    target_project_id: Option<i64>,
    extra: &mut Value,
) -> Result<(ResolvedGitLabToken, bool), (StatusCode, String)> {
    let expires_at = parse_iso_datetime(extra.get("expires_at"));
    let needs_refresh = expires_at
        .is_some_and(|expiry| expiry <= Utc::now() + Duration::minutes(REFRESH_THRESHOLD_MINUTES));

    let (access_token, refreshed) = if needs_refresh {
        let encrypted_refresh = extra
            .get("refresh_token_encrypted")
            .and_then(Value::as_str)
            .unwrap_or("");
        let refresh_token = decrypt_oauth_token(
            &state.http_client,
            &state.host_url,
            state.oauth_encryption_key.as_deref(),
            encrypted_refresh,
        )
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
        if refresh_token.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "GitLab 访问令牌已过期且缺少 Refresh Token，请重新绑定。".to_string(),
            ));
        }

        let mut credentials = match target_project_id {
            Some(identifier) => load_project_credentials(state, identifier)
                .await
                .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?,
            None => build_credentials_from_maps(&json!({}), &json!({})),
        };
        if let Some(stored_base) = extra
            .get("base_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            credentials.base_url = normalize_gitlab_base_url(Some(stored_base));
        }
        if !credentials.configured {
            return Err((
                StatusCode::BAD_REQUEST,
                "当前项目的 GitLab OAuth 配置不完整，无法刷新令牌。".to_string(),
            ));
        }

        let token_response = state
            .http_client
            .post(format!("{}/oauth/token", credentials.base_url))
            .header("Accept", "application/json")
            .form(&[
                ("client_id", credentials.client_id.as_str()),
                ("client_secret", credentials.client_secret.as_str()),
                ("refresh_token", refresh_token.as_str()),
                ("grant_type", "refresh_token"),
                ("redirect_uri", credentials.redirect_uri.as_str()),
            ])
            .send()
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("刷新 GitLab OAuth 令牌失败：{error}"),
                )
            })?;
        let status_code = token_response.status();
        let token_data: Value = token_response.json().await.map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "GitLab 返回了无效的令牌响应。".to_string(),
            )
        })?;
        if status_code.as_u16() >= 400 || token_data.get("error").is_some() {
            let detail = token_data
                .get("error_description")
                .or_else(|| token_data.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("未知错误");
            return Err((
                StatusCode::BAD_REQUEST,
                format!("GitLab 令牌请求失败：{detail}"),
            ));
        }

        let new_access_token = token_data
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "GitLab 刷新响应缺少 access_token。".to_string(),
                )
            })?
            .to_string();
        let new_refresh_token = token_data
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or(refresh_token);

        let encrypted_access = encrypt_oauth_token(
            &state.http_client,
            &state.host_url,
            state.oauth_encryption_key.as_deref(),
            &new_access_token,
        )
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
        let encrypted_next_refresh = encrypt_oauth_token(
            &state.http_client,
            &state.host_url,
            state.oauth_encryption_key.as_deref(),
            &new_refresh_token,
        )
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;

        let new_expires_at = compute_expires_at(&token_data);
        let refreshed_at = Utc::now().to_rfc3339();
        let previous_scope = extra
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let previous_token_type = extra
            .get("token_type")
            .and_then(Value::as_str)
            .unwrap_or("bearer")
            .to_string();
        if let Some(object) = extra.as_object_mut() {
            object.insert(
                "scope".to_string(),
                json!(
                    token_data
                        .get("scope")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .unwrap_or(&previous_scope)
                ),
            );
            object.insert(
                "token_type".to_string(),
                json!(
                    token_data
                        .get("token_type")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .unwrap_or(&previous_token_type)
                ),
            );
            object.insert("expires_at".to_string(), json!(new_expires_at));
            object.insert("last_refreshed_at".to_string(), json!(refreshed_at));
            object.insert("access_token_encrypted".to_string(), json!(encrypted_access));
            object.insert(
                "refresh_token_encrypted".to_string(),
                json!(encrypted_next_refresh),
            );
        }
        (new_access_token, true)
    } else {
        let encrypted_access = extra
            .get("access_token_encrypted")
            .and_then(Value::as_str)
            .unwrap_or("");
        let decrypted = decrypt_oauth_token(
            &state.http_client,
            &state.host_url,
            state.oauth_encryption_key.as_deref(),
            encrypted_access,
        )
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
        (decrypted, false)
    };

    let mut gitlab_email = extra
        .get("gitlab_email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if gitlab_email.is_empty()
        && let Some(pool) = &state.pool
    {
        gitlab_email = resolve_user_email(pool, user_id).await;
    }

    let resolved = ResolvedGitLabToken {
        base_url: extra
            .get("base_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        access_token,
        scope: extra
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        token_type: extra
            .get("token_type")
            .and_then(Value::as_str)
            .unwrap_or("bearer")
            .to_string(),
        expires_at: extra
            .get("expires_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        gitlab_user_id: extra
            .get("gitlab_user_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        gitlab_username: extra
            .get("gitlab_username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        gitlab_email,
    };
    Ok((resolved, refreshed))
}

async fn resolve_user_gitlab_access_token(
    state: &GitLabPluginState,
    user_id: i64,
    project_id: Option<i64>,
) -> Result<ResolvedGitLabToken, (StatusCode, String)> {
    let loaded = load_user_identity(state, user_id, project_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    let Some((mut identity, target_project_id)) = loaded else {
        return Err((
            StatusCode::NOT_FOUND,
            "用户尚未绑定当前项目的 GitLab 账号。".to_string(),
        ));
    };

    let (token_info, refreshed) = refresh_or_decrypt_identity_token(
        state,
        user_id,
        target_project_id,
        &mut identity.extra,
    )
    .await?;

    if refreshed {
        if let Some(pool) = &state.pool {
            let Some(identity_id) = identity.id else {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "持久化刷新后的 GitLab OAuth 令牌失败：缺少身份记录 ID。".to_string(),
                ));
            };
            sqlx::query(
                "UPDATE public.users_externaluseridentity
                 SET extra = $1, updated_at = NOW()
                 WHERE id = $2",
            )
            .bind(&identity.extra)
            .bind(identity_id)
            .execute(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("保存刷新后的 GitLab OAuth 令牌失败：{error}"),
                )
            })?;
        } else if let Some(identifier) = target_project_id {
            identity.updated_at = Utc::now();
            state.identities.insert((user_id, identifier), identity);
        }
    }

    Ok(token_info)
}

fn build_auth_environment_map(token_info: &ResolvedGitLabToken) -> Value {
    json!({
        "AUTH_GITLAB_BASE_URL": token_info.base_url,
        "AUTH_GITLAB_TOKEN": token_info.access_token,
        "AUTH_GITLAB_ACCESS_TOKEN": token_info.access_token,
        "AUTH_GITLAB_TOKEN_TYPE": token_info.token_type,
        "AUTH_GITLAB_SCOPE": token_info.scope,
        "AUTH_GITLAB_EXPIRES_AT": token_info.expires_at,
        "AUTH_GITLAB_USER_ID": token_info.gitlab_user_id,
        "AUTH_GITLAB_USERNAME": token_info.gitlab_username,
        "AUTH_GITLAB_EMAIL": token_info.gitlab_email
    })
}

async fn exchange_and_bind_gitlab_account(
    state: &GitLabPluginState,
    caller: &CallerContext,
    project_id: i64,
    code: &str,
) -> Result<Value, (StatusCode, String)> {
    let (project_id, project_name) =
        require_project_access(state, caller, project_id, ProjectRole::Reporter).await?;
    let credentials = load_project_credentials(state, project_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if !credentials.configured {
        return Err((
            StatusCode::BAD_REQUEST,
            "当前项目的 GitLab OAuth 配置不完整。".to_string(),
        ));
    }

    let token_response = state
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
        .map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("GitLab 令牌请求失败：{error}"),
            )
        })?;
    let status_code = token_response.status();
    let token_data: Value = token_response.json().await.map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "GitLab 返回了无效的令牌响应。".to_string(),
        )
    })?;
    if status_code.as_u16() >= 400 || token_data.get("error").is_some() {
        let detail = token_data
            .get("error_description")
            .or_else(|| token_data.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("未知错误");
        return Err((
            StatusCode::BAD_REQUEST,
            format!("GitLab 令牌请求失败：{detail}"),
        ));
    }
    let access_token = token_data
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if access_token.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "GitLab 令牌响应缺少 access_token。".to_string(),
        ));
    }

    let user_response = state
        .http_client
        .get(format!("{}/api/v4/user", credentials.base_url))
        .header("Authorization", format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("获取 GitLab 用户信息失败：{error}"),
            )
        })?;
    let user_status = user_response.status();
    let user_info: Value = user_response.json().await.map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "GitLab 返回了无效的用户信息响应。".to_string(),
        )
    })?;
    if user_status.as_u16() >= 400 {
        let detail = user_info
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("获取用户信息失败");
        return Err((
            StatusCode::BAD_REQUEST,
            format!("获取 GitLab 用户信息失败：{detail}"),
        ));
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
        return Err((
            StatusCode::BAD_REQUEST,
            "GitLab 用户信息响应缺少 id。".to_string(),
        ));
    }

    let scope = project_identity_scope(project_id);
    let external_id = format!("{}#{gitlab_user_id}", credentials.base_url);
    if let Some(pool) = &state.pool {
        let duplicate: Option<i64> = sqlx::query_scalar(
            "SELECT id::bigint FROM public.users_externaluseridentity
             WHERE provider = $1 AND scope = $2 AND external_id = $3 AND user_id <> $4
             LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .bind(&scope)
        .bind(&external_id)
        .bind(caller.user_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("校验 GitLab 账号唯一性失败：{error}"),
            )
        })?;
        if duplicate.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "该 GitLab 账号已绑定当前项目的其他用户。".to_string(),
            ));
        }
    } else {
        let duplicate = state.identities.iter().any(|entry| {
            let (existing_user_id, existing_project_id) = *entry.key();
            if existing_project_id != project_id || existing_user_id == caller.user_id {
                return false;
            }
            let existing_base = entry
                .value()
                .extra
                .get("base_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let existing_gitlab_id = entry
                .value()
                .extra
                .get("gitlab_user_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("{existing_base}#{existing_gitlab_id}") == external_id
        });
        if duplicate {
            return Err((
                StatusCode::BAD_REQUEST,
                "该 GitLab 账号已绑定当前项目的其他用户。".to_string(),
            ));
        }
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
    let gitlab_email = user_info
        .get("email")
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
    let existing_identity = load_user_identity(state, caller.user_id, Some(project_id))
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
        .map(|(identity, _)| identity);
    let encrypted_access = encrypt_oauth_token(
        &state.http_client,
        &state.host_url,
        state.oauth_encryption_key.as_deref(),
        access_token,
    )
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    let encrypted_refresh = if !refresh_token.is_empty() {
        encrypt_oauth_token(
            &state.http_client,
            &state.host_url,
            state.oauth_encryption_key.as_deref(),
            refresh_token,
        )
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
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
        "gitlab_email": gitlab_email,
        "gitlab_web_url": gitlab_web_url,
        "scope": token_data.get("scope").and_then(Value::as_str).unwrap_or(&credentials.scopes),
        "token_type": token_data.get("token_type").and_then(Value::as_str).unwrap_or("bearer"),
        "access_token_encrypted": encrypted_access,
        "refresh_token_encrypted": encrypted_refresh,
        "expires_at": compute_expires_at(&token_data),
        "last_refreshed_at": ""
    });

    let saved_identity = if let Some(pool) = &state.pool {
        let row = sqlx::query(
            "INSERT INTO public.users_externaluseridentity
             (user_id, provider, scope, external_id, union_id, display_name, avatar_url, extra, created_at, updated_at)
             VALUES ($1, $2, $3, $4, '', $5, $6, $7, NOW(), NOW())
             ON CONFLICT (user_id, provider, scope) DO UPDATE
             SET external_id = EXCLUDED.external_id,
                 display_name = EXCLUDED.display_name,
                 avatar_url = EXCLUDED.avatar_url,
                 extra = EXCLUDED.extra,
                 updated_at = NOW()
             RETURNING id::bigint AS id, updated_at",
        )
        .bind(caller.user_id)
        .bind(PLUGIN_ID)
        .bind(&scope)
        .bind(&external_id)
        .bind(&display_name)
        .bind(&gitlab_avatar_url)
        .bind(&extra)
        .fetch_one(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("保存 GitLab 账号绑定失败：{error}"),
            )
        })?;
        IdentityRow {
            id: row.try_get("id").ok(),
            scope,
            display_name,
            avatar_url: gitlab_avatar_url,
            extra,
            updated_at: row
                .try_get::<DateTime<Utc>, _>("updated_at")
                .unwrap_or_else(|_| Utc::now()),
        }
    } else {
        let identity = IdentityRow {
            id: None,
            scope,
            display_name,
            avatar_url: gitlab_avatar_url,
            extra,
            updated_at: Utc::now(),
        };
        state
            .identities
            .insert((caller.user_id, project_id), identity.clone());
        identity
    };

    Ok(serialize_gitlab_binding(
        Some(&saved_identity),
        Some((project_id, &project_name)),
        credentials.configured,
        &credentials.base_url,
    ))
}

pub fn build_router(state: Arc<GitLabPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/config/project/serialize",
            post(internal_config_project_serialize),
        )
        .route(
            "/_internal/config/project/validate_and_split",
            post(internal_config_project_validate_and_split),
        )
        .route(
            "/_internal/config/project/after_save",
            post(internal_config_project_after_save),
        )
        .route(
            "/_internal/config/global/serialize",
            post(internal_config_global_serialize),
        )
        .route(
            "/_internal/config/global/validate_and_split",
            post(internal_config_global_validate_and_split),
        )
        .route(
            "/_internal/config/global/after_save",
            post(internal_config_global_after_save),
        )
        .route(
            "/_internal/triggers/{trigger_key}/handle",
            post(internal_handle_trigger),
        )
        .route(
            "/_internal/triggers/{trigger_key}/validate_config",
            post(internal_validate_trigger_config),
        )
        .route(
            "/_internal/triggers/{trigger_key}/sync_external",
            post(internal_sync_trigger_external),
        )
        .route(
            "/_internal/triggers/{trigger_key}/cleanup_external",
            post(internal_cleanup_trigger_external),
        )
        .route(
            "/_internal/triggers/{trigger_key}/readiness",
            get(internal_trigger_readiness_get).post(internal_trigger_readiness_post),
        )
        .route(
            "/_internal/third_party_accounts/resolve_env",
            post(internal_third_party_resolve_env),
        )
        .route(
            "/_internal/third_party_accounts/status",
            post(internal_third_party_status),
        )
        .route(
            "/_internal/third_party_accounts/check_binding",
            post(internal_third_party_status),
        )
        .route(
            "/_internal/components/{component_code}/execute",
            post(internal_execute_component),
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
        .route("/api/gitlab/oauth/callback", get(oauth_callback))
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
    Json(json!({
        "ok": true,
        "plugin_id": PLUGIN_ID,
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_config_project_serialize(
    State(state): State<Arc<GitLabPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let raw_secrets = body.get("secrets").cloned().unwrap_or_else(|| json!({}));
    match serialize_config_with_secrets(&state.http_client, &state.host_url, &raw_config, &raw_secrets).await {
        Ok(serialized) => Json(json!({ "config": serialized })).into_response(),
        Err(error) => error_response(StatusCode::BAD_REQUEST, error),
    }
}

async fn internal_config_project_validate_and_split(
    State(state): State<Arc<GitLabPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body
        .get("raw_config")
        .or_else(|| body.get("config"))
        .cloned()
        .unwrap_or(Value::Null);
    let existing_config = body
        .get("existing_config")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let existing_secrets = body
        .get("existing_secrets")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match validate_and_split_config(
        &state.http_client,
        &state.host_url,
        &raw_config,
        &existing_config,
        &existing_secrets,
    )
    .await
    {
        Ok((config, secrets)) => Json(json!({ "config": config, "secrets": secrets })).into_response(),
        Err(error) => {
            let status = if error.contains("加密") {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::BAD_REQUEST
            };
            error_response(status, error)
        }
    }
}

async fn internal_config_project_after_save(Json(_body): Json<Value>) -> Response {
    Json(json!({ "ok": true })).into_response()
}

async fn internal_config_global_serialize(
    State(state): State<Arc<GitLabPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let raw_secrets = body.get("secrets").cloned().unwrap_or_else(|| json!({}));
    match serialize_config_with_secrets(&state.http_client, &state.host_url, &raw_config, &raw_secrets).await {
        Ok(serialized) => Json(json!({ "config": serialized })).into_response(),
        Err(error) => error_response(StatusCode::BAD_REQUEST, error),
    }
}

async fn internal_config_global_validate_and_split(
    State(state): State<Arc<GitLabPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body
        .get("raw_config")
        .or_else(|| body.get("config"))
        .cloned()
        .unwrap_or(Value::Null);
    let existing_config = body
        .get("existing_config")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let existing_secrets = body
        .get("existing_secrets")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match validate_and_split_config(
        &state.http_client,
        &state.host_url,
        &raw_config,
        &existing_config,
        &existing_secrets,
    )
    .await
    {
        Ok((config, secrets)) => Json(json!({ "config": config, "secrets": secrets })).into_response(),
        Err(error) => {
            let status = if error.contains("加密") {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::BAD_REQUEST
            };
            error_response(status, error)
        }
    }
}

async fn internal_config_global_after_save(Json(_body): Json<Value>) -> Response {
    Json(json!({ "ok": true })).into_response()
}

async fn internal_handle_trigger(
    State(state): State<Arc<GitLabPluginState>>,
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let headers: BTreeMap<String, String> = serde_json::from_value(
        body.get("headers").cloned().unwrap_or_else(|| json!({})),
    )
    .unwrap_or_default();
    let payload = body.get("body").cloned().unwrap_or_else(|| json!({}));
    let config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let override_secret = if let Some(plain) = body
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(plain.to_string())
    } else if let Some(encrypted) = body
        .get("secret_encrypted")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        match decrypt_host_secret(&state.http_client, &state.host_url, encrypted).await {
            Ok(plain) => Some(plain),
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        }
    } else {
        None
    };

    match evaluate_trigger_checked(
        &trigger_key,
        &headers,
        &payload,
        &config,
        override_secret.as_deref(),
    ) {
        Ok(result) => Json(result).into_response(),
        Err(failure) => error_response(failure.status_code(), failure.message()),
    }
}

async fn internal_validate_trigger_config(
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body.get("config").unwrap_or(&body);
    match validate_trigger_config(&trigger_key, raw_config) {
        Ok(normalized) => Json(json!({ "valid": true, "config": normalized })).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "valid": false, "error": error, "detail": error })),
        )
            .into_response(),
    }
}

async fn internal_sync_trigger_external(
    State(state): State<Arc<GitLabPluginState>>,
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    match sync_gitlab_project_hook(&state, &trigger_key, &body).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_cleanup_trigger_external(
    State(state): State<Arc<GitLabPluginState>>,
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    match cleanup_gitlab_project_hook(&state, &trigger_key, &body).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize)]
struct ProjectQuery {
    project_id: Option<String>,
}

async fn internal_trigger_readiness_get(
    State(state): State<Arc<GitLabPluginState>>,
    Path(trigger_key): Path<String>,
    Query(query): Query<ProjectQuery>,
) -> Response {
    let project_id = query
        .project_id
        .as_deref()
        .and_then(|text| text.trim().parse::<i64>().ok());
    match get_gitlab_trigger_readiness(&state, &trigger_key, project_id).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_trigger_readiness_post(
    State(state): State<Arc<GitLabPluginState>>,
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let project_id = body
        .get("project_id")
        .or_else(|| body.get("project"))
        .and_then(parse_project_id_value);
    match get_gitlab_trigger_readiness(&state, &trigger_key, project_id).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_third_party_status(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let user_id = body
        .get("user_id")
        .and_then(parse_project_id_value)
        .or_else(|| caller_user_id_optional(&headers));
    let project_id = body
        .get("project_id")
        .or_else(|| body.get("project"))
        .and_then(parse_project_id_value);
    let configured = match project_id {
        Some(identifier) => match load_project_credentials(&state, identifier).await {
            Ok(credentials) => credentials.configured,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        },
        None => true,
    };
    let bound = match user_id {
        Some(identifier) => match load_user_identity(&state, identifier, project_id).await {
            Ok(found) => found.is_some(),
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        },
        None => false,
    };
    Json(json!({
        "provider": PLUGIN_ID,
        "configured": configured,
        "bound": bound,
        "unconfigured_message": UNCONFIGURED_OAUTH_MESSAGE,
        "unbound_message": UNBOUND_ACCOUNT_MESSAGE
    }))
    .into_response()
}

async fn internal_third_party_resolve_env(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Some(provider) = body.get("provider").and_then(Value::as_str).map(str::trim)
        && !provider.is_empty()
        && provider != PLUGIN_ID
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("不支持的第三方账号提供方：{provider}"),
        );
    }
    let user_id = body
        .get("user_id")
        .and_then(parse_project_id_value)
        .or_else(|| caller_user_id_optional(&headers));
    let project_id = body
        .get("project_id")
        .or_else(|| body.get("project"))
        .and_then(parse_project_id_value);

    let configured = match project_id {
        Some(identifier) => match load_project_credentials(&state, identifier).await {
            Ok(credentials) => credentials.configured,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        },
        None => true,
    };
    if !configured {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "provider": PLUGIN_ID,
                "configured": false,
                "bound": false,
                "error": UNCONFIGURED_OAUTH_MESSAGE,
                "detail": UNCONFIGURED_OAUTH_MESSAGE
            })),
        )
            .into_response();
    }

    let Some(user_id) = user_id else {
        let message = "当前工作流需要 GitLab 账号授权，请先登录并绑定 GitLab 账号。";
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "provider": PLUGIN_ID,
                "configured": configured,
                "bound": false,
                "error": message,
                "detail": message
            })),
        )
            .into_response();
    };

    if body
        .get("check_only")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let bound = match load_user_identity(&state, user_id, project_id).await {
            Ok(found) => found.is_some(),
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
        if !bound {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "provider": PLUGIN_ID,
                    "configured": true,
                    "bound": false,
                    "error": UNBOUND_ACCOUNT_MESSAGE,
                    "detail": UNBOUND_ACCOUNT_MESSAGE
                })),
            )
                .into_response();
        }
        return Json(json!({
            "provider": PLUGIN_ID,
            "configured": true,
            "bound": true
        }))
        .into_response();
    }

    match resolve_user_gitlab_access_token(&state, user_id, project_id).await {
        Ok(token_info) => {
            let env_map = build_auth_environment_map(&token_info);
            Json(json!({
                "provider": PLUGIN_ID,
                "configured": true,
                "bound": true,
                "env": env_map
            }))
            .into_response()
        }
        Err((StatusCode::NOT_FOUND, _)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "provider": PLUGIN_ID,
                "configured": true,
                "bound": false,
                "error": UNBOUND_ACCOUNT_MESSAGE,
                "detail": UNBOUND_ACCOUNT_MESSAGE
            })),
        )
            .into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn list_accounts(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    if let Some(pool) = &state.pool {
        let projects = match list_accessible_projects(pool, &caller).await {
            Ok(list) => list,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
        if projects.is_empty() {
            return Json(json!({ "items": [] })).into_response();
        }
        let identity_rows = match sqlx::query(
            "SELECT id::bigint AS id, scope, display_name, avatar_url, extra, updated_at
             FROM public.users_externaluseridentity
             WHERE user_id = $1 AND provider = $2",
        )
        .bind(caller.user_id)
        .bind(PLUGIN_ID)
        .fetch_all(pool)
        .await
        {
            Ok(rows) => rows,
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("查询 GitLab 账号列表失败：{error}"),
                );
            }
        };
        let mut identities_by_project: HashMap<i64, IdentityRow> = HashMap::new();
        for row in identity_rows {
            let scope: String = row.try_get("scope").unwrap_or_default();
            if let Some(project_id) = parse_project_id_from_scope(&scope) {
                identities_by_project.insert(
                    project_id,
                    IdentityRow {
                        id: row.try_get("id").ok(),
                        scope,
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
            let credentials = match load_project_credentials(&state, project_id).await {
                Ok(loaded) => loaded,
                Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
            };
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

    let mut items = Vec::new();
    for entry in state.identities.iter() {
        let (entry_user_id, project_id) = *entry.key();
        if entry_user_id != caller.user_id {
            continue;
        }
        let credentials = match load_project_credentials(&state, project_id).await {
            Ok(loaded) => loaded,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
        items.push(serialize_gitlab_binding(
            Some(entry.value()),
            Some((project_id, &format!("Project #{project_id}"))),
            credentials.configured,
            &credentials.base_url,
        ));
    }
    Json(json!({ "items": items })).into_response()
}

async fn get_login_url(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let raw_project_id = query.project_id.unwrap_or_default();
    let Ok(project_id) = raw_project_id.trim().parse::<i64>() else {
        return error_response(StatusCode::BAD_REQUEST, "请指定有效的项目 ID。");
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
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
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("当前项目的 GitLab OAuth 配置不完整，缺少：{}。", missing.join(", ")),
        );
    }
    let state_token = match create_signed_oauth_state(
        &state.oauth_state_secret,
        caller.user_id,
        project_id,
        STATE_TTL_SECONDS,
    ) {
        Ok(token) => token,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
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
    Json(json!({
        "authorize_url": authorize_url,
        "state": state_token,
        "project_id": project_id
    }))
    .into_response()
}

async fn get_status(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let raw_project_id = query.project_id.unwrap_or_default();
    let Ok(project_id) = raw_project_id.trim().parse::<i64>() else {
        return error_response(StatusCode::BAD_REQUEST, "请指定有效的项目 ID。");
    };
    let (project_id, project_name) =
        match require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await {
            Ok(pair) => pair,
            Err((status, message)) => return error_response(status, message),
        };
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let identity = match load_user_identity(&state, caller.user_id, Some(project_id)).await {
        Ok(found) => found.map(|(record, _)| record),
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    Json(serialize_gitlab_binding(
        identity.as_ref(),
        Some((project_id, &project_name)),
        credentials.configured,
        &credentials.base_url,
    ))
    .into_response()
}

#[derive(Deserialize)]
struct BindPayload {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
}

async fn bind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<BindPayload>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let code = payload.code.trim();
    if code.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少授权码 code。");
    }
    let verified_state = match consume_oauth_state_token(&state, &payload.state, Some(caller.user_id))
    {
        Ok(parsed) => parsed,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, error),
    };
    match exchange_and_bind_gitlab_account(&state, &caller, verified_state.project_id, code).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize)]
struct OAuthCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

async fn oauth_callback(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<OAuthCallbackQuery>,
) -> Response {
    if let Some(provider_error) = query
        .error_description
        .as_deref()
        .or(query.error.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("GitLab OAuth 授权失败：{provider_error}"),
        );
    }
    let code = query.code.as_deref().unwrap_or("").trim();
    if code.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少授权码 code。");
    }
    let raw_state = query.state.as_deref().unwrap_or("").trim();
    let expected_user_id = caller_user_id_optional(&headers);
    let verified_state = match consume_oauth_state_token(&state, raw_state, expected_user_id) {
        Ok(parsed) => parsed,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, error),
    };
    let raw_username = headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    let raw_role = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    let caller = CallerContext {
        user_id: verified_state.user_id,
        username: percent_decode_header_value(raw_username),
        role: percent_decode_header_value(raw_role).to_ascii_uppercase(),
    };
    match exchange_and_bind_gitlab_account(&state, &caller, verified_state.project_id, code).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize)]
struct UnbindPayload {
    #[serde(default)]
    project_id: Value,
}

async fn unbind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
    Json(payload): Json<UnbindPayload>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = parse_project_id_value(&payload.project_id).or_else(|| {
        query
            .project_id
            .as_deref()
            .and_then(|text| text.trim().parse::<i64>().ok())
    });
    let Some(project_id) = project_id else {
        return error_response(StatusCode::BAD_REQUEST, "请指定有效的项目 ID。");
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }

    let existing = match load_user_identity(&state, caller.user_id, Some(project_id)).await {
        Ok(Some((identity, _))) => identity,
        Ok(None) => return error_response(StatusCode::BAD_REQUEST, "当前项目未绑定 GitLab 账号。"),
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    if credentials.configured {
        let base_url = existing
            .extra
            .get("base_url")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(&credentials.base_url);
        for key in ["access_token_encrypted", "refresh_token_encrypted"] {
            if let Some(encrypted) = existing.extra.get(key).and_then(Value::as_str)
                && let Ok(plain) = decrypt_oauth_token(
                    &state.http_client,
                    &state.host_url,
                    state.oauth_encryption_key.as_deref(),
                    encrypted,
                )
                .await
                && !plain.is_empty()
            {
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

    if let Some(pool) = &state.pool {
        let scope = project_identity_scope(project_id);
        if let Err(error) = sqlx::query(
            "DELETE FROM public.users_externaluseridentity
             WHERE user_id = $1 AND provider = $2 AND scope = $3",
        )
        .bind(caller.user_id)
        .bind(PLUGIN_ID)
        .bind(&scope)
        .execute(pool)
        .await
        {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解绑 GitLab 账号失败：{error}"),
            );
        }
    } else {
        state.identities.remove(&(caller.user_id, project_id));
        state
            .bindings
            .remove(&(caller.user_id.to_string(), project_id.to_string()));
    }

    Json(json!({
        "message": "GitLab 账号已解绑",
        "project_id": project_id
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
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(payload): Json<TestTokenPayload>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let Ok(parsed_project_id) = project_id.trim().parse::<i64>() else {
        return error_response(StatusCode::BAD_REQUEST, "请指定有效的项目 ID。");
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, parsed_project_id, ProjectRole::Maintainer).await
    {
        return error_response(status, message);
    }

    let saved = match load_project_credentials(&state, parsed_project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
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
        Ok(response)
            if response.status() == StatusCode::UNAUTHORIZED
                || response.status() == StatusCode::FORBIDDEN =>
        {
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
            let list_items: Value = match response.json::<Value>().await {
                Ok(parsed) if parsed.is_array() => parsed,
                _ => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({ "ok": false, "detail": "GitLab 响应格式异常" })),
                    )
                        .into_response();
                }
            };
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
                && user_response.status().is_success()
                && let Ok(user_json) = user_response.json::<Value>().await
            {
                username = user_json
                    .get("username")
                    .or_else(|| user_json.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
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
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let bound = match load_user_identity(&state, caller.user_id, Some(project_id)).await {
        Ok(found) => found.is_some(),
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    Json(json!({
        "project_id": project_id,
        "configured": credentials.configured,
        "has_access_token": credentials.has_access_token,
        "has_token": credentials.has_access_token,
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
    headers: HeaderMap,
    Path(project_id): Path<i64>,
    Query(query): Query<RepositoryListQuery>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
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
        Err((status, detail)) => error_response(status, detail),
    }
}

#[derive(Deserialize)]
struct BranchesQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    per_page: Option<u32>,
}

async fn fetch_repository_branches(
    state: &GitLabPluginState,
    base_url: &str,
    token: &str,
    encoded_repository: &str,
    search: Option<&str>,
    page: Option<u32>,
    per_page: u32,
) -> Result<(Value, Vec<String>), (StatusCode, String)> {
    if token.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。".to_string(),
        ));
    }
    if encoded_repository.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "缺少目标 GitLab 仓库标识（repository_id、project_path 或 repo_url）。".to_string(),
        ));
    }
    let mut query_params = vec![("per_page", per_page.clamp(1, 100).to_string())];
    if let Some(page_number) = page {
        query_params.push(("page", page_number.max(1).to_string()));
    }
    if let Some(keyword) = search.map(str::trim).filter(|value| !value.is_empty()) {
        query_params.push(("search", keyword.to_string()));
    }
    let response = state
        .http_client
        .get(format!(
            "{base_url}/api/v4/projects/{encoded_repository}/repository/branches"
        ))
        .header("PRIVATE-TOKEN", token)
        .query(&query_params)
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("连接 GitLab 获取分支失败：{error}"),
            )
        })?;
    if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN {
        return Err((
            StatusCode::BAD_REQUEST,
            "GitLab Access Token 认证失败或缺少 read_api 权限。".to_string(),
        ));
    }
    if response.status() == StatusCode::NOT_FOUND {
        return Err((
            StatusCode::NOT_FOUND,
            "目标 GitLab 仓库不存在或无权访问。".to_string(),
        ));
    }
    if !response.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("获取 GitLab 分支失败（HTTP {}）。", response.status().as_u16()),
        ));
    }
    let items: Value = response.json().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "GitLab 分支列表响应格式异常。".to_string(),
        )
    })?;
    let Some(array) = items.as_array() else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "GitLab 分支列表响应格式异常。".to_string(),
        ));
    };
    let branches: Vec<String> = array
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    Ok((items, branches))
}

async fn resolve_repository_default_branch(
    state: &GitLabPluginState,
    base_url: &str,
    token: &str,
    encoded_repository: &str,
) -> Result<String, (StatusCode, String)> {
    let response = state
        .http_client
        .get(format!("{base_url}/api/v4/projects/{encoded_repository}"))
        .header("PRIVATE-TOKEN", token)
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("连接 GitLab 查询仓库默认分支失败：{error}"),
            )
        })?;
    if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN {
        return Err((
            StatusCode::BAD_REQUEST,
            "GitLab Access Token 认证失败或缺少 read_api 权限。".to_string(),
        ));
    }
    if response.status() == StatusCode::NOT_FOUND {
        return Err((
            StatusCode::NOT_FOUND,
            "目标 GitLab 仓库不存在或无权访问。".to_string(),
        ));
    }
    if !response.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "获取 GitLab 仓库默认分支失败（HTTP {}）。",
                response.status().as_u16()
            ),
        ));
    }
    let metadata: Value = response.json().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "GitLab 仓库详情响应格式异常。".to_string(),
        )
    })?;
    if let Some(default_branch) = metadata
        .get("default_branch")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Ok(default_branch.to_string());
    }

    let (items, branches) = fetch_repository_branches(
        state,
        base_url,
        token,
        encoded_repository,
        None,
        None,
        100,
    )
    .await?;
    if let Some(default_item) = items.as_array().and_then(|array| {
        array
            .iter()
            .find(|item| item.get("default").and_then(Value::as_bool) == Some(true))
            .and_then(|item| item.get("name").and_then(Value::as_str))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }) {
        return Ok(default_item.to_string());
    }
    if let Some(first_branch) = branches.into_iter().find(|name| !name.trim().is_empty()) {
        return Ok(first_branch);
    }
    Err((
        StatusCode::BAD_REQUEST,
        "无法确定 GitLab 仓库默认分支，请显式指定 ref 参数。".to_string(),
    ))
}

async fn list_repository_branches(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Path((project_id, repository_id)): Path<(i64, String)>,
    Query(query): Query<BranchesQuery>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let encoded_repository = encode_project_path(&repository_id);
    match fetch_repository_branches(
        &state,
        &credentials.base_url,
        &credentials.access_token,
        &encoded_repository,
        query.search.as_deref(),
        None,
        query.per_page.unwrap_or(100),
    )
    .await
    {
        Ok((items, branches)) => Json(json!({ "items": items, "branches": branches })).into_response(),
        Err((status, message)) => error_response(status, message),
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
    headers: HeaderMap,
    Path((project_id, repository_id)): Path<(i64, String)>,
    Query(query): Query<CommitsQuery>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let credentials = match load_project_credentials(&state, project_id).await {
        Ok(loaded) => loaded,
        Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    if credentials.access_token.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。",
        );
    }
    let encoded_repository = encode_project_path(&repository_id);
    let mut query_params = vec![("per_page", query.per_page.unwrap_or(20).clamp(1, 100).to_string())];
    if let Some(reference_name) = query
        .ref_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        query_params.push(("ref_name", reference_name.to_string()));
    }
    let response = match state
        .http_client
        .get(format!(
            "{}/api/v4/projects/{encoded_repository}/repository/commits",
            credentials.base_url
        ))
        .header("PRIVATE-TOKEN", &credentials.access_token)
        .query(&query_params)
        .send()
        .await
    {
        Ok(upstream) => upstream,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("连接 GitLab 获取提交记录失败：{error}"),
            );
        }
    };
    if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN {
        return error_response(
            StatusCode::BAD_REQUEST,
            "GitLab Access Token 认证失败或缺少 read_api 权限。",
        );
    }
    if response.status() == StatusCode::NOT_FOUND {
        return error_response(StatusCode::NOT_FOUND, "目标 GitLab 仓库不存在或无权访问。");
    }
    if !response.status().is_success() {
        return error_response(
            StatusCode::BAD_GATEWAY,
            format!("获取 GitLab 提交记录失败（HTTP {}）。", response.status().as_u16()),
        );
    }
    let items: Value = match response.json::<Value>().await {
        Ok(parsed) if parsed.is_array() => parsed,
        _ => return error_response(StatusCode::BAD_GATEWAY, "GitLab 提交记录响应格式异常。"),
    };
    Json(json!({ "items": items, "commits": items })).into_response()
}

fn extract_project_id_with_context(primary: &Value, context: Option<&Value>) -> Option<i64> {
    primary
        .get("project_id")
        .or_else(|| primary.get("project"))
        .and_then(parse_project_id_value)
        .or_else(|| {
            context.and_then(|context_value| {
                context_value
                    .get("project_id")
                    .or_else(|| context_value.get("project"))
                    .and_then(parse_project_id_value)
            })
        })
}

async fn resolve_gitlab_credentials_with_context(
    state: &GitLabPluginState,
    payload: &Value,
    context: Option<&Value>,
) -> Result<(String, String), String> {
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
        let project_id = extract_project_id_with_context(payload, context);
        let loaded = match project_id {
            Some(parsed_id) => load_project_credentials(state, parsed_id).await?,
            None => load_global_credentials(state).await?,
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
    Ok((base_url, token))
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
    if let Some(repository_url) = payload
        .get("repo_url")
        .or_else(|| payload.get("repository_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return encode_project_path(&extract_repository_path_from_url(repository_url));
    }
    String::new()
}

fn normalize_pipeline_variables(raw_variables: &Value) -> Result<Value, String> {
    match raw_variables {
        Value::Array(items) => Ok(Value::Array(items.clone())),
        Value::Object(map) => {
            let mut list = Vec::with_capacity(map.len());
            for (key, value) in map {
                let text_value = match value {
                    Value::String(inner) => inner.clone(),
                    other => other.to_string(),
                };
                list.push(json!({ "key": key, "value": text_value }));
            }
            Ok(Value::Array(list))
        }
        _ => Err("variables 参数必须是数组或键值对对象。".to_string()),
    }
}

async fn internal_execute_component(
    State(state): State<Arc<GitLabPluginState>>,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let context = body.get("context");
    let (base_url, token) =
        match resolve_gitlab_credentials_with_context(&state, &inputs, context).await {
            Ok(pair) => pair,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
    if token.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "缺少 GitLab Access Token，请在组件参数或项目 GitLab 插件配置中设置。",
        );
    }
    let mut repository = resolve_repository_identifier(&inputs);
    if repository.is_empty()
        && let Some(context_value) = context
    {
        repository = resolve_repository_identifier(context_value);
    }
    if repository.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "缺少目标 GitLab 仓库标识（project_path、repository_id 或 repo_url）。",
        );
    }

    let (url, request_body) = match component_code.as_str() {
        "gitlab_create_tag" => {
            let tag_name = inputs
                .get("tag_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if tag_name.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 tag_name 参数。");
            }
            let raw_ref = inputs
                .get("ref_name")
                .or_else(|| inputs.get("ref"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let target_ref = if raw_ref.is_empty() {
                match resolve_repository_default_branch(&state, &base_url, &token, &repository)
                    .await
                {
                    Ok(branch) => branch,
                    Err((status, message)) => return error_response(status, message),
                }
            } else {
                raw_ref.to_string()
            };
            let mut payload = Map::new();
            payload.insert("tag_name".to_string(), json!(tag_name));
            payload.insert("ref".to_string(), json!(target_ref));
            if let Some(message) = inputs
                .get("message")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                payload.insert("message".to_string(), json!(message));
            }
            if let Some(release_description) = inputs
                .get("release_description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                payload.insert(
                    "release_description".to_string(),
                    json!(release_description),
                );
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/repository/tags"),
                Value::Object(payload),
            )
        }
        "gitlab_create_merge_request" => {
            let source_branch = inputs
                .get("source_branch")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if source_branch.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 source_branch 参数。");
            }
            let raw_title = inputs
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if raw_title.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 title 参数。");
            }
            let raw_target = inputs
                .get("target_branch")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let target_branch = if raw_target.is_empty() {
                match resolve_repository_default_branch(&state, &base_url, &token, &repository)
                    .await
                {
                    Ok(branch) => branch,
                    Err((status, message)) => return error_response(status, message),
                }
            } else {
                raw_target.to_string()
            };
            let is_draft = inputs.get("draft").and_then(Value::as_bool).unwrap_or(false);
            let final_title = if is_draft
                && !raw_title.starts_with("Draft:")
                && !raw_title.starts_with("WIP:")
            {
                format!("Draft: {raw_title}")
            } else {
                raw_title.to_string()
            };
            let mut payload = Map::new();
            payload.insert("source_branch".to_string(), json!(source_branch));
            payload.insert("target_branch".to_string(), json!(target_branch));
            payload.insert("title".to_string(), json!(final_title));
            if let Some(description) = inputs.get("description").and_then(Value::as_str) {
                payload.insert("description".to_string(), json!(description));
            }
            if let Some(assignee_id) = inputs.get("assignee_id").and_then(parse_project_id_value) {
                payload.insert("assignee_id".to_string(), json!(assignee_id));
            }
            if let Some(assignee_ids) = inputs.get("assignee_ids").filter(|value| value.is_array()) {
                payload.insert("assignee_ids".to_string(), assignee_ids.clone());
            }
            if let Some(reviewer_ids) = inputs.get("reviewer_ids").filter(|value| value.is_array()) {
                payload.insert("reviewer_ids".to_string(), reviewer_ids.clone());
            }
            if let Some(labels) = inputs.get("labels") {
                match labels {
                    Value::String(text) if !text.trim().is_empty() => {
                        payload.insert("labels".to_string(), json!(text.trim()));
                    }
                    Value::Array(items) => {
                        let joined: Vec<String> = items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_string)
                            .collect();
                        if !joined.is_empty() {
                            payload.insert("labels".to_string(), json!(joined.join(",")));
                        }
                    }
                    _ => {}
                }
            }
            if let Some(milestone_id) = inputs.get("milestone_id").and_then(parse_project_id_value)
            {
                payload.insert("milestone_id".to_string(), json!(milestone_id));
            }
            for boolean_field in ["remove_source_branch", "squash", "allow_collaboration"] {
                if let Some(flag) = inputs.get(boolean_field).and_then(Value::as_bool) {
                    payload.insert(boolean_field.to_string(), json!(flag));
                }
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/merge_requests"),
                Value::Object(payload),
            )
        }
        "gitlab_trigger_pipeline" => {
            let raw_ref = inputs
                .get("ref_name")
                .or_else(|| inputs.get("ref"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let target_ref = if raw_ref.is_empty() {
                match resolve_repository_default_branch(&state, &base_url, &token, &repository)
                    .await
                {
                    Ok(branch) => branch,
                    Err((status, message)) => return error_response(status, message),
                }
            } else {
                raw_ref.to_string()
            };
            let mut payload = Map::new();
            payload.insert("ref".to_string(), json!(target_ref));
            if let Some(raw_variables) = inputs.get("variables").filter(|value| !value.is_null()) {
                match normalize_pipeline_variables(raw_variables) {
                    Ok(variables) => {
                        payload.insert("variables".to_string(), variables);
                    }
                    Err(error) => return error_response(StatusCode::BAD_REQUEST, error),
                }
            }
            if let Some(pipeline_inputs) = inputs
                .get("pipeline_inputs")
                .filter(|value| value.is_object())
            {
                payload.insert("inputs".to_string(), pipeline_inputs.clone());
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/pipeline"),
                Value::Object(payload),
            )
        }
        other => {
            return error_response(StatusCode::NOT_FOUND, format!("未知 GitLab 组件：{other}"));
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
        Ok(response) if response.status().is_success() => match response.json::<Value>().await {
            Ok(parsed) => Json(parsed).into_response(),
            Err(error) => error_response(
                StatusCode::BAD_GATEWAY,
                format!("解析 GitLab API 响应失败：{error}"),
            ),
        },
        Ok(response) => {
            let status_code = response.status().as_u16();
            let detail = response.text().await.unwrap_or_default();
            error_response(
                StatusCode::BAD_GATEWAY,
                format!("GitLab API 返回异常状态（HTTP {status_code}）：{detail}"),
            )
        }
        Err(error) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("请求 GitLab API 失败：{error}"),
        ),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let caller = match require_authenticated_caller(&headers) {
        Ok(context) => context,
        Err((status, message)) => return error_response(status, message),
    };
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let context = body.get("context");
    if let Some(project_id) = extract_project_id_with_context(&arguments, context)
        && let Err((status, message)) =
            require_project_access(&state, &caller, project_id, ProjectRole::Reporter).await
    {
        return error_response(status, message);
    }
    let (base_url, token) =
        match resolve_gitlab_credentials_with_context(&state, &arguments, context).await {
            Ok(pair) => pair,
            Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        };
    if token.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "缺少 GitLab Access Token，请提供 token 参数或配置项目 GitLab Token。",
        );
    }
    let repository = resolve_repository_identifier(&arguments);
    if repository.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "缺少目标 GitLab 仓库标识（project_path、repository_id 或 repo_url）。",
        );
    }

    let (url, query_params): (String, Vec<(String, String)>) = match tool_name.as_str() {
        "gitlab_list_branches" => {
            let mut params = Vec::new();
            if let Some(search) = arguments
                .get("search")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                params.push(("search".to_string(), search.to_string()));
            }
            if let Some(page) = arguments.get("page").and_then(Value::as_u64) {
                params.push(("page".to_string(), page.max(1).to_string()));
            }
            if let Some(per_page) = arguments.get("per_page").and_then(Value::as_u64) {
                params.push(("per_page".to_string(), per_page.clamp(1, 100).to_string()));
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/repository/branches"),
                params,
            )
        }
        "gitlab_get_commit" => {
            let raw_sha = arguments
                .get("commit_sha")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if raw_sha.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 commit_sha 参数。");
            }
            let encoded_sha = percent_encode_path_segment(raw_sha);
            let mut params = Vec::new();
            if let Some(stats) = arguments.get("stats").and_then(Value::as_bool) {
                params.push(("stats".to_string(), stats.to_string()));
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/repository/commits/{encoded_sha}"),
                params,
            )
        }
        "gitlab_list_merge_requests" => {
            let mut params = Vec::new();
            for key in ["state", "source_branch", "target_branch", "labels", "search"] {
                if let Some(value) = arguments
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                {
                    params.push((key.to_string(), value.to_string()));
                }
            }
            if let Some(page) = arguments.get("page").and_then(Value::as_u64) {
                params.push(("page".to_string(), page.max(1).to_string()));
            }
            if let Some(per_page) = arguments.get("per_page").and_then(Value::as_u64) {
                params.push(("per_page".to_string(), per_page.clamp(1, 100).to_string()));
            }
            (
                format!("{base_url}/api/v4/projects/{repository}/merge_requests"),
                params,
            )
        }
        other => {
            return error_response(StatusCode::NOT_FOUND, format!("未知 GitLab MCP 工具：{other}"));
        }
    };

    let mut request = state
        .http_client
        .get(&url)
        .header("PRIVATE-TOKEN", &token);
    if !query_params.is_empty() {
        request = request.query(&query_params);
    }
    match request.send().await {
        Ok(response) if response.status().is_success() => match response.json::<Value>().await {
            Ok(parsed) => Json(parsed).into_response(),
            Err(error) => error_response(
                StatusCode::BAD_GATEWAY,
                format!("解析 GitLab API 响应失败：{error}"),
            ),
        },
        Ok(response)
            if response.status() == StatusCode::UNAUTHORIZED
                || response.status() == StatusCode::FORBIDDEN =>
        {
            error_response(
                StatusCode::BAD_REQUEST,
                "GitLab Access Token 认证失败或权限不足。",
            )
        }
        Ok(response) if response.status() == StatusCode::NOT_FOUND => {
            error_response(StatusCode::NOT_FOUND, "目标 GitLab 资源不存在或无权访问。")
        }
        Ok(response) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("GitLab API 错误（HTTP {}）。", response.status().as_u16()),
        ),
        Err(error) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("连接 GitLab 失败：{error}"),
        ),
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
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            let search = payload.get("search").and_then(Value::as_str).unwrap_or("");
            let page = payload.get("page").and_then(Value::as_u64).unwrap_or(1) as u32;
            let per_page = payload.get("per_page").and_then(Value::as_u64).unwrap_or(50) as u32;
            match fetch_gitlab_repositories(&state, &base_url, &token, search, page, per_page).await
            {
                Ok(items) => Json(json!({ "items": items, "repositories": items })).into_response(),
                Err((status, detail)) => error_response(status, detail),
            }
        }
        ("gitlab.repositories", "list_branches") => {
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            let encoded = resolve_repository_identifier(&payload);
            let search = payload.get("search").and_then(Value::as_str);
            let page = payload.get("page").and_then(Value::as_u64).map(|value| value as u32);
            let per_page = payload.get("per_page").and_then(Value::as_u64).unwrap_or(100) as u32;
            match fetch_repository_branches(&state, &base_url, &token, &encoded, search, page, per_page)
                .await
            {
                Ok((items, branches)) => {
                    Json(json!({ "items": items, "branches": branches })).into_response()
                }
                Err((status, detail)) => error_response(status, detail),
            }
        }
        ("gitlab.repositories", "list_tree") => {
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            if token.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。",
                );
            }
            let encoded = resolve_repository_identifier(&payload);
            if encoded.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "缺少目标 GitLab 仓库标识（repository_id、project_path 或 repo_url）。",
                );
            }
            let mut query_params = vec![
                (
                    "recursive",
                    if payload
                        .get("recursive")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                    {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    },
                ),
                ("per_page", "100".to_string()),
            ];
            if let Some(reference_name) = payload
                .get("ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                query_params.push(("ref", reference_name.to_string()));
            }
            if let Some(path) = payload
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                query_params.push(("path", path.to_string()));
            }
            let response = match state
                .http_client
                .get(format!("{base_url}/api/v4/projects/{encoded}/repository/tree"))
                .header("PRIVATE-TOKEN", &token)
                .query(&query_params)
                .send()
                .await
            {
                Ok(upstream) => upstream,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("连接 GitLab 获取仓库目录失败：{error}"),
                    );
                }
            };
            if response.status() == StatusCode::UNAUTHORIZED
                || response.status() == StatusCode::FORBIDDEN
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "GitLab Access Token 认证失败或缺少 read_api 权限。",
                );
            }
            if response.status() == StatusCode::NOT_FOUND {
                return error_response(StatusCode::NOT_FOUND, "目标 GitLab 仓库或目录不存在。");
            }
            if !response.status().is_success() {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("获取 GitLab 目录树失败（HTTP {}）。", response.status().as_u16()),
                );
            }
            let items: Value = match response.json::<Value>().await {
                Ok(parsed) if parsed.is_array() => parsed,
                _ => return error_response(StatusCode::BAD_GATEWAY, "GitLab 目录树响应格式异常。"),
            };
            Json(json!({ "items": items })).into_response()
        }
        ("gitlab.repositories", "get_file_content") => {
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            if token.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。",
                );
            }
            let encoded = resolve_repository_identifier(&payload);
            if encoded.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "缺少目标 GitLab 仓库标识（repository_id、project_path 或 repo_url）。",
                );
            }
            let file_path = payload
                .get("file_path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .trim_start_matches('/');
            if file_path.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 file_path 参数。");
            }
            let encoded_path = percent_encode_path_segment(file_path);
            let target_ref = match payload
                .get("ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(explicit_ref) => explicit_ref.to_string(),
                None => match resolve_repository_default_branch(&state, &base_url, &token, &encoded)
                    .await
                {
                    Ok(default_branch) => default_branch,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            match state
                .http_client
                .get(format!(
                    "{base_url}/api/v4/projects/{encoded}/repository/files/{encoded_path}"
                ))
                .header("PRIVATE-TOKEN", &token)
                .query(&[("ref", target_ref.as_str())])
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let parsed: Value = match response.json().await {
                        Ok(value) => value,
                        Err(error) => {
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                format!("解析 GitLab 文件内容响应失败：{error}"),
                            );
                        }
                    };
                    let raw_content = parsed.get("content").and_then(Value::as_str).unwrap_or("");
                    let encoding = parsed
                        .get("encoding")
                        .and_then(Value::as_str)
                        .unwrap_or("base64");
                    let content = if encoding == "base64" {
                        let compact: String = raw_content
                            .chars()
                            .filter(|character| !character.is_ascii_whitespace())
                            .collect();
                        BASE64_STANDARD
                            .decode(compact.as_bytes())
                            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                            .unwrap_or_else(|_| raw_content.to_string())
                    } else {
                        raw_content.to_string()
                    };
                    Json(json!({
                        "file_name": parsed
                            .get("file_name")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .unwrap_or_else(|| file_path.rsplit('/').next().unwrap_or(file_path)),
                        "file_path": parsed
                            .get("file_path")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .unwrap_or(file_path),
                        "ref": target_ref,
                        "last_commit_id": parsed.get("last_commit_id").and_then(Value::as_str).unwrap_or(""),
                        "content": content
                    }))
                    .into_response()
                }
                Ok(response)
                    if response.status() == StatusCode::UNAUTHORIZED
                        || response.status() == StatusCode::FORBIDDEN =>
                {
                    error_response(
                        StatusCode::BAD_REQUEST,
                        "GitLab Access Token 认证失败或缺少 read_api 权限。",
                    )
                }
                Ok(response) if response.status() == StatusCode::NOT_FOUND => error_response(
                    StatusCode::NOT_FOUND,
                    format!("GitLab 文件 {file_path} 不存在。"),
                ),
                Ok(response) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "读取 GitLab 文件 {file_path} 失败（HTTP {}）。",
                        response.status().as_u16()
                    ),
                ),
                Err(error) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("连接 GitLab 读取文件失败：{error}"),
                ),
            }
        }
        ("gitlab.repositories", "compare_commits") => {
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            if token.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。",
                );
            }
            let encoded = resolve_repository_identifier(&payload);
            if encoded.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "缺少目标 GitLab 仓库标识（repository_id、project_path 或 repo_url）。",
                );
            }
            let from_reference = payload.get("from").and_then(Value::as_str).unwrap_or("").trim();
            let to_reference = payload.get("to").and_then(Value::as_str).unwrap_or("").trim();
            if from_reference.is_empty() || to_reference.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "缺少 from 或 to 对比引用参数。");
            }
            match state
                .http_client
                .get(format!(
                    "{base_url}/api/v4/projects/{encoded}/repository/compare"
                ))
                .header("PRIVATE-TOKEN", &token)
                .query(&[("from", from_reference), ("to", to_reference)])
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => match response.json::<Value>().await
                {
                    Ok(parsed) => Json(parsed).into_response(),
                    Err(error) => error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("解析 GitLab 提交对比响应失败：{error}"),
                    ),
                },
                Ok(response)
                    if response.status() == StatusCode::UNAUTHORIZED
                        || response.status() == StatusCode::FORBIDDEN =>
                {
                    error_response(
                        StatusCode::BAD_REQUEST,
                        "GitLab Access Token 认证失败或缺少 read_api 权限。",
                    )
                }
                Ok(response) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("对比 GitLab 提交失败（HTTP {}）。", response.status().as_u16()),
                ),
                Err(error) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("连接 GitLab 对比提交失败：{error}"),
                ),
            }
        }
        ("gitlab.repositories", "create_merge_request") => {
            let (base_url, token) =
                match resolve_gitlab_credentials_with_context(&state, &payload, None).await {
                    Ok(pair) => pair,
                    Err(error) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
                };
            if token.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。",
                );
            }
            let encoded = resolve_repository_identifier(&payload);
            if encoded.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "缺少目标 GitLab 仓库标识（repository_id、project_path 或 repo_url）。",
                );
            }
            let raw_target = payload
                .get("target_branch")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let target_branch = if raw_target.is_empty() {
                match resolve_repository_default_branch(&state, &base_url, &token, &encoded).await {
                    Ok(branch) => branch,
                    Err((status, message)) => return error_response(status, message),
                }
            } else {
                raw_target.to_string()
            };
            let url = format!("{base_url}/api/v4/projects/{encoded}/merge_requests");
            let request_body = json!({
                "source_branch": payload.get("source_branch").and_then(Value::as_str).unwrap_or(""),
                "target_branch": target_branch,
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
                Ok(response) if response.status().is_success() => match response.json::<Value>().await
                {
                    Ok(parsed) => Json(parsed).into_response(),
                    Err(error) => error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("解析 GitLab 创建 MR 响应失败：{error}"),
                    ),
                },
                Ok(response) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("GitLab 创建 MR 失败（HTTP {}）。", response.status().as_u16()),
                ),
                Err(error) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("请求 GitLab 失败：{error}"),
                ),
            }
        }
        ("gitlab.oauth", "list_accounts") => list_accounts(State(state), headers).await,
        ("gitlab.oauth", "is_user_bound") => {
            let user_id = payload
                .get("user_id")
                .and_then(parse_project_id_value)
                .or_else(|| caller_user_id_optional(&headers));
            let project_id = payload
                .get("project_id")
                .or_else(|| payload.get("project"))
                .and_then(parse_project_id_value);
            let Some(user_id) = user_id else {
                return Json(json!({ "bound": false })).into_response();
            };
            match load_user_identity(&state, user_id, project_id).await {
                Ok(found) => Json(json!({ "bound": found.is_some() })).into_response(),
                Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
            }
        }
        ("gitlab.oauth", "get_access_token") => {
            let user_id = payload
                .get("user_id")
                .and_then(parse_project_id_value)
                .or_else(|| caller_user_id_optional(&headers));
            let project_id = payload
                .get("project_id")
                .or_else(|| payload.get("project"))
                .and_then(parse_project_id_value);
            let Some(user_id) = user_id else {
                return error_response(StatusCode::BAD_REQUEST, "缺少 user_id 参数。");
            };
            match resolve_user_gitlab_access_token(&state, user_id, project_id).await {
                Ok(token_info) => Json(json!({
                    "base_url": token_info.base_url,
                    "access_token": token_info.access_token,
                    "scope": token_info.scope,
                    "token_type": token_info.token_type,
                    "expires_at": if token_info.expires_at.is_empty() { Value::Null } else { json!(token_info.expires_at) },
                    "gitlab_user_id": token_info.gitlab_user_id,
                    "gitlab_username": token_info.gitlab_username,
                    "gitlab_email": token_info.gitlab_email
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ("gitlab.oauth", "build_auth_environment") => {
            let user_id = payload
                .get("user_id")
                .and_then(parse_project_id_value)
                .or_else(|| caller_user_id_optional(&headers));
            let project_id = payload
                .get("project_id")
                .or_else(|| payload.get("project"))
                .and_then(parse_project_id_value);
            let Some(user_id) = user_id else {
                return error_response(StatusCode::BAD_REQUEST, "缺少 user_id 参数。");
            };
            match resolve_user_gitlab_access_token(&state, user_id, project_id).await {
                Ok(token_info) => Json(build_auth_environment_map(&token_info)).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            format!("未知 GitLab 跨插件服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::engine::general_purpose::URL_SAFE;
    use tower::ServiceExt;

    async fn read_json_body(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn spawn_router(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{address}")
    }

    fn build_mock_crypto_host_router(secret_key: [u8; 32]) -> Router {
        Router::new()
            .route(
                "/_internal/host/crypto/encrypt",
                post(move |Json(body): Json<Value>| async move {
                    let plaintext = body.get("plaintext").and_then(Value::as_str).unwrap_or("");
                    let ciphertext = fernet_encrypt_with_key(plaintext, &secret_key).unwrap();
                    Json(json!({ "ciphertext": ciphertext }))
                }),
            )
            .route(
                "/_internal/host/crypto/decrypt",
                post(move |Json(body): Json<Value>| async move {
                    let ciphertext = body.get("ciphertext").and_then(Value::as_str).unwrap_or("");
                    match fernet_decrypt_with_key(ciphertext, &secret_key) {
                        Ok(plaintext) => Json(json!({ "plaintext": plaintext })).into_response(),
                        Err(error) => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "detail": error })),
                        )
                            .into_response(),
                    }
                }),
            )
    }

    #[test]
    fn evaluates_push_event_and_verifies_webhook_secret() {
        assert!(verify_gitlab_secret("secret-token-123", "secret-token-123").is_ok());
        assert!(verify_gitlab_secret("secret-token-123", "wrong").is_err());
        assert!(verify_gitlab_secret("", "anything").is_err());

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

    #[test]
    fn percent_encodes_urls_and_decodes_non_ascii_usernames() {
        assert_eq!(encode_project_path("group/sub/repo"), "group%2Fsub%2Frepo");
        assert_eq!(encode_project_path("/group/repo/"), "group%2Frepo");
        assert_eq!(
            percent_encode_path_segment("dir/sub dir/file#1?v=2.txt"),
            "dir%2Fsub%20dir%2Ffile%231%3Fv%3D2.txt"
        );
        assert_eq!(
            percent_encode_path_segment("feature/branch/../escape"),
            "feature%2Fbranch%2F..%2Fescape"
        );
        assert_eq!(
            percent_decode_header_value("%E6%9E%97%E7%BA%AF%E6%9D%B0"),
            "林纯杰"
        );
        assert_eq!(percent_decode_header_value("alice"), "alice");
        assert_eq!(percent_decode_header_value("alice%20smith"), "alice smith");
    }

    #[test]
    fn signed_oauth_state_roundtrips_and_rejects_tampering_or_expiry() {
        let secret = "unit-test-state-secret-key";
        let token = create_signed_oauth_state(secret, 42, 7, 600).unwrap();
        let now_timestamp = Utc::now().timestamp();

        let verified = verify_signed_oauth_state(secret, &token, Some(42), now_timestamp).unwrap();
        assert_eq!(verified.user_id, 42);
        assert_eq!(verified.project_id, 7);

        assert!(verify_signed_oauth_state(secret, &token, Some(99), now_timestamp).is_err());
        assert!(verify_signed_oauth_state("wrong-secret", &token, Some(42), now_timestamp).is_err());
        assert!(verify_signed_oauth_state(secret, &token, Some(42), now_timestamp + 700).is_err());

        let tampered = format!("{token}x");
        assert!(verify_signed_oauth_state(secret, &tampered, Some(42), now_timestamp).is_err());
    }

    #[test]
    fn local_fernet_encryption_key_roundtrips_and_rejects_invalid_key() {
        let raw_bytes = [0x42u8; 32];
        let encoded_key = URL_SAFE.encode(raw_bytes);
        let parsed = parse_fernet_key(&encoded_key).unwrap();
        assert_eq!(parsed, raw_bytes);

        let encrypted = fernet_encrypt_with_key("glpat-oauth-secret-value", &parsed).unwrap();
        assert!(encrypted.starts_with("gAAAAA"));
        let decrypted = fernet_decrypt_with_key(&encrypted, &parsed).unwrap();
        assert_eq!(decrypted, "glpat-oauth-secret-value");

        let wrong_key = [0x11u8; 32];
        assert!(fernet_decrypt_with_key(&encrypted, &wrong_key).is_err());
        assert!(parse_fernet_key("not-a-valid-fernet-key").is_err());
    }

    #[test]
    fn evaluates_all_five_triggers_with_prefix_globs_filters_and_secret() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Gitlab-Token".to_string(), "hook-secret-123".to_string());

        let push_config = json!({
            "secret": "hook-secret-123",
            "repository_id": 42,
            "branch_patterns": ["main", "release/*"],
            "branch_exclude_patterns": ["release/wip-*"],
            "path_include_patterns": ["Assets/**"],
            "path_exclude_patterns": ["Assets/**/*.md"],
            "author_patterns": ["alice", "*@example.com"],
            "commit_message_pattern": "^(feat|fix):",
            "ignore_branch_delete": true,
            "ignore_skip_ci": true
        });
        let push_payload = json!({
            "object_kind": "push",
            "ref": "refs/heads/release/1.2",
            "before": "1111111111111111111111111111111111111111",
            "after": "abcdef1234567890abcdef1234567890abcdef12",
            "user_name": "Alice",
            "user_username": "alice",
            "user_email": "alice@example.com",
            "project": {
                "id": 42,
                "name": "game-client",
                "path_with_namespace": "core/game-client",
                "git_http_url": "https://gitlab.example.com/core/game-client.git"
            },
            "commits": [
                {
                    "message": "feat: update player controller",
                    "added": ["Assets/Scripts/Player.cs"],
                    "modified": [],
                    "removed": [],
                    "url": "https://gitlab.example.com/core/game-client/-/commit/abcdef12"
                }
            ],
            "total_commits_count": 1
        });

        let matched_prefixed =
            evaluate_trigger("gitlab.push", &headers, &push_payload, &push_config).unwrap();
        assert_eq!(matched_prefixed["matched"], json!(true));
        assert_eq!(matched_prefixed["outputs"]["branch"], json!("release/1.2"));
        assert_eq!(matched_prefixed["outputs"]["commit_short_sha"], json!("abcdef12"));
        assert_eq!(
            matched_prefixed["outputs"]["changed_files"],
            json!(["Assets/Scripts/Player.cs"])
        );
        assert_eq!(matched_prefixed["outputs"]["repo_path"], json!("core/game-client"));

        let matched_plain =
            evaluate_trigger("push", &headers, &push_payload, &push_config).unwrap();
        assert_eq!(matched_plain["matched"], json!(true));

        let mut wrong_headers = BTreeMap::new();
        wrong_headers.insert("X-Gitlab-Token".to_string(), "wrong-secret".to_string());
        assert!(evaluate_trigger("gitlab.push", &wrong_headers, &push_payload, &push_config).is_err());

        let mut skip_ci_payload = push_payload.clone();
        skip_ci_payload["commits"][0]["message"] = json!("feat: update [skip ci]");
        let skip_ci_result =
            evaluate_trigger("gitlab.push", &headers, &skip_ci_payload, &push_config).unwrap();
        assert_eq!(skip_ci_result["matched"], json!(false));

        let mut excluded_only_payload = push_payload.clone();
        excluded_only_payload["commits"][0]["added"] = json!(["Assets/Docs/README.md"]);
        let excluded_result =
            evaluate_trigger("gitlab.push", &headers, &excluded_only_payload, &push_config).unwrap();
        assert_eq!(excluded_result["matched"], json!(false));

        let mut delete_branch_payload = push_payload.clone();
        delete_branch_payload["after"] = json!(ZERO_COMMIT_SHA);
        let deleted_result =
            evaluate_trigger("gitlab.push", &headers, &delete_branch_payload, &push_config).unwrap();
        assert_eq!(deleted_result["matched"], json!(false));

        let mr_config = json!({
            "actions": ["open", "update"],
            "source_branch_patterns": ["fix/*"],
            "target_branch_patterns": ["main"],
            "label_patterns": ["urgent"],
            "skip_draft": true,
            "only_code_changes_on_update": true
        });
        let mr_payload = json!({
            "object_kind": "merge_request",
            "user": { "name": "Bob", "username": "bob" },
            "project": { "id": 42, "name": "game-client", "path_with_namespace": "core/game-client" },
            "object_attributes": {
                "id": 999,
                "iid": 15,
                "action": "update",
                "state": "opened",
                "title": "Fix combat sync",
                "description": "Fixes sync",
                "source_branch": "fix/combat",
                "target_branch": "main",
                "draft": false,
                "oldrev": "111111",
                "last_commit": { "id": "222222" },
                "url": "https://gitlab.example.com/core/game-client/-/merge_requests/15"
            },
            "labels": [{ "title": "urgent" }]
        });
        let mr_result = evaluate_trigger("gitlab.merge_request", &headers, &mr_payload, &mr_config).unwrap();
        assert_eq!(mr_result["matched"], json!(true));
        assert_eq!(mr_result["outputs"]["mr_iid"], json!(15));
        assert_eq!(mr_result["outputs"]["last_commit_sha"], json!("222222"));

        let mut draft_mr = mr_payload.clone();
        draft_mr["object_attributes"]["draft"] = json!(true);
        assert_eq!(
            evaluate_trigger("merge_request", &headers, &draft_mr, &mr_config).unwrap()["matched"],
            json!(false)
        );

        let mut no_code_mr = mr_payload.clone();
        no_code_mr["object_attributes"]["oldrev"] = json!("");
        assert_eq!(
            evaluate_trigger("merge_request", &headers, &no_code_mr, &mr_config).unwrap()["matched"],
            json!(false)
        );

        let tag_config = json!({
            "tag_patterns": ["v*"],
            "tag_exclude_patterns": ["*-alpha"],
            "ignore_tag_delete": true
        });
        let tag_payload = json!({
            "object_kind": "tag_push",
            "ref": "refs/tags/v1.5.0",
            "after": "1234567890abcdef",
            "message": "Release 1.5.0",
            "user_name": "Alice",
            "user_username": "alice",
            "project": { "id": 42, "name": "repo" }
        });
        let tag_result = evaluate_trigger("gitlab.tag_push", &headers, &tag_payload, &tag_config).unwrap();
        assert_eq!(tag_result["matched"], json!(true));
        assert_eq!(tag_result["outputs"]["tag_name"], json!("v1.5.0"));
        assert_eq!(tag_result["outputs"]["commit_short_sha"], json!("12345678"));

        let mut alpha_tag = tag_payload.clone();
        alpha_tag["ref"] = json!("refs/tags/v1.5.0-alpha");
        assert_eq!(
            evaluate_trigger("tag_push", &headers, &alpha_tag, &tag_config).unwrap()["matched"],
            json!(false)
        );

        let pipeline_config = json!({
            "statuses": ["success"],
            "ref_patterns": ["main"],
            "sources": ["push"]
        });
        let pipeline_payload = json!({
            "object_kind": "pipeline",
            "user": { "username": "ci-bot" },
            "object_attributes": {
                "id": 777,
                "status": "success",
                "ref": "main",
                "tag": false,
                "sha": "abc123",
                "source": "push",
                "duration": 120,
                "url": "https://gitlab.example.com/pipelines/777"
            },
            "project": { "id": 42, "name": "repo" }
        });
        let pipeline_result =
            evaluate_trigger("gitlab.pipeline", &headers, &pipeline_payload, &pipeline_config).unwrap();
        assert_eq!(pipeline_result["matched"], json!(true));
        assert_eq!(pipeline_result["outputs"]["pipeline_id"], json!(777));
        assert_eq!(pipeline_result["outputs"]["trigger_user"], json!("ci-bot"));

        let mut failed_pipeline = pipeline_payload.clone();
        failed_pipeline["object_attributes"]["status"] = json!("failed");
        assert_eq!(
            evaluate_trigger("pipeline", &headers, &failed_pipeline, &pipeline_config).unwrap()["matched"],
            json!(false)
        );

        let release_config = json!({
            "actions": ["create"],
            "tag_patterns": ["v*"]
        });
        let release_payload = json!({
            "object_kind": "release",
            "action": "create",
            "name": "v1.5.0",
            "tag": "v1.5.0",
            "description": "Changelog",
            "url": "https://gitlab.example.com/releases/v1.5.0",
            "released_at": "2026-01-01T00:00:00Z",
            "commit": { "id": "deadbeef" },
            "project": { "id": 42, "name": "repo" }
        });
        let release_result =
            evaluate_trigger("gitlab.release", &headers, &release_payload, &release_config).unwrap();
        assert_eq!(release_result["matched"], json!(true));
        assert_eq!(release_result["outputs"]["release_name"], json!("v1.5.0"));
        assert_eq!(release_result["outputs"]["commit_sha"], json!("deadbeef"));
    }

    #[tokio::test]
    async fn config_handler_splits_encrypts_preserves_clears_and_masks_secrets() {
        let host_url = spawn_router(build_mock_crypto_host_router([0x77u8; 32])).await;
        let state = Arc::new(GitLabPluginState::with_pg(None, host_url, None));
        let service = build_service(state);

        let split_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/project/validate_and_split")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "raw_config": {
                                "base_url": "https://git.gem.io///",
                                "client_id": "cid-1",
                                "client_secret": "super-secret-value",
                                "access_token": "glpat-secret-token-123",
                                "webhook_secret": "whsec-987654321",
                                "redirect_uri": "https://tn.example.com/auth/gitlab/callback"
                            },
                            "existing_config": {},
                            "existing_secrets": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(split_response.status(), StatusCode::OK);
        let split_json = read_json_body(split_response).await;
        assert_eq!(split_json["config"]["base_url"], json!("https://git.gem.io"));
        assert!(split_json["config"].get("access_token").is_none());
        assert!(split_json["config"].get("client_secret").is_none());
        assert!(split_json["config"].get("webhook_secret").is_none());
        let encrypted_token = split_json["secrets"]["access_token_encrypted"]
            .as_str()
            .unwrap();
        assert!(encrypted_token.starts_with("gAAAAA"));
        assert_ne!(encrypted_token, "glpat-secret-token-123");
        assert!(
            split_json["secrets"]["webhook_secret_encrypted"]
                .as_str()
                .unwrap()
                .starts_with("gAAAAA")
        );

        let serialize_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/project/serialize")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "config": split_json["config"],
                            "secrets": split_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(serialize_response.status(), StatusCode::OK);
        let serialized = read_json_body(serialize_response).await;
        assert_eq!(serialized["config"]["access_token"], json!("glpat-***"));
        assert_eq!(serialized["config"]["has_access_token"], json!(true));
        assert_eq!(serialized["config"]["has_token"], json!(true));
        assert_eq!(serialized["config"]["client_secret"], json!("super-***"));
        assert_eq!(serialized["config"]["has_client_secret"], json!(true));
        assert_eq!(serialized["config"]["webhook_secret"], json!("whsec-***"));
        assert_eq!(serialized["config"]["has_webhook_secret"], json!(true));
        assert_eq!(serialized["config"]["configured"], json!(true));

        let preserve_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/project/validate_and_split")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "raw_config": {
                                "access_token": "glpat-***",
                                "clear_webhook_secret": true
                            },
                            "existing_config": split_json["config"],
                            "existing_secrets": split_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preserve_response.status(), StatusCode::OK);
        let preserved = read_json_body(preserve_response).await;
        assert_eq!(
            preserved["secrets"]["access_token_encrypted"],
            split_json["secrets"]["access_token_encrypted"]
        );
        assert!(preserved["secrets"].get("webhook_secret_encrypted").is_none());

        let after_save_response = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/after_save")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "config": {} }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_save_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn enforces_fail_closed_auth_and_project_rbac_on_endpoints_and_mcp() {
        let mock_gitlab = Router::new()
            .route(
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
            )
            .route(
                "/api/v4/projects/group%2Fapp/repository/commits/feature%2Fabc",
                get(|| async { Json(json!({ "id": "abcdef", "title": "encoded commit" })) }),
            );
        let gitlab_base_url = spawn_router(mock_gitlab).await;

        let gitlab_base_clone = gitlab_base_url.clone();
        let mock_host = Router::new().route(
            "/_internal/host/projects/1/plugins/gitlab/config",
            get(move || {
                let base_url = gitlab_base_clone.clone();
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
        let host_url = spawn_router(mock_host).await;
        let state = Arc::new(GitLabPluginState::with_pg(None, host_url, None));
        let service = build_service(state);

        let unauth_repos = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/gitlab/projects/1/repositories/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_repos.status(), StatusCode::UNAUTHORIZED);

        let reporter_test_token = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/gitlab/projects/1/test-token/")
                    .header("x-tasknexus-user-id", "10")
                    .header("x-tasknexus-role", "REPORTER")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reporter_test_token.status(), StatusCode::FORBIDDEN);

        let maintainer_test_token = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/gitlab/projects/1/test-token/")
                    .header("x-tasknexus-user-id", "10")
                    .header("x-tasknexus-role", "MAINTAINER")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(maintainer_test_token.status(), StatusCode::OK);

        let authed_repos = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/gitlab/projects/1/repositories/")
                    .header("x-tasknexus-user-id", "10")
                    .header("x-tasknexus-username", "%E6%9E%97%E7%BA%AF%E6%9D%B0")
                    .header("x-tasknexus-role", "REPORTER")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed_repos.status(), StatusCode::OK);
        let parsed = read_json_body(authed_repos).await;
        assert_eq!(parsed["repositories"][0]["full_path"], json!("gem-tools/gem-web"));

        let unauth_mcp = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/mcp/gitlab_get_commit/call")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "arguments": {
                                "project_id": 1,
                                "project_path": "group/app",
                                "commit_sha": "feature/abc"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_mcp.status(), StatusCode::UNAUTHORIZED);

        let authed_mcp = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/mcp/gitlab_get_commit/call")
                    .header("x-tasknexus-user-id", "10")
                    .header("x-tasknexus-role", "REPORTER")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "arguments": {
                                "project_id": 1,
                                "project_path": "group/app",
                                "commit_sha": "feature/abc"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed_mcp.status(), StatusCode::OK);
        let commit_json = read_json_body(authed_mcp).await;
        assert_eq!(commit_json["id"], json!("abcdef"));
    }

    #[tokio::test]
    async fn oauth_fails_fast_when_host_crypto_fails_and_refreshes_expired_token_for_resolve_env() {
        let mock_gitlab = Router::new()
            .route(
                "/oauth/token",
                post(|body: String| async move {
                    if body.contains("grant_type=refresh_token") {
                        Json(json!({
                            "access_token": "refreshed-access-token",
                            "refresh_token": "refreshed-refresh-token",
                            "token_type": "bearer",
                            "expires_in": 7200,
                            "scope": "api"
                        }))
                    } else {
                        Json(json!({
                            "access_token": "initial-access-token",
                            "refresh_token": "initial-refresh-token",
                            "token_type": "bearer",
                            "expires_in": 60,
                            "scope": "api read_user"
                        }))
                    }
                }),
            )
            .route(
                "/api/v4/user",
                get(|| async {
                    Json(json!({
                        "id": 777,
                        "username": "dev777",
                        "name": "Dev 777",
                        "email": "dev777@example.com",
                        "avatar_url": "https://git.example.com/a.png",
                        "web_url": "https://git.example.com/dev777"
                    }))
                }),
            );
        let gitlab_base_url = spawn_router(mock_gitlab).await;

        let failing_host_base = gitlab_base_url.clone();
        let failing_host = Router::new()
            .route(
                "/_internal/host/projects/1/plugins/gitlab/config",
                get(move || {
                    let base_url = failing_host_base.clone();
                    async move {
                        Json(json!({
                            "config": {
                                "base_url": base_url,
                                "client_id": "cid-1",
                                "redirect_uri": "https://tn.example.com/api/gitlab/oauth/callback"
                            },
                            "secrets": {
                                "client_secret": "csec-1"
                            }
                        }))
                    }
                }),
            )
            .route(
                "/_internal/host/crypto/encrypt",
                post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": "kms down" }))) }),
            );
        let failing_host_url = spawn_router(failing_host).await;
        let failing_state = Arc::new(
            GitLabPluginState::with_pg(None, failing_host_url, None)
                .with_oauth_encryption_key(None)
                .with_oauth_state_secret("test-state-secret".to_string()),
        );
        let failing_service = build_service(failing_state.clone());
        let state_token =
            create_signed_oauth_state("test-state-secret", 5, 1, 600).unwrap();
        let fail_bind = failing_service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/gitlab/oauth/callback?code=abc&state={}",
                        form_encode_component(&state_token)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fail_bind.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(failing_state.identities.is_empty());

        let ok_host_base = gitlab_base_url.clone();
        let ok_host = build_mock_crypto_host_router([0x55u8; 32]).route(
            "/_internal/host/projects/1/plugins/gitlab/config",
            get(move || {
                let base_url = ok_host_base.clone();
                async move {
                    Json(json!({
                        "config": {
                            "base_url": base_url,
                            "client_id": "cid-1",
                            "redirect_uri": "https://tn.example.com/api/gitlab/oauth/callback"
                        },
                        "secrets": {
                            "client_secret": "csec-1"
                        }
                    }))
                }
            }),
        );
        let ok_host_url = spawn_router(ok_host).await;
        let fernet_key = URL_SAFE.encode([0x33u8; 32]);
        let ok_state = Arc::new(
            GitLabPluginState::with_pg(None, ok_host_url, None)
                .with_oauth_encryption_key(Some(fernet_key))
                .with_oauth_state_secret("shared-state-secret".to_string()),
        );
        let ok_service = build_service(ok_state.clone());

        let callback_state =
            create_signed_oauth_state("shared-state-secret", 5, 1, 600).unwrap();
        let callback_response = ok_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/gitlab/oauth/callback?code=code-123&state={}",
                        form_encode_component(&callback_state)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(callback_response.status(), StatusCode::OK);

        let resolve_response = ok_service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/third_party_accounts/resolve_env")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "provider": "gitlab",
                            "user_id": 5,
                            "project_id": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve_response.status(), StatusCode::OK);
        let resolved = read_json_body(resolve_response).await;
        assert_eq!(resolved["bound"], json!(true));
        assert_eq!(resolved["env"]["AUTH_GITLAB_TOKEN"], json!("refreshed-access-token"));
        assert_eq!(resolved["env"]["AUTH_GITLAB_ACCESS_TOKEN"], json!("refreshed-access-token"));
        assert_eq!(resolved["env"]["AUTH_GITLAB_USERNAME"], json!("dev777"));
        assert_eq!(resolved["env"]["AUTH_GITLAB_EMAIL"], json!("dev777@example.com"));
        assert_eq!(resolved["env"]["AUTH_GITLAB_BASE_URL"], json!(gitlab_base_url));
        assert!(resolved["env"].get("AUTH_GITLAB_REFRESH_TOKEN").is_none());

        let stored = ok_state.identities.get(&(5, 1)).unwrap();
        let stored_access = stored.extra["access_token_encrypted"].as_str().unwrap();
        assert!(stored_access.starts_with("gAAAAA"));
        assert_ne!(stored_access, "refreshed-access-token");
    }

    #[tokio::test]
    async fn syncs_and_cleans_up_gitlab_hooks_and_resolves_default_branch_and_propagates_errors() {
        let mock_gitlab = Router::new()
            .route(
                "/api/v4/projects/42/hooks",
                post(|Json(body): Json<Value>| async move {
                    assert_eq!(body["push_events"], json!(true));
                    assert_eq!(body["merge_requests_events"], json!(false));
                    (StatusCode::CREATED, Json(json!({ "id": 819 })))
                }),
            )
            .route(
                "/api/v4/projects/42/hooks/819",
                axum::routing::delete(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/api/v4/projects/org%2Frepo",
                get(|| async { Json(json!({ "id": 42, "default_branch": "develop" })) }),
            )
            .route(
                "/api/v4/projects/org%2Frepo/repository/files/docs%2Freadme.md",
                get(|Query(query): Query<HashMap<String, String>>| async move {
                    assert_eq!(query.get("ref").map(String::as_str), Some("develop"));
                    Json(json!({
                        "file_name": "readme.md",
                        "file_path": "docs/readme.md",
                        "encoding": "base64",
                        "content": BASE64_STANDARD.encode("hello gitlab"),
                        "last_commit_id": "abc123"
                    }))
                }),
            )
            .route(
                "/api/v4/projects/org%2Fbroken/repository/branches",
                get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "message": "boom" }))) }),
            )
            .route(
                "/api/v4/projects/org%2Frepo/pipeline",
                post(|Json(body): Json<Value>| async move {
                    assert_eq!(body["ref"], json!("develop"));
                    assert_eq!(body["variables"][0]["key"], json!("DEPLOY_ENV"));
                    assert_eq!(body["variables"][0]["value"], json!("staging"));
                    (StatusCode::CREATED, Json(json!({ "id": 321, "status": "pending" })))
                }),
            );
        let gitlab_base_url = spawn_router(mock_gitlab).await;

        let base_clone = gitlab_base_url.clone();
        let mock_host = Router::new().route(
            "/_internal/host/projects/1/plugins/gitlab/config",
            get(move || {
                let base_url = base_clone.clone();
                async move {
                    Json(json!({
                        "config": { "base_url": base_url },
                        "secrets": { "access_token": "glpat-api-token" }
                    }))
                }
            }),
        );
        let host_url = spawn_router(mock_host).await;
        let state = Arc::new(GitLabPluginState::with_pg(None, host_url, None));
        let service = build_service(state);

        let sync_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.push/sync_external")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "callback_url": "https://tasknexus.example.com/api/workflows/triggers/tok/webhook/",
                            "secret": "webhook-secret",
                            "config": { "repository_id": 42, "enable_ssl_verification": true },
                            "external_state": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sync_response.status(), StatusCode::OK);
        let synced = read_json_body(sync_response).await;
        assert_eq!(synced["hook_id"], json!(819));
        assert_eq!(synced["sync_status"], json!("synced"));

        let cleanup_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.push/cleanup_external")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "external_state": { "hook_id": 819, "repository_id": 42 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cleanup_response.status(), StatusCode::OK);

        let file_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/gitlab.repositories/call")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "get_file_content",
                            "payload": {
                                "project_id": 1,
                                "project_path": "org/repo",
                                "file_path": "docs/readme.md"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(file_response.status(), StatusCode::OK);
        let file_json = read_json_body(file_response).await;
        assert_eq!(file_json["ref"], json!("develop"));
        assert_eq!(file_json["content"], json!("hello gitlab"));

        let branches_error = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/gitlab.repositories/call")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "list_branches",
                            "payload": {
                                "project_id": 1,
                                "project_path": "org/broken"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(branches_error.status(), StatusCode::BAD_GATEWAY);

        let pipeline_component = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/components/gitlab_trigger_pipeline/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "inputs": {
                                "project_path": "org/repo",
                                "variables": { "DEPLOY_ENV": "staging" }
                            },
                            "context": {
                                "project_id": 1
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pipeline_component.status(), StatusCode::OK);
        let pipeline_json = read_json_body(pipeline_component).await;
        assert_eq!(pipeline_json["id"], json!(321));
    }

    #[test]
    fn validates_trigger_configs_and_host_matching_and_path_globs() {
        assert!(is_same_gitlab_host(
            "http://git.gem.io/fir/main.git",
            "https://git.gem.io"
        ));
        assert!(is_same_gitlab_host(
            "https://git.gem.io:443/fir/main",
            "http://git.gem.io:80"
        ));
        assert!(!is_same_gitlab_host(
            "https://git.gem.io:8443/fir/main",
            "https://git.gem.io"
        ));
        assert!(!is_same_gitlab_host(
            "https://github.com/org/repo.git",
            "https://git.gem.io"
        ));

        assert!(matches_path_glob("Assets/Scripts/Player.cs", "Assets/**"));
        assert!(matches_path_glob("src/a/b/index.ts", "src/**/*.ts"));
        assert!(matches_path_glob("src/index.ts", "src/**/*.ts"));
        assert!(!matches_path_glob("src/index.rs", "src/**/*.ts"));
        assert!(matches_path_glob("docs/guide.md", "*.md"));

        assert_eq!(normalize_trigger_key("gitlab.push").unwrap(), "push");
        assert_eq!(
            normalize_trigger_key("gitlab.merge_request").unwrap(),
            "merge_request"
        );
        assert_eq!(normalize_trigger_key("tag_push").unwrap(), "tag_push");
        assert_eq!(normalize_trigger_key("gitlab.pipeline").unwrap(), "pipeline");
        assert_eq!(normalize_trigger_key("release").unwrap(), "release");
        assert!(normalize_trigger_key("gitlab.unknown").is_err());

        assert!(
            validate_trigger_config("gitlab.push", &json!({ "commit_message_pattern": "[invalid" }))
                .is_err()
        );
        assert!(
            validate_trigger_config("merge_request", &json!({ "actions": ["invalid_action"] }))
                .is_err()
        );
        assert!(
            validate_trigger_config("pipeline", &json!({ "statuses": ["bogus"] })).is_err()
        );
        assert!(
            validate_trigger_config("release", &json!({ "actions": ["publish"] })).is_err()
        );
        let normalized_mr = validate_trigger_config("gitlab.merge_request", &json!({})).unwrap();
        assert_eq!(normalized_mr["actions"], json!(["open", "update"]));
        assert_eq!(normalized_mr["skip_draft"], json!(true));
        assert_eq!(normalized_mr["only_code_changes_on_update"], json!(true));
    }

    #[tokio::test]
    async fn verifies_trigger_http_endpoints_hook_update_and_readiness() {
        let mock_gitlab = Router::new()
            .route(
                "/api/v4/projects/42/hooks/500",
                axum::routing::put(|Json(body): Json<Value>| async move {
                    assert_eq!(body["merge_requests_events"], json!(true));
                    assert_eq!(body["push_events"], json!(false));
                    Json(json!({ "id": 500 }))
                }),
            )
            .route(
                "/api/v4/projects/42/hooks/999",
                axum::routing::put(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/api/v4/projects/42/hooks",
                post(|| async { (StatusCode::CREATED, Json(json!({ "id": 1001 }))) }),
            );
        let gitlab_base_url = spawn_router(mock_gitlab).await;

        let base_clone = gitlab_base_url.clone();
        let mock_host = Router::new()
            .route(
                "/_internal/host/projects/1/plugins/gitlab/config",
                get(move || {
                    let base_url = base_clone.clone();
                    async move {
                        Json(json!({
                            "config": { "base_url": base_url },
                            "secrets": { "access_token": "glpat-api" }
                        }))
                    }
                }),
            )
            .route(
                "/_internal/host/projects/2/plugins/gitlab/config",
                get(|| async {
                    Json(json!({
                        "config": { "base_url": "https://gitlab.example.com" },
                        "secrets": {}
                    }))
                }),
            );
        let host_url = spawn_router(mock_host).await;
        let state = Arc::new(GitLabPluginState::with_pg(None, host_url, None));
        let service = build_service(state);

        let handle_unauthorized = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.push/handle")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "headers": { "x-gitlab-token": "wrong" },
                            "body": { "object_kind": "push" },
                            "config": { "secret": "expected" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(handle_unauthorized.status(), StatusCode::UNAUTHORIZED);

        let validate_bad = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.push/validate_config")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "config": { "commit_message_pattern": "(unclosed" } }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_bad.status(), StatusCode::BAD_REQUEST);

        let update_existing = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.merge_request/sync_external")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "callback_url": "https://tn.example.com/webhook",
                            "secret": "sec",
                            "config": { "repository_id": 42 },
                            "external_state": { "hook_id": 500, "repository_id": 42 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_existing.status(), StatusCode::OK);
        assert_eq!(read_json_body(update_existing).await["hook_id"], json!(500));

        let recreate_after_404 = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/tag_push/sync_external")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": 1,
                            "callback_url": "https://tn.example.com/webhook",
                            "secret": "sec",
                            "config": { "repository_id": 42 },
                            "external_state": { "hook_id": 999, "repository_id": 42 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(recreate_after_404.status(), StatusCode::OK);
        assert_eq!(read_json_body(recreate_after_404).await["hook_id"], json!(1001));

        let ready_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/gitlab.push/readiness")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "project_id": 1 }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_response.status(), StatusCode::OK);
        assert_eq!(read_json_body(ready_response).await["ready"], json!(true));

        let not_ready_response = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_internal/triggers/gitlab.push/readiness?project_id=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_ready_response.status(), StatusCode::OK);
        let not_ready_json = read_json_body(not_ready_response).await;
        assert_eq!(not_ready_json["ready"], json!(false));
        assert!(!not_ready_json["message"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn components_support_context_project_id_and_optional_fields_and_config_fails_fast_on_encrypt_error() {
        let mock_gitlab = Router::new()
            .route(
                "/api/v4/projects/team%2Fservice",
                get(|| async { Json(json!({ "id": 88, "default_branch": "master" })) }),
            )
            .route(
                "/api/v4/projects/team%2Fservice/repository/tags",
                post(|Json(body): Json<Value>| async move {
                    assert_eq!(body["tag_name"], json!("v2.0.0"));
                    assert_eq!(body["ref"], json!("master"));
                    assert_eq!(body["message"], json!("Release 2.0"));
                    assert_eq!(body["release_description"], json!("Notes"));
                    (StatusCode::CREATED, Json(json!({ "name": "v2.0.0" })))
                }),
            )
            .route(
                "/api/v4/projects/team%2Fservice/merge_requests",
                post(|Json(body): Json<Value>| async move {
                    assert_eq!(body["source_branch"], json!("feat/x"));
                    assert_eq!(body["target_branch"], json!("master"));
                    assert_eq!(body["title"], json!("Draft: Add feature X"));
                    assert_eq!(body["labels"], json!("backend,urgent"));
                    assert_eq!(body["remove_source_branch"], json!(true));
                    assert_eq!(body["squash"], json!(true));
                    (StatusCode::CREATED, Json(json!({ "iid": 12, "title": body["title"] })))
                }),
            )
            .route(
                "/api/v4/projects/team%2Fservice/repository/tree",
                get(|| async { (StatusCode::BAD_GATEWAY, Json(json!({ "message": "upstream" }))) }),
            )
            .route(
                "/api/v4/projects/team%2Fservice/repository/compare",
                get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "message": "err" }))) }),
            );
        let gitlab_base_url = spawn_router(mock_gitlab).await;

        let base_clone = gitlab_base_url.clone();
        let mock_host = Router::new()
            .route(
                "/_internal/host/projects/3/plugins/gitlab/config",
                get(move || {
                    let base_url = base_clone.clone();
                    async move {
                        Json(json!({
                            "config": { "base_url": base_url },
                            "secrets": { "access_token": "glpat-comp" }
                        }))
                    }
                }),
            )
            .route(
                "/_internal/host/crypto/encrypt",
                post(|| async {
                    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": "fail" })))
                }),
            );
        let host_url = spawn_router(mock_host).await;
        let state = Arc::new(GitLabPluginState::with_pg(None, host_url, None));
        let service = build_service(state);

        let tag_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/components/gitlab_create_tag/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "inputs": {
                                "project_path": "team/service",
                                "tag_name": "v2.0.0",
                                "message": "Release 2.0",
                                "release_description": "Notes"
                            },
                            "context": { "project_id": 3 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tag_response.status(), StatusCode::OK);

        let mr_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/components/gitlab_create_merge_request/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "inputs": {
                                "project_path": "team/service",
                                "source_branch": "feat/x",
                                "title": "Add feature X",
                                "draft": true,
                                "labels": ["backend", "urgent"],
                                "remove_source_branch": true,
                                "squash": true
                            },
                            "context": { "project_id": 3 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mr_response.status(), StatusCode::OK);

        let tree_error = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/gitlab.repositories/call")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "list_tree",
                            "payload": { "project_id": 3, "project_path": "team/service" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tree_error.status(), StatusCode::BAD_GATEWAY);

        let compare_error = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/gitlab.repositories/call")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "compare_commits",
                            "payload": {
                                "project_id": 3,
                                "project_path": "team/service",
                                "from": "main",
                                "to": "feat/x"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(compare_error.status(), StatusCode::BAD_GATEWAY);

        let encrypt_fail = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "base_url": "https://git.gem.io",
                                "access_token": "glpat-must-not-be-plaintext"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(encrypt_fail.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn manifest_declares_complete_permissions_triggers_components_mcp_and_providers() {
        let raw = include_str!("../plugin.json");
        let manifest: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(manifest["id"], json!("gitlab"));
        assert!(!manifest["permissions"].as_object().unwrap().is_empty());
        assert!(!manifest["permission_groups"].as_array().unwrap().is_empty());
        assert_eq!(manifest["services"], json!(["gitlab.oauth", "gitlab.repositories"]));
        assert_eq!(manifest["components"].as_array().unwrap().len(), 3);
        assert_eq!(manifest["mcp_tools"].as_array().unwrap().len(), 3);
        assert_eq!(manifest["third_party_account_providers"].as_array().unwrap().len(), 1);

        let triggers = manifest["triggers"].as_array().unwrap();
        assert_eq!(triggers.len(), 5);
        for trigger in triggers {
            assert!(trigger["config_schema"]["properties"].is_object());
            assert!(trigger["outputs_schema"]["properties"].is_object());
        }
    }

    #[tokio::test]
    async fn rejects_replayed_oauth_state_and_handles_unconfigured_or_unbound_resolve_env() {
        let mock_host = Router::new()
            .route(
                "/_internal/host/projects/10/plugins/gitlab/config",
                get(|| async { Json(json!({ "config": {}, "secrets": {} })) }),
            )
            .route(
                "/_internal/host/projects/11/plugins/gitlab/config",
                get(|| async {
                    Json(json!({
                        "config": {
                            "base_url": "https://gitlab.example.com",
                            "client_id": "cid",
                            "redirect_uri": "https://tn.example.com/auth/gitlab/callback"
                        },
                        "secrets": { "client_secret": "csec" }
                    }))
                }),
            );
        let host_url = spawn_router(mock_host).await;
        let state = Arc::new(
            GitLabPluginState::with_pg(None, host_url, None)
                .with_oauth_state_secret("replay-test-secret".to_string()),
        );

        let token = create_signed_oauth_state("replay-test-secret", 7, 11, 600).unwrap();
        let first = consume_oauth_state_token(&state, &token, Some(7)).unwrap();
        assert_eq!(first.project_id, 11);
        assert!(consume_oauth_state_token(&state, &token, Some(7)).is_err());

        let service = build_service(state);
        let unconfigured = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/third_party_accounts/resolve_env")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "provider": "gitlab", "user_id": 7, "project_id": 10 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unconfigured.status(), StatusCode::BAD_REQUEST);
        assert_eq!(read_json_body(unconfigured).await["configured"], json!(false));

        let unbound = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/third_party_accounts/resolve_env")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "provider": "gitlab", "user_id": 7, "project_id": 11 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unbound.status(), StatusCode::BAD_REQUEST);
        let unbound_json = read_json_body(unbound).await;
        assert_eq!(unbound_json["configured"], json!(true));
        assert_eq!(unbound_json["bound"], json!(false));

        let status_check = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/third_party_accounts/status")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "user_id": 7, "project_id": 11 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_check.status(), StatusCode::OK);
        let status_json = read_json_body(status_check).await;
        assert_eq!(status_json["configured"], json!(true));
        assert_eq!(status_json["bound"], json!(false));
    }
}
