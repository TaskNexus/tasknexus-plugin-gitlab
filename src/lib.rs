use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use uuid::Uuid;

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

pub struct GitLabPluginState {
    pub data_dir: Option<PathBuf>,
    pub bindings: DashMap<(String, String), GitLabBinding>,
    pub http_client: reqwest::Client,
}

impl Default for GitLabPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl GitLabPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            bindings: DashMap::new(),
            http_client: reqwest::Client::new(),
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
                .map(|arr| {
                    arr.iter()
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
                .map(|arr| {
                    arr.iter()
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

fn encode_project_path(project_path: &str) -> String {
    project_path.replace('/', "%2F")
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
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<GitLabPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "gitlab", "version": "1.5.1" }))
}

fn caller_user_id(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("anonymous")
        .to_string()
}

#[derive(Deserialize)]
struct ProjectQuery {
    project_id: Option<String>,
}

async fn list_accounts(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
) -> Json<Value> {
    let user_id = caller_user_id(&headers);
    let items: Vec<GitLabBinding> = state
        .bindings
        .iter()
        .filter(|entry| entry.user_id == user_id)
        .map(|entry| entry.clone())
        .collect();
    Json(json!({ "items": items }))
}

async fn get_login_url(Query(query): Query<ProjectQuery>) -> Json<Value> {
    let project_id = query.project_id.unwrap_or_default();
    let state_token = Uuid::now_v7().simple().to_string();
    Json(json!({
        "authorize_url": format!("https://gitlab.com/oauth/authorize?response_type=code&state={state_token}"),
        "state": state_token,
        "project_id": project_id
    }))
}

async fn get_status(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Json<Value> {
    let user_id = caller_user_id(&headers);
    let project_id = query.project_id.unwrap_or_default();
    match state.bindings.get(&(user_id, project_id.clone())) {
        Some(binding) => Json(serde_json::to_value(binding.clone()).unwrap()),
        None => Json(json!({
            "project_id": project_id,
            "bound": false,
            "username": "",
            "base_url": "https://gitlab.com"
        })),
    }
}

#[derive(Deserialize)]
struct BindPayload {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    base_url: String,
}

async fn bind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<BindPayload>,
) -> Json<Value> {
    let user_id = caller_user_id(&headers);
    let binding = GitLabBinding {
        project_id: payload.project_id.clone(),
        user_id: user_id.clone(),
        base_url: if payload.base_url.is_empty() {
            "https://gitlab.com".to_string()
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
    Json(serde_json::to_value(binding).unwrap())
}

#[derive(Deserialize)]
struct UnbindPayload {
    project_id: String,
}

async fn unbind_account(
    State(state): State<Arc<GitLabPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<UnbindPayload>,
) -> Json<Value> {
    let user_id = caller_user_id(&headers);
    state.bindings.remove(&(user_id, payload.project_id.clone()));
    Json(json!({
        "message": "已解绑 GitLab 账号",
        "project_id": payload.project_id
    }))
}

#[derive(Deserialize)]
struct TestTokenPayload {
    base_url: Option<String>,
    access_token: Option<String>,
}

async fn test_token(
    State(state): State<Arc<GitLabPluginState>>,
    Path(_project_id): Path<String>,
    Json(payload): Json<TestTokenPayload>,
) -> Response {
    let base_url = payload
        .base_url
        .as_deref()
        .unwrap_or("https://gitlab.com")
        .trim_end_matches('/');
    let token = payload.access_token.as_deref().unwrap_or("");
    if token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "缺少 GitLab 访问令牌" })),
        )
            .into_response();
    }
    let user_url = format!("{base_url}/api/v4/user");
    match state
        .http_client
        .get(&user_url)
        .header("PRIVATE-TOKEN", token)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let user_json: Value = response.json().await.unwrap_or_else(|_| json!({}));
            Json(json!({
                "ok": true,
                "base_url": base_url,
                "username": user_json.get("username").and_then(Value::as_str).unwrap_or(""),
                "repository_count": 0
            }))
            .into_response()
        }
        Ok(response) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "detail": format!("GitLab 鉴权失败（HTTP {}）", response.status().as_u16())
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "detail": format!("连接 GitLab 失败：{error}") })),
        )
            .into_response(),
    }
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
    let base_url = inputs
        .get("base_url")
        .and_then(Value::as_str)
        .unwrap_or("https://gitlab.com")
        .trim_end_matches('/');
    let token = inputs.get("token").and_then(Value::as_str).unwrap_or("");
    let project = encode_project_path(
        inputs
            .get("project_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let (url, req_body) = match component_code.as_str() {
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
        .header("PRIVATE-TOKEN", token)
        .json(&req_body)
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
    let base_url = arguments
        .get("base_url")
        .and_then(Value::as_str)
        .unwrap_or("https://gitlab.com")
        .trim_end_matches('/');
    let token = arguments.get("token").and_then(Value::as_str).unwrap_or("");
    let project = encode_project_path(
        arguments
            .get("project_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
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
        .header("PRIVATE-TOKEN", token)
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
        if let Ok(host_url) = std::env::var("TASKNEXUS_HOST_URL") {
            let project_id = payload
                .get("project_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let config_url = if !project_id.is_empty() {
                format!(
                    "{}/_internal/host/projects/{project_id}/plugins/gitlab/config",
                    host_url.trim_end_matches('/')
                )
            } else {
                format!(
                    "{}/_internal/host/plugins/gitlab/config",
                    host_url.trim_end_matches('/')
                )
            };
            if let Ok(response) = state.http_client.get(&config_url).send().await {
                if let Ok(parsed) = response.json::<Value>().await {
                    let config = parsed.get("config").unwrap_or(&parsed);
                    if base_url.is_empty() {
                        base_url = config
                            .get("base_url")
                            .or_else(|| config.get("gitlab_url"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim_end_matches('/')
                            .to_string();
                    }
                    if token.is_empty() {
                        token = config
                            .get("access_token")
                            .or_else(|| config.get("token"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
        }
    }
    if base_url.is_empty() {
        base_url = "https://gitlab.com".to_string();
    }
    (base_url, token)
}

async fn internal_call_service(
    State(state): State<Arc<GitLabPluginState>>,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("gitlab.repositories", "list_projects") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let search = payload.get("search").and_then(Value::as_str).unwrap_or("");
            let url = format!("{base_url}/api/v4/projects?per_page=50&search={search}");
            match state
                .http_client
                .get(&url)
                .header("PRIVATE-TOKEN", &token)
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
        ("gitlab.repositories", "list_branches") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let project_path = payload
                .get("project_path")
                .or_else(|| payload.get("repo_path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let encoded = encode_project_path(project_path);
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
                    Json(json!({ "items": items })).into_response()
                }
                _ => Json(json!({ "items": [] })).into_response(),
            }
        }
        ("gitlab.repositories", "compare_commits") => {
            let (base_url, token) = resolve_gitlab_credentials(&state, &payload).await;
            let project_path = payload
                .get("project_path")
                .or_else(|| payload.get("repo_path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let from_ref = payload.get("from").and_then(Value::as_str).unwrap_or("");
            let to_ref = payload.get("to").and_then(Value::as_str).unwrap_or("");
            let encoded = encode_project_path(project_path);
            let url = format!(
                "{base_url}/api/v4/projects/{encoded}/repository/compare?from={from_ref}&to={to_ref}"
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
            let project_path = payload
                .get("project_path")
                .or_else(|| payload.get("repo_path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let encoded = encode_project_path(project_path);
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
        ("gitlab.oauth", "list_accounts") => {
            let items: Vec<GitLabBinding> =
                state.bindings.iter().map(|entry| entry.clone()).collect();
            Json(json!({ "items": items })).into_response()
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
    fn verifies_secret_and_evaluates_push_and_mr_triggers() {
        assert!(verify_gitlab_secret("secret-token-1", "secret-token-1").is_ok());
        assert!(verify_gitlab_secret("secret-token-1", "wrong").is_err());

        let event = PushEvent {
            project_path: "group/service".to_string(),
            branch_ref: "refs/heads/release/2026.12".to_string(),
            commit_sha: "abc1234".to_string(),
            author_name: "alice".to_string(),
            changed_paths: vec!["services/api/main.rs".to_string()],
        };
        let filter = PushFilter {
            branch_patterns: vec!["release/*".to_string()],
            path_prefixes: vec!["services/api/".to_string()],
        };
        assert!(evaluate_push_event(&event, &filter).unwrap());
    }

    #[tokio::test]
    async fn handles_oauth_binding_and_webhook_trigger_endpoints() {
        let state = Arc::new(GitLabPluginState::new(None));
        let service = build_service(state);

        let bind_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/gitlab/bind/")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-user-id", "u1")
                    .body(Body::from(
                        json!({ "project_id": "p1", "username": "alice" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bind_res.status(), StatusCode::OK);

        let trig_res = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/triggers/push/handle")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "headers": { "x-gitlab-token": "gl-sec" },
                            "config": { "secret": "gl-sec", "branch_patterns": ["main", "release/*"] },
                            "body": { "object_kind": "push", "ref": "refs/heads/release/1.0", "after": "deadbeef" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(trig_res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(trig_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["matched"], json!(true));
        assert_eq!(parsed["outputs"]["branch"], json!("release/1.0"));
    }
}
