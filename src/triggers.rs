use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::GitLabPluginState;
use crate::config::load_project_credentials;
use crate::crypto::{constant_time_equal, decrypt_host_secret};

pub const ZERO_COMMIT_SHA: &str = "0000000000000000000000000000000000000000";
pub const MR_ACTIONS: &[&str] = &[
    "open",
    "update",
    "merge",
    "close",
    "reopen",
    "approved",
    "unapproved",
];
pub const PIPELINE_STATUSES: &[&str] = &[
    "success",
    "failed",
    "canceled",
    "running",
    "pending",
    "manual",
    "skipped",
];
pub const RELEASE_ACTIONS: &[&str] = &["create", "update", "delete"];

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
pub enum TriggerFailure {
    Unauthorized(String),
    Validation(String),
    NotFound(String),
}

impl TriggerFailure {
    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized(message)
            | Self::Validation(message)
            | Self::NotFound(message) => message,
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Validation(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
        }
    }
}

pub fn normalize_trigger_key(trigger_key: &str) -> Result<&str, String> {
    let trimmed = trigger_key.trim();
    let stripped = trimmed.strip_prefix("gitlab.").unwrap_or(trimmed);
    match stripped {
        "push" | "merge_request" | "tag_push" | "pipeline" | "release" => Ok(stripped),
        _ => Err(format!("不支持的 GitLab 触发器类型：{trigger_key}")),
    }
}

pub fn verify_gitlab_secret(expected_token: &str, provided_token: &str) -> Result<(), String> {
    if expected_token.is_empty() {
        return Err("未配置 GitLab Webhook 密钥".to_string());
    }
    if !constant_time_equal(expected_token.as_bytes(), provided_token.as_bytes()) {
        return Err("X-Gitlab-Token 密钥校验失败。".to_string());
    }
    Ok(())
}

pub fn extract_branch_name(git_reference: &str) -> Result<String, String> {
    let branch = git_reference
        .strip_prefix("refs/heads/")
        .ok_or_else(|| format!("非分支引用格式：{git_reference}"))?;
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

pub fn matches_path_glob(file_path: &str, pattern: &str) -> bool {
    let normalized_path = file_path.trim().trim_start_matches('/');
    let normalized_pattern = pattern.trim().trim_start_matches('/');
    if normalized_pattern.is_empty() {
        return false;
    }
    if normalized_pattern.contains("**") {
        let escaped = regex::escape(normalized_pattern)
            .replace(r"\*\*/", "(?:.+/)?")
            .replace(r"\*\*", ".*")
            .replace(r"\*", "[^/]*")
            .replace(r"\?", "[^/]");
        let expression = format!("^{escaped}$");
        return Regex::new(&expression)
            .map(|compiled| compiled.is_match(normalized_path))
            .unwrap_or(false);
    }
    matches_glob_pattern(normalized_pattern, normalized_path)
}

fn matches_any_glob(value: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns
        .iter()
        .any(|pattern| matches_glob_pattern(pattern, value))
}

pub fn evaluate_push_event(event: &PushEvent, filter: &PushFilter) -> Result<bool, String> {
    let branch = extract_branch_name(&event.branch_ref)?;
    let branch_matched = matches_any_glob(&branch, &filter.branch_patterns);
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

fn normalize_string_list(raw: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            let mut items = Vec::new();
            for part in trimmed.split(',') {
                let candidate = part.trim();
                if !candidate.is_empty() && !items.iter().any(|existing| existing == candidate) {
                    items.push(candidate.to_string());
                }
            }
            Ok(items)
        }
        Value::Array(array) => {
            let mut items = Vec::new();
            for element in array {
                let text = match element {
                    Value::Null => String::new(),
                    Value::String(inner) => inner.trim().to_string(),
                    other => other.to_string().trim().to_string(),
                };
                if !text.is_empty() && !items.contains(&text) {
                    items.push(text);
                }
            }
            Ok(items)
        }
        _ => Err("过滤规则列表格式无效，应为字符串数组。".to_string()),
    }
}

fn normalize_optional_positive_int(
    raw: Option<&Value>,
    field_label: &str,
) -> Result<Option<i64>, String> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let parsed = match value {
        Value::Null => return Ok(None),
        Value::Number(number) => number
            .as_i64()
            .ok_or_else(|| format!("{field_label} 必须是整数。"))?,
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<i64>()
                .map_err(|_| format!("{field_label} 必须是整数。"))?
        }
        _ => return Err(format!("{field_label} 必须是整数。")),
    };
    if parsed <= 0 {
        return Err(format!("{field_label} 必须是正整数。"));
    }
    Ok(Some(parsed))
}

fn normalize_repository_fields(config: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let repository_id = normalize_optional_positive_int(config.get("repository_id"), "目标仓库 ID")?;
    let repository_path = config
        .get("repository_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let repository_url = config
        .get("repository_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let enable_ssl_verification = config
        .get("enable_ssl_verification")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut output = Map::new();
    output.insert(
        "repository_id".to_string(),
        match repository_id {
            Some(identifier) => json!(identifier),
            None => Value::Null,
        },
    );
    output.insert("repository_path".to_string(), json!(repository_path));
    output.insert("repository_url".to_string(), json!(repository_url));
    output.insert(
        "enable_ssl_verification".to_string(),
        json!(enable_ssl_verification),
    );
    Ok(output)
}

pub fn validate_trigger_config(trigger_key: &str, raw_config: &Value) -> Result<Value, String> {
    let canonical = normalize_trigger_key(trigger_key)?;
    let empty_object = Map::new();
    let config = raw_config.as_object().unwrap_or(&empty_object);
    let mut output = normalize_repository_fields(config)?;

    match canonical {
        "push" => {
            let commit_message_pattern = config
                .get("commit_message_pattern")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if !commit_message_pattern.is_empty() {
                Regex::new(&commit_message_pattern)
                    .map_err(|error| format!("提交信息正则表达式无效：{error}"))?;
            }
            output.insert(
                "branch_patterns".to_string(),
                json!(normalize_string_list(config.get("branch_patterns"))?),
            );
            output.insert(
                "branch_exclude_patterns".to_string(),
                json!(normalize_string_list(config.get("branch_exclude_patterns"))?),
            );
            output.insert(
                "path_include_patterns".to_string(),
                json!(normalize_string_list(config.get("path_include_patterns"))?),
            );
            output.insert(
                "path_exclude_patterns".to_string(),
                json!(normalize_string_list(config.get("path_exclude_patterns"))?),
            );
            output.insert(
                "author_patterns".to_string(),
                json!(normalize_string_list(config.get("author_patterns"))?),
            );
            output.insert(
                "commit_message_pattern".to_string(),
                json!(commit_message_pattern),
            );
            output.insert(
                "ignore_branch_delete".to_string(),
                json!(
                    config
                        .get("ignore_branch_delete")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                ),
            );
            output.insert(
                "ignore_skip_ci".to_string(),
                json!(
                    config
                        .get("ignore_skip_ci")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                ),
            );
        }
        "merge_request" => {
            let mut actions: Vec<String> = normalize_string_list(config.get("actions"))?
                .into_iter()
                .map(|item| item.to_ascii_lowercase())
                .collect();
            if actions.is_empty() {
                actions = vec!["open".to_string(), "update".to_string()];
            }
            let invalid: Vec<String> = actions
                .iter()
                .filter(|action| !MR_ACTIONS.contains(&action.as_str()))
                .cloned()
                .collect();
            if !invalid.is_empty() {
                return Err(format!("Merge Request 动作不支持：{}", invalid.join(", ")));
            }
            output.insert("actions".to_string(), json!(actions));
            output.insert(
                "source_branch_patterns".to_string(),
                json!(normalize_string_list(config.get("source_branch_patterns"))?),
            );
            output.insert(
                "target_branch_patterns".to_string(),
                json!(normalize_string_list(config.get("target_branch_patterns"))?),
            );
            output.insert(
                "label_patterns".to_string(),
                json!(normalize_string_list(config.get("label_patterns"))?),
            );
            output.insert(
                "skip_draft".to_string(),
                json!(
                    config
                        .get("skip_draft")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                ),
            );
            output.insert(
                "only_code_changes_on_update".to_string(),
                json!(
                    config
                        .get("only_code_changes_on_update")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                ),
            );
        }
        "tag_push" => {
            output.insert(
                "tag_patterns".to_string(),
                json!(normalize_string_list(config.get("tag_patterns"))?),
            );
            output.insert(
                "tag_exclude_patterns".to_string(),
                json!(normalize_string_list(config.get("tag_exclude_patterns"))?),
            );
            output.insert(
                "ignore_tag_delete".to_string(),
                json!(
                    config
                        .get("ignore_tag_delete")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                ),
            );
        }
        "pipeline" => {
            let mut statuses: Vec<String> = normalize_string_list(config.get("statuses"))?
                .into_iter()
                .map(|item| item.to_ascii_lowercase())
                .collect();
            if statuses.is_empty() {
                statuses = vec!["success".to_string()];
            }
            let invalid: Vec<String> = statuses
                .iter()
                .filter(|status| !PIPELINE_STATUSES.contains(&status.as_str()))
                .cloned()
                .collect();
            if !invalid.is_empty() {
                return Err(format!("Pipeline 状态不支持：{}", invalid.join(", ")));
            }
            let sources: Vec<String> = normalize_string_list(config.get("sources"))?
                .into_iter()
                .map(|item| item.to_ascii_lowercase())
                .collect();
            output.insert("statuses".to_string(), json!(statuses));
            output.insert(
                "ref_patterns".to_string(),
                json!(normalize_string_list(config.get("ref_patterns"))?),
            );
            output.insert("sources".to_string(), json!(sources));
        }
        "release" => {
            let mut actions: Vec<String> = normalize_string_list(config.get("actions"))?
                .into_iter()
                .map(|item| item.to_ascii_lowercase())
                .collect();
            if actions.is_empty() {
                actions = vec!["create".to_string()];
            }
            let invalid: Vec<String> = actions
                .iter()
                .filter(|action| !RELEASE_ACTIONS.contains(&action.as_str()))
                .cloned()
                .collect();
            if !invalid.is_empty() {
                return Err(format!("Release 动作不支持：{}", invalid.join(", ")));
            }
            output.insert("actions".to_string(), json!(actions));
            output.insert(
                "tag_patterns".to_string(),
                json!(normalize_string_list(config.get("tag_patterns"))?),
            );
        }
        other => return Err(format!("不支持的 GitLab 触发器类型：{other}")),
    }

    Ok(Value::Object(output))
}

fn value_as_i64(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn read_string_list(config: &Value, key: &str) -> Vec<String> {
    config
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn matches_repository(payload: &Value, config: &Value) -> Result<(), String> {
    let project_info = payload.get("project");
    let payload_repository_id =
        value_as_i64(project_info.and_then(|project| project.get("id")))
            .or_else(|| value_as_i64(payload.get("project_id")));
    let payload_repository_path = project_info
        .and_then(|project| project.get("path_with_namespace"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if let (Some(expected_id), Some(actual_id)) = (
        value_as_i64(config.get("repository_id")),
        payload_repository_id,
    ) && actual_id != expected_id
    {
        return Err(format!(
            "仓库 ID #{actual_id} 与配置的目标仓库 #{expected_id} 不匹配。"
        ));
    }

    let expected_path = config
        .get("repository_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !expected_path.is_empty()
        && !payload_repository_path.is_empty()
        && !matches_glob_pattern(
            &expected_path.to_ascii_lowercase(),
            &payload_repository_path.to_ascii_lowercase(),
        )
    {
        return Err(format!(
            "仓库路径 {payload_repository_path} 未匹配规则 {expected_path}。"
        ));
    }

    Ok(())
}

fn common_repository_outputs(payload: &Value, event_type: &str) -> Map<String, Value> {
    let project_info = payload.get("project");
    let repository_id = value_as_i64(project_info.and_then(|project| project.get("id")))
        .or_else(|| value_as_i64(payload.get("project_id")))
        .unwrap_or(0);
    let repository_name = project_info
        .and_then(|project| project.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let repository_path = project_info
        .and_then(|project| project.get("path_with_namespace"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let repository_url = project_info
        .and_then(|project| {
            project
                .get("git_http_url")
                .or_else(|| project.get("http_url"))
                .or_else(|| project.get("web_url"))
        })
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut outputs = Map::new();
    outputs.insert("event_type".to_string(), json!(event_type));
    outputs.insert("repo_id".to_string(), json!(repository_id));
    outputs.insert("repo_name".to_string(), json!(repository_name));
    outputs.insert("repo_path".to_string(), json!(repository_path));
    outputs.insert("repo_url".to_string(), json!(repository_url));
    outputs.insert("raw_payload".to_string(), payload.clone());
    outputs
}

fn contains_skip_ci(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("[skip ci]") || lower.contains("[ci skip]")
}

fn short_commit_sha(commit_sha: &str) -> String {
    commit_sha.chars().take(8).collect()
}

fn evaluate_push_payload(payload: &Value, config: &Value) -> Result<Value, String> {
    let object_kind = payload
        .get("object_kind")
        .or_else(|| payload.get("event_name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if object_kind != "push" {
        let label = if object_kind.is_empty() {
            "unknown"
        } else {
            object_kind.as_str()
        };
        return Ok(json!({
            "matched": false,
            "event_type": label,
            "event_summary": format!("收到非 Push 事件 ({label})"),
            "reason": "事件类型不是 push，已跳过。"
        }));
    }

    if let Err(reason) = matches_repository(payload, config) {
        return Ok(json!({
            "matched": false,
            "event_type": "push",
            "event_summary": "GitLab Push",
            "reason": reason
        }));
    }

    let raw_reference = payload.get("ref").and_then(Value::as_str).unwrap_or("");
    let branch = raw_reference
        .strip_prefix("refs/heads/")
        .unwrap_or(raw_reference);
    let after_sha = payload
        .get("after")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| payload.get("checkout_sha").and_then(Value::as_str))
        .unwrap_or("");
    let before_sha = payload.get("before").and_then(Value::as_str).unwrap_or("");

    let ignore_branch_delete = config
        .get("ignore_branch_delete")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if ignore_branch_delete && after_sha == ZERO_COMMIT_SHA {
        return Ok(json!({
            "matched": false,
            "event_type": "push",
            "event_summary": format!("删除分支 {branch}"),
            "reason": "已启用忽略分支删除事件。"
        }));
    }

    let branch_patterns = read_string_list(config, "branch_patterns");
    if !branch_patterns.is_empty() && !matches_any_glob(branch, &branch_patterns) {
        return Ok(json!({
            "matched": false,
            "event_type": "push",
            "event_summary": format!("Push {branch}"),
            "reason": format!("分支 {branch} 未匹配白名单规则：{}", branch_patterns.join(", "))
        }));
    }

    let branch_exclude_patterns = read_string_list(config, "branch_exclude_patterns");
    if !branch_exclude_patterns.is_empty() && matches_any_glob(branch, &branch_exclude_patterns) {
        return Ok(json!({
            "matched": false,
            "event_type": "push",
            "event_summary": format!("Push {branch}"),
            "reason": format!("分支 {branch} 命中排除规则：{}", branch_exclude_patterns.join(", "))
        }));
    }

    let commits = payload
        .get("commits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut changed_files_set = BTreeSet::new();
    let mut commit_messages = Vec::new();
    for commit in &commits {
        let Some(commit_object) = commit.as_object() else {
            continue;
        };
        for field in ["added", "modified", "removed"] {
            if let Some(files) = commit_object.get(field).and_then(Value::as_array) {
                for file in files {
                    if let Some(path) = file.as_str().filter(|value| !value.is_empty()) {
                        changed_files_set.insert(path.to_string());
                    }
                }
            }
        }
        if let Some(message) = commit_object
            .get("message")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            commit_messages.push(message.to_string());
        }
    }
    let changed_files: Vec<String> = changed_files_set.into_iter().collect();

    let latest_commit = commits.last().and_then(Value::as_object);
    let latest_message = latest_commit
        .and_then(|commit| commit.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let latest_title = latest_commit
        .and_then(|commit| commit.get("title"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| latest_message.lines().next().unwrap_or(""));
    let latest_url = latest_commit
        .and_then(|commit| commit.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let ignore_skip_ci = config
        .get("ignore_skip_ci")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if ignore_skip_ci && !latest_message.is_empty() && contains_skip_ci(latest_message) {
        return Ok(json!({
            "matched": false,
            "event_type": "push",
            "event_summary": format!("Push {branch} ([skip ci])"),
            "reason": "最新提交包含 [skip ci] / [ci skip]，已跳过。"
        }));
    }

    let pusher_name = payload
        .get("user_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pusher_username = payload
        .get("user_username")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pusher_email = payload
        .get("user_email")
        .and_then(Value::as_str)
        .unwrap_or("");
    let author_patterns = read_string_list(config, "author_patterns");
    if !author_patterns.is_empty() {
        let candidates = [pusher_username, pusher_name, pusher_email];
        let author_matched = candidates
            .iter()
            .filter(|candidate| !candidate.is_empty())
            .any(|candidate| matches_any_glob(candidate, &author_patterns));
        if !author_matched {
            let author_label = if !pusher_username.is_empty() {
                pusher_username
            } else {
                pusher_name
            };
            return Ok(json!({
                "matched": false,
                "event_type": "push",
                "event_summary": format!("Push {branch} by {author_label}"),
                "reason": format!("推送者 {author_label} 未匹配过滤规则。")
            }));
        }
    }

    let commit_message_pattern = config
        .get("commit_message_pattern")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !commit_message_pattern.is_empty() {
        let compiled = Regex::new(commit_message_pattern)
            .map_err(|error| format!("提交信息正则表达式无效：{error}"))?;
        if !commit_messages
            .iter()
            .any(|message| compiled.is_match(message))
        {
            return Ok(json!({
                "matched": false,
                "event_type": "push",
                "event_summary": format!("Push {branch}"),
                "reason": format!("提交说明未匹配正则：{commit_message_pattern}")
            }));
        }
    }

    let path_include_patterns = read_string_list(config, "path_include_patterns");
    if !path_include_patterns.is_empty() {
        let any_included = changed_files.iter().any(|file_path| {
            path_include_patterns
                .iter()
                .any(|pattern| matches_path_glob(file_path, pattern))
        });
        if !any_included {
            return Ok(json!({
                "matched": false,
                "event_type": "push",
                "event_summary": format!("Push {branch}"),
                "reason": format!("变更文件未命中包含路径规则：{}", path_include_patterns.join(", "))
            }));
        }
    }

    let path_exclude_patterns = read_string_list(config, "path_exclude_patterns");
    if !path_exclude_patterns.is_empty() && !changed_files.is_empty() {
        let remaining_exists = changed_files.iter().any(|file_path| {
            !path_exclude_patterns
                .iter()
                .any(|pattern| matches_path_glob(file_path, pattern))
        });
        if !remaining_exists {
            return Ok(json!({
                "matched": false,
                "event_type": "push",
                "event_summary": format!("Push {branch}"),
                "reason": "全部变更文件均命中忽略路径规则。"
            }));
        }
    }

    let short_sha = short_commit_sha(after_sha);
    let commits_count = value_as_i64(payload.get("total_commits_count"))
        .unwrap_or(commits.len() as i64);
    let mut outputs = common_repository_outputs(payload, "push");
    outputs.insert("branch".to_string(), json!(branch));
    outputs.insert("ref".to_string(), json!(raw_reference));
    outputs.insert("before_sha".to_string(), json!(before_sha));
    outputs.insert("commit_sha".to_string(), json!(after_sha));
    outputs.insert("commit_short_sha".to_string(), json!(short_sha));
    outputs.insert("commit_message".to_string(), json!(latest_message));
    outputs.insert("commit_title".to_string(), json!(latest_title));
    outputs.insert("commit_url".to_string(), json!(latest_url));
    outputs.insert("pusher_name".to_string(), json!(pusher_name));
    outputs.insert("pusher_username".to_string(), json!(pusher_username));
    outputs.insert("pusher_email".to_string(), json!(pusher_email));
    outputs.insert("changed_files".to_string(), json!(changed_files));
    outputs.insert("commits_count".to_string(), json!(commits_count));

    let actor = if !pusher_name.is_empty() {
        pusher_name
    } else if !pusher_username.is_empty() {
        pusher_username
    } else {
        "GitLab"
    };
    Ok(json!({
        "matched": true,
        "event_type": "push",
        "event_summary": format!("Push {branch} · {actor} ({short_sha})"),
        "outputs": Value::Object(outputs)
    }))
}

fn evaluate_merge_request_payload(payload: &Value, config: &Value) -> Value {
    let object_kind = payload
        .get("object_kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if object_kind != "merge_request" {
        let label = if object_kind.is_empty() {
            "unknown"
        } else {
            object_kind.as_str()
        };
        return json!({
            "matched": false,
            "event_type": label,
            "event_summary": format!("收到非 Merge Request 事件 ({label})"),
            "reason": "事件类型不是 merge_request，已跳过。"
        });
    }

    if let Err(reason) = matches_repository(payload, config) {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": "GitLab Merge Request",
            "reason": reason
        });
    }

    let attributes = payload.get("object_attributes");
    let action = attributes
        .and_then(|value| value.get("action"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mr_iid = value_as_i64(attributes.and_then(|value| value.get("iid"))).unwrap_or(0);
    let mr_id = value_as_i64(attributes.and_then(|value| value.get("id"))).unwrap_or(0);
    let mr_state = attributes
        .and_then(|value| value.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mr_title = attributes
        .and_then(|value| value.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mr_description = attributes
        .and_then(|value| value.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mr_url = attributes
        .and_then(|value| value.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let source_branch = attributes
        .and_then(|value| value.get("source_branch"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let target_branch = attributes
        .and_then(|value| value.get("target_branch"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_draft = attributes
        .and_then(|value| value.get("draft"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || attributes
            .and_then(|value| value.get("work_in_progress"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let oldrev = attributes
        .and_then(|value| value.get("oldrev"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    let allowed_actions = {
        let configured = read_string_list(config, "actions");
        if configured.is_empty() {
            vec!["open".to_string(), "update".to_string()]
        } else {
            configured
        }
    };
    if !allowed_actions.iter().any(|item| item == &action) {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid} ({action})"),
            "reason": format!("MR 动作 {action} 未在监听列表（{}）中。", allowed_actions.join(", "))
        });
    }

    let skip_draft = config
        .get("skip_draft")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if skip_draft && is_draft {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid} (Draft)"),
            "reason": "已开启跳过 Draft / WIP 合并请求。"
        });
    }

    let only_code_changes = config
        .get("only_code_changes_on_update")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if action == "update" && only_code_changes && oldrev.is_empty() {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid} (update)"),
            "reason": "本次 MR 更新未包含新提交（oldrev 为空），已跳过。"
        });
    }

    let source_patterns = read_string_list(config, "source_branch_patterns");
    if !source_patterns.is_empty() && !matches_any_glob(source_branch, &source_patterns) {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid} ({source_branch} -> {target_branch})"),
            "reason": format!("源分支 {source_branch} 未匹配规则：{}", source_patterns.join(", "))
        });
    }

    let target_patterns = read_string_list(config, "target_branch_patterns");
    if !target_patterns.is_empty() && !matches_any_glob(target_branch, &target_patterns) {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid} ({source_branch} -> {target_branch})"),
            "reason": format!("目标分支 {target_branch} 未匹配规则：{}", target_patterns.join(", "))
        });
    }

    let labels: Vec<String> = payload
        .get("labels")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("title").and_then(Value::as_str))
                .filter(|title| !title.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let label_patterns = read_string_list(config, "label_patterns");
    if !label_patterns.is_empty()
        && !labels
            .iter()
            .any(|label| matches_any_glob(label, &label_patterns))
    {
        return json!({
            "matched": false,
            "event_type": "merge_request",
            "event_summary": format!("MR !{mr_iid}"),
            "reason": format!("MR 标签 {:?} 未命中要求标签：{}", labels, label_patterns.join(", "))
        });
    }

    let last_commit_sha = attributes
        .and_then(|value| value.get("last_commit"))
        .and_then(|commit| commit.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let user_info = payload.get("user");
    let author_name = user_info
        .and_then(|user| user.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let author_username = user_info
        .and_then(|user| user.get("username"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut outputs = common_repository_outputs(payload, "merge_request");
    outputs.insert("mr_iid".to_string(), json!(mr_iid));
    outputs.insert("mr_id".to_string(), json!(mr_id));
    outputs.insert("mr_action".to_string(), json!(action));
    outputs.insert("mr_state".to_string(), json!(mr_state));
    outputs.insert("mr_title".to_string(), json!(mr_title));
    outputs.insert("mr_description".to_string(), json!(mr_description));
    outputs.insert("mr_url".to_string(), json!(mr_url));
    outputs.insert("source_branch".to_string(), json!(source_branch));
    outputs.insert("target_branch".to_string(), json!(target_branch));
    outputs.insert("last_commit_sha".to_string(), json!(last_commit_sha));
    outputs.insert("author_name".to_string(), json!(author_name));
    outputs.insert("author_username".to_string(), json!(author_username));
    outputs.insert("labels".to_string(), json!(labels));
    outputs.insert("is_draft".to_string(), json!(is_draft));

    json!({
        "matched": true,
        "event_type": "merge_request",
        "event_summary": format!("MR !{mr_iid} {action} · {source_branch} → {target_branch}"),
        "outputs": Value::Object(outputs)
    })
}

fn evaluate_tag_push_payload(payload: &Value, config: &Value) -> Value {
    let object_kind = payload
        .get("object_kind")
        .or_else(|| payload.get("event_name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if object_kind != "tag_push" {
        let label = if object_kind.is_empty() {
            "unknown"
        } else {
            object_kind.as_str()
        };
        return json!({
            "matched": false,
            "event_type": label,
            "event_summary": format!("收到非 Tag Push 事件 ({label})"),
            "reason": "事件类型不是 tag_push，已跳过。"
        });
    }

    if let Err(reason) = matches_repository(payload, config) {
        return json!({
            "matched": false,
            "event_type": "tag_push",
            "event_summary": "GitLab Tag Push",
            "reason": reason
        });
    }

    let raw_reference = payload.get("ref").and_then(Value::as_str).unwrap_or("");
    let tag_name = raw_reference
        .strip_prefix("refs/tags/")
        .unwrap_or(raw_reference);
    let after_sha = payload
        .get("after")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| payload.get("checkout_sha").and_then(Value::as_str))
        .unwrap_or("");

    let ignore_tag_delete = config
        .get("ignore_tag_delete")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if ignore_tag_delete && after_sha == ZERO_COMMIT_SHA {
        return json!({
            "matched": false,
            "event_type": "tag_push",
            "event_summary": format!("删除标签 {tag_name}"),
            "reason": "已启用忽略标签删除事件。"
        });
    }

    let tag_patterns = read_string_list(config, "tag_patterns");
    if !tag_patterns.is_empty() && !matches_any_glob(tag_name, &tag_patterns) {
        return json!({
            "matched": false,
            "event_type": "tag_push",
            "event_summary": format!("Tag {tag_name}"),
            "reason": format!("标签 {tag_name} 未匹配规则：{}", tag_patterns.join(", "))
        });
    }

    let tag_exclude_patterns = read_string_list(config, "tag_exclude_patterns");
    if !tag_exclude_patterns.is_empty() && matches_any_glob(tag_name, &tag_exclude_patterns) {
        return json!({
            "matched": false,
            "event_type": "tag_push",
            "event_summary": format!("Tag {tag_name}"),
            "reason": format!("标签 {tag_name} 命中排除规则：{}", tag_exclude_patterns.join(", "))
        });
    }

    let short_sha = short_commit_sha(after_sha);
    let mut outputs = common_repository_outputs(payload, "tag_push");
    outputs.insert("tag_name".to_string(), json!(tag_name));
    outputs.insert("ref".to_string(), json!(raw_reference));
    outputs.insert("commit_sha".to_string(), json!(after_sha));
    outputs.insert("commit_short_sha".to_string(), json!(short_sha));
    outputs.insert(
        "tag_message".to_string(),
        json!(payload.get("message").and_then(Value::as_str).unwrap_or("")),
    );
    outputs.insert(
        "pusher_name".to_string(),
        json!(payload.get("user_name").and_then(Value::as_str).unwrap_or("")),
    );
    outputs.insert(
        "pusher_username".to_string(),
        json!(payload.get("user_username").and_then(Value::as_str).unwrap_or("")),
    );

    json!({
        "matched": true,
        "event_type": "tag_push",
        "event_summary": format!("Tag {tag_name} · {short_sha}"),
        "outputs": Value::Object(outputs)
    })
}

fn evaluate_pipeline_payload(payload: &Value, config: &Value) -> Value {
    let object_kind = payload
        .get("object_kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if object_kind != "pipeline" {
        let label = if object_kind.is_empty() {
            "unknown"
        } else {
            object_kind.as_str()
        };
        return json!({
            "matched": false,
            "event_type": label,
            "event_summary": format!("收到非 Pipeline 事件 ({label})"),
            "reason": "事件类型不是 pipeline，已跳过。"
        });
    }

    if let Err(reason) = matches_repository(payload, config) {
        return json!({
            "matched": false,
            "event_type": "pipeline",
            "event_summary": "GitLab Pipeline",
            "reason": reason
        });
    }

    let attributes = payload.get("object_attributes");
    let pipeline_id = value_as_i64(attributes.and_then(|value| value.get("id"))).unwrap_or(0);
    let pipeline_status = attributes
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let pipeline_reference = attributes
        .and_then(|value| value.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pipeline_source = attributes
        .and_then(|value| value.get("source"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let allowed_statuses = {
        let configured = read_string_list(config, "statuses");
        if configured.is_empty() {
            vec!["success".to_string()]
        } else {
            configured
        }
    };
    if !allowed_statuses.iter().any(|item| item == &pipeline_status) {
        return json!({
            "matched": false,
            "event_type": "pipeline",
            "event_summary": format!("Pipeline #{pipeline_id} ({pipeline_status})"),
            "reason": format!(
                "流水线状态 {pipeline_status} 不在监听列表（{}）中。",
                allowed_statuses.join(", ")
            )
        });
    }

    let reference_patterns = read_string_list(config, "ref_patterns");
    if !reference_patterns.is_empty() && !matches_any_glob(pipeline_reference, &reference_patterns) {
        return json!({
            "matched": false,
            "event_type": "pipeline",
            "event_summary": format!("Pipeline #{pipeline_id} ({pipeline_reference})"),
            "reason": format!(
                "分支/标签 {pipeline_reference} 未匹配规则：{}",
                reference_patterns.join(", ")
            )
        });
    }

    let allowed_sources = read_string_list(config, "sources");
    if !allowed_sources.is_empty() && !allowed_sources.iter().any(|item| item == &pipeline_source) {
        return json!({
            "matched": false,
            "event_type": "pipeline",
            "event_summary": format!("Pipeline #{pipeline_id} ({pipeline_source})"),
            "reason": format!("触发来源 {pipeline_source} 未命中过滤规则。")
        });
    }

    let user_info = payload.get("user");
    let trigger_user = user_info
        .and_then(|user| user.get("username").or_else(|| user.get("name")))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pipeline_tag = attributes
        .and_then(|value| value.get("tag"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pipeline_sha = attributes
        .and_then(|value| value.get("sha"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pipeline_duration =
        value_as_i64(attributes.and_then(|value| value.get("duration"))).unwrap_or(0);
    let pipeline_url = attributes
        .and_then(|value| value.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut outputs = common_repository_outputs(payload, "pipeline");
    outputs.insert("pipeline_id".to_string(), json!(pipeline_id));
    outputs.insert("pipeline_status".to_string(), json!(pipeline_status));
    outputs.insert("pipeline_ref".to_string(), json!(pipeline_reference));
    outputs.insert("pipeline_tag".to_string(), json!(pipeline_tag));
    outputs.insert("pipeline_sha".to_string(), json!(pipeline_sha));
    outputs.insert("pipeline_source".to_string(), json!(pipeline_source));
    outputs.insert("pipeline_duration".to_string(), json!(pipeline_duration));
    outputs.insert("pipeline_url".to_string(), json!(pipeline_url));
    outputs.insert("trigger_user".to_string(), json!(trigger_user));

    json!({
        "matched": true,
        "event_type": "pipeline",
        "event_summary": format!("Pipeline #{pipeline_id} {pipeline_status} · {pipeline_reference}"),
        "outputs": Value::Object(outputs)
    })
}

fn evaluate_release_payload(payload: &Value, config: &Value) -> Value {
    let object_kind = payload
        .get("object_kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if object_kind != "release" {
        let label = if object_kind.is_empty() {
            "unknown"
        } else {
            object_kind.as_str()
        };
        return json!({
            "matched": false,
            "event_type": label,
            "event_summary": format!("收到非 Release 事件 ({label})"),
            "reason": "事件类型不是 release，已跳过。"
        });
    }

    if let Err(reason) = matches_repository(payload, config) {
        return json!({
            "matched": false,
            "event_type": "release",
            "event_summary": "GitLab Release",
            "reason": reason
        });
    }

    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let tag_name = payload.get("tag").and_then(Value::as_str).unwrap_or("");
    let release_name = payload
        .get("name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(tag_name);

    let allowed_actions = {
        let configured = read_string_list(config, "actions");
        if configured.is_empty() {
            vec!["create".to_string()]
        } else {
            configured
        }
    };
    if !allowed_actions.iter().any(|item| item == &action) {
        return json!({
            "matched": false,
            "event_type": "release",
            "event_summary": format!("Release {release_name} ({action})"),
            "reason": format!(
                "Release 动作 {action} 不在监听列表（{}）中。",
                allowed_actions.join(", ")
            )
        });
    }

    let tag_patterns = read_string_list(config, "tag_patterns");
    if !tag_patterns.is_empty() && !matches_any_glob(tag_name, &tag_patterns) {
        return json!({
            "matched": false,
            "event_type": "release",
            "event_summary": format!("Release {release_name}"),
            "reason": format!("标签 {tag_name} 未匹配规则：{}", tag_patterns.join(", "))
        });
    }

    let commit_sha = payload
        .get("commit")
        .and_then(|commit| commit.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut outputs = common_repository_outputs(payload, "release");
    outputs.insert("release_action".to_string(), json!(action));
    outputs.insert("release_name".to_string(), json!(release_name));
    outputs.insert("tag_name".to_string(), json!(tag_name));
    outputs.insert(
        "release_description".to_string(),
        json!(payload.get("description").and_then(Value::as_str).unwrap_or("")),
    );
    outputs.insert(
        "release_url".to_string(),
        json!(payload.get("url").and_then(Value::as_str).unwrap_or("")),
    );
    outputs.insert("commit_sha".to_string(), json!(commit_sha));
    outputs.insert(
        "released_at".to_string(),
        json!(payload.get("released_at").and_then(Value::as_str).unwrap_or("")),
    );

    json!({
        "matched": true,
        "event_type": "release",
        "event_summary": format!("Release {release_name} ({action}) · {tag_name}"),
        "outputs": Value::Object(outputs)
    })
}

fn find_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    header_name: &str,
) -> &'a str {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(header_name))
        .map(|(_, value)| value.as_str())
        .unwrap_or("")
}

pub fn evaluate_trigger_checked(
    trigger_key: &str,
    headers: &BTreeMap<String, String>,
    body: &Value,
    config: &Value,
    override_secret: Option<&str>,
) -> Result<Value, TriggerFailure> {
    let canonical = normalize_trigger_key(trigger_key).map_err(TriggerFailure::NotFound)?;

    let expected_secret = override_secret
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            config
                .get("secret")
                .or_else(|| config.get("webhook_secret"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    if let Some(secret) = expected_secret {
        let provided = find_header_case_insensitive(headers, "x-gitlab-token");
        verify_gitlab_secret(secret, provided).map_err(TriggerFailure::Unauthorized)?;
    }

    let normalized_config =
        validate_trigger_config(canonical, config).map_err(TriggerFailure::Validation)?;

    match canonical {
        "push" => evaluate_push_payload(body, &normalized_config).map_err(TriggerFailure::Validation),
        "merge_request" => Ok(evaluate_merge_request_payload(body, &normalized_config)),
        "tag_push" => Ok(evaluate_tag_push_payload(body, &normalized_config)),
        "pipeline" => Ok(evaluate_pipeline_payload(body, &normalized_config)),
        "release" => Ok(evaluate_release_payload(body, &normalized_config)),
        other => Err(TriggerFailure::NotFound(format!(
            "不支持的 GitLab 触发器类型：{other}"
        ))),
    }
}

pub fn evaluate_trigger(
    trigger_key: &str,
    headers: &BTreeMap<String, String>,
    body: &Value,
    config: &Value,
) -> Result<Value, String> {
    evaluate_trigger_checked(trigger_key, headers, body, config, None)
        .map_err(|failure| failure.message().to_string())
}

pub fn trigger_event_flags(trigger_key: &str) -> Result<Map<String, Value>, String> {
    let canonical = normalize_trigger_key(trigger_key)?;
    let mut flags = Map::new();
    flags.insert("push_events".to_string(), json!(canonical == "push"));
    flags.insert(
        "merge_requests_events".to_string(),
        json!(canonical == "merge_request"),
    );
    flags.insert("tag_push_events".to_string(), json!(canonical == "tag_push"));
    flags.insert("pipeline_events".to_string(), json!(canonical == "pipeline"));
    flags.insert("releases_events".to_string(), json!(canonical == "release"));
    flags.insert("issues_events".to_string(), json!(false));
    flags.insert("note_events".to_string(), json!(false));
    flags.insert("job_events".to_string(), json!(false));
    flags.insert("wiki_page_events".to_string(), json!(false));
    flags.insert("deployment_events".to_string(), json!(false));
    Ok(flags)
}

async fn delete_project_hook(
    http_client: &reqwest::Client,
    base_url: &str,
    access_token: &str,
    repository_id: i64,
    hook_id: i64,
) -> Result<(), (StatusCode, String)> {
    let response = http_client
        .delete(format!(
            "{base_url}/api/v4/projects/{repository_id}/hooks/{hook_id}"
        ))
        .header("PRIVATE-TOKEN", access_token)
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("连接 GitLab 删除 Webhook 失败：{error}"),
            )
        })?;
    let status = response.status();
    if status == StatusCode::OK
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_FOUND
    {
        return Ok(());
    }
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目配置的 GitLab Access Token 缺少 api 权限，无法删除远端 Webhook。".to_string(),
        ));
    }
    Err((
        StatusCode::BAD_GATEWAY,
        format!("删除 GitLab Webhook 失败（HTTP {}）。", status.as_u16()),
    ))
}

fn extract_project_id_from_trigger_body(body: &Value) -> Option<i64> {
    value_as_i64(body.get("project_id"))
        .or_else(|| value_as_i64(body.get("project")))
        .or_else(|| value_as_i64(body.pointer("/workflow/project_id")))
        .or_else(|| value_as_i64(body.pointer("/trigger/project_id")))
}

async fn resolve_trigger_webhook_secret(
    state: &GitLabPluginState,
    body: &Value,
) -> Result<String, (StatusCode, String)> {
    if let Some(plain) = body
        .get("secret")
        .or_else(|| body.pointer("/trigger/secret"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Ok(plain.to_string());
    }
    if let Some(encrypted) = body
        .get("secret_encrypted")
        .or_else(|| body.pointer("/trigger/secret_encrypted"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return decrypt_host_secret(&state.http_client, &state.host_url, encrypted)
            .await
            .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error));
    }
    Ok(String::new())
}

pub async fn sync_gitlab_project_hook(
    state: &GitLabPluginState,
    trigger_key: &str,
    body: &Value,
) -> Result<Value, (StatusCode, String)> {
    let canonical = normalize_trigger_key(trigger_key)
        .map_err(|error| (StatusCode::NOT_FOUND, error))?;
    let callback_url = body
        .get("callback_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if callback_url.is_empty()
        || (!callback_url.starts_with("http://") && !callback_url.starts_with("https://"))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "回调地址不是有效的 HTTP/HTTPS URL，请先在平台设置中配置站点地址或启用公网中继。"
                .to_string(),
        ));
    }

    let config = body
        .get("config")
        .or_else(|| body.pointer("/trigger/config"))
        .unwrap_or(&Value::Null);
    let raw_repository_id = config.get("repository_id");
    let repository_id = match raw_repository_id {
        None | Some(Value::Null) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "自动同步模式必须先选择目标 GitLab 仓库。".to_string(),
            ));
        }
        Some(Value::String(text)) if text.trim().is_empty() => {
            return Err((
                StatusCode::BAD_REQUEST,
                "自动同步模式必须先选择目标 GitLab 仓库。".to_string(),
            ));
        }
        Some(other) => value_as_i64(Some(other))
            .filter(|identifier| *identifier > 0)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("目标 GitLab 仓库 ID 无效：{other}"),
                )
            })?,
    };

    let project_id = extract_project_id_from_trigger_body(body).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "自动同步 GitLab Webhook 需要工作流归属项目。".to_string(),
        )
    })?;
    let credentials = load_project_credentials(state, project_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if credentials.access_token.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目尚未配置 GitLab Access Token，请先在项目 GitLab 设置中配置带 api 权限的 Token。"
                .to_string(),
        ));
    }

    let webhook_token = resolve_trigger_webhook_secret(state, body).await?;
    let enable_ssl_verification = config
        .get("enable_ssl_verification")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut payload = trigger_event_flags(canonical)
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    payload.insert("url".to_string(), json!(callback_url));
    payload.insert("token".to_string(), json!(webhook_token));
    payload.insert(
        "enable_ssl_verification".to_string(),
        json!(enable_ssl_verification),
    );
    let payload_value = Value::Object(payload);

    let previous_state = body
        .get("external_state")
        .or_else(|| body.pointer("/trigger/external_state"));
    let mut previous_hook_id =
        value_as_i64(previous_state.and_then(|value| value.get("hook_id")));
    let previous_repository_id =
        value_as_i64(previous_state.and_then(|value| value.get("repository_id")));

    if let (Some(old_hook_id), Some(old_repository_id)) =
        (previous_hook_id, previous_repository_id)
        && old_repository_id != repository_id
    {
        let _ = delete_project_hook(
            &state.http_client,
            &credentials.base_url,
            &credentials.access_token,
            old_repository_id,
            old_hook_id,
        )
        .await;
        previous_hook_id = None;
    }

    let mut response = None;
    if let Some(hook_id) = previous_hook_id {
        let put_response = state
            .http_client
            .put(format!(
                "{}/api/v4/projects/{repository_id}/hooks/{hook_id}",
                credentials.base_url
            ))
            .header("PRIVATE-TOKEN", &credentials.access_token)
            .json(&payload_value)
            .send()
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("连接 GitLab 更新 Webhook 失败：{error}"),
                )
            })?;
        if put_response.status() != StatusCode::NOT_FOUND {
            response = Some(put_response);
        }
    }

    let upstream = match response {
        Some(existing) => existing,
        None => state
            .http_client
            .post(format!(
                "{}/api/v4/projects/{repository_id}/hooks",
                credentials.base_url
            ))
            .header("PRIVATE-TOKEN", &credentials.access_token)
            .json(&payload_value)
            .send()
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("连接 GitLab 注册 Webhook 失败：{error}"),
                )
            })?,
    };

    let status = upstream.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目配置的 GitLab Access Token 缺少 api 写权限，无法自动注册 Webhook。请在项目 GitLab 设置中更新带 api 权限的 Token，或切换为「手动配置 Webhook」模式。"
                .to_string(),
        ));
    }
    if status != StatusCode::OK && status != StatusCode::CREATED {
        let raw_text = upstream.text().await.unwrap_or_default();
        let detail = serde_json::from_str::<Value>(&raw_text)
            .ok()
            .and_then(|parsed| {
                parsed
                    .get("message")
                    .or_else(|| parsed.get("error"))
                    .map(|value| match value {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    })
            })
            .unwrap_or_else(|| raw_text.chars().take(200).collect());
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("同步 GitLab Webhook 失败（HTTP {}）：{detail}", status.as_u16()),
        ));
    }

    let hook_data: Value = upstream.json().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("解析 GitLab Webhook 响应失败：{error}"),
        )
    })?;
    Ok(json!({
        "hook_id": hook_data.get("id").cloned().unwrap_or(Value::Null),
        "repository_id": repository_id,
        "callback_url": callback_url,
        "sync_status": "synced",
        "sync_error": "",
        "synced_at": Utc::now().to_rfc3339()
    }))
}

pub async fn cleanup_gitlab_project_hook(
    state: &GitLabPluginState,
    trigger_key: &str,
    body: &Value,
) -> Result<Value, (StatusCode, String)> {
    normalize_trigger_key(trigger_key).map_err(|error| (StatusCode::NOT_FOUND, error))?;
    let external_state = body
        .get("external_state")
        .or_else(|| body.pointer("/trigger/external_state"));
    let hook_id = value_as_i64(external_state.and_then(|value| value.get("hook_id")));
    let repository_id = value_as_i64(external_state.and_then(|value| value.get("repository_id")));
    let (Some(hook_id), Some(repository_id)) = (hook_id, repository_id) else {
        return Ok(json!({ "ok": true, "deleted": false }));
    };

    let project_id = extract_project_id_from_trigger_body(body).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "自动同步 GitLab Webhook 需要工作流归属项目。".to_string(),
        )
    })?;
    let credentials = load_project_credentials(state, project_id)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if credentials.access_token.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目尚未配置 GitLab Access Token，请先在项目 GitLab 设置中配置带 api 权限的 Token。"
                .to_string(),
        ));
    }

    delete_project_hook(
        &state.http_client,
        &credentials.base_url,
        &credentials.access_token,
        repository_id,
        hook_id,
    )
    .await?;
    Ok(json!({ "ok": true, "deleted": true }))
}

pub async fn get_gitlab_trigger_readiness(
    state: &GitLabPluginState,
    trigger_key: &str,
    project_id: Option<i64>,
) -> Result<Value, (StatusCode, String)> {
    normalize_trigger_key(trigger_key).map_err(|error| (StatusCode::NOT_FOUND, error))?;
    let credentials = match project_id {
        Some(identifier) => load_project_credentials(state, identifier)
            .await
            .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?,
        None => crate::config::build_credentials_from_maps(&json!({}), &json!({})),
    };
    let has_token = credentials.has_access_token;
    Ok(json!({
        "ready": has_token,
        "has_access_token": has_token,
        "base_url": credentials.base_url,
        "message": if has_token {
            ""
        } else {
            "当前项目尚未配置 GitLab Access Token，请先前往项目 GitLab 插件设置完成配置。"
        }
    }))
}
