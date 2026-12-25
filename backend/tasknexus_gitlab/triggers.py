from __future__ import annotations

import fnmatch
import hmac
from pathlib import PurePosixPath
import re
from typing import Any

from plugin_system.base import PluginWorkflowTriggerOutput, PluginWorkflowTriggerType

from .webhooks import (
    cleanup_gitlab_project_hook,
    get_gitlab_trigger_readiness,
    resolve_trigger_secret,
    sync_gitlab_project_hook,
)

ZERO_COMMIT_SHA = "0" * 40
SKIP_CI_PATTERN = re.compile(r"\[(?:skip ci|ci skip)\]", re.IGNORECASE)
MR_ACTIONS = ("open", "update", "merge", "close", "reopen", "approved", "unapproved")
PIPELINE_STATUSES = ("success", "failed", "canceled", "running", "pending", "manual", "skipped")
RELEASE_ACTIONS = ("create", "update", "delete")


def _normalize_string_list(raw: object) -> list[str]:
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        return [item.strip() for item in raw.split(",") if item.strip()]
    if isinstance(raw, list):
        result: list[str] = []
        for item in raw:
            text = str(item or "").strip()
            if text and text not in result:
                result.append(text)
        return result
    raise ValueError("过滤规则列表格式无效，应为字符串数组。")


def _normalize_optional_int(raw: object, field_label: str) -> int | None:
    if raw in (None, ""):
        return None
    try:
        parsed = int(str(raw).strip())
    except (TypeError, ValueError) as error:
        raise ValueError(f"{field_label} 必须是整数。") from error
    if parsed <= 0:
        raise ValueError(f"{field_label} 必须是正整数。")
    return parsed


def _normalize_repo_fields(raw_config: dict[str, Any]) -> dict[str, Any]:
    return {
        "repository_id": _normalize_optional_int(raw_config.get("repository_id"), "目标仓库 ID"),
        "repository_path": str(raw_config.get("repository_path") or "").strip(),
        "repository_url": str(raw_config.get("repository_url") or "").strip(),
        "enable_ssl_verification": bool(raw_config.get("enable_ssl_verification", True)),
    }


def _matches_any_glob(value: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def _matches_path_glob(file_path: str, pattern: str) -> bool:
    normalized_path = str(file_path or "").strip().lstrip("/")
    normalized_pattern = str(pattern or "").strip().lstrip("/")
    if not normalized_pattern:
        return False
    if "**" in normalized_pattern:
        try:
            if PurePosixPath(normalized_path).match(normalized_pattern):
                return True
        except ValueError:
            pass
        regex_pattern = (
            "^"
            + re.escape(normalized_pattern)
            .replace(r"\*\*/", "(?:.+/)?")
            .replace(r"\*\*", ".*")
            .replace(r"\*", "[^/]*")
            .replace(r"\?", "[^/]")
            + "$"
        )
        return bool(re.match(regex_pattern, normalized_path))
    return fnmatch.fnmatchcase(normalized_path, normalized_pattern)


def _matches_repository(payload: dict[str, Any], config: dict[str, Any]) -> tuple[bool, str]:
    project_info = payload.get("project") if isinstance(payload.get("project"), dict) else {}
    payload_repo_id = project_info.get("id") or payload.get("project_id")
    payload_repo_path = str(project_info.get("path_with_namespace") or "").strip()

    expected_repo_id = config.get("repository_id")
    if expected_repo_id is not None and payload_repo_id is not None:
        if int(payload_repo_id) != int(expected_repo_id):
            return False, f"仓库 ID #{payload_repo_id} 与配置的目标仓库 #{expected_repo_id} 不匹配。"

    expected_repo_path = str(config.get("repository_path") or "").strip()
    if expected_repo_path and payload_repo_path:
        if not fnmatch.fnmatchcase(payload_repo_path.lower(), expected_repo_path.lower()):
            return False, f"仓库路径 {payload_repo_path} 未匹配规则 {expected_repo_path}。"

    return True, ""


def _common_repo_outputs(payload: dict[str, Any], event_type: str) -> dict[str, Any]:
    project_info = payload.get("project") if isinstance(payload.get("project"), dict) else {}
    return {
        "event_type": event_type,
        "repo_id": project_info.get("id") or payload.get("project_id") or 0,
        "repo_name": str(project_info.get("name") or ""),
        "repo_path": str(project_info.get("path_with_namespace") or ""),
        "repo_url": str(project_info.get("git_http_url") or project_info.get("http_url") or project_info.get("web_url") or ""),
        "raw_payload": payload,
    }


def verify_gitlab_webhook(request, trigger, _config: dict[str, Any]) -> None:
    expected_secret = resolve_trigger_secret(trigger)
    if not expected_secret:
        return
    provided = str(request.headers.get("X-Gitlab-Token") or "")
    if not hmac.compare_digest(provided, expected_secret):
        raise PermissionError("X-Gitlab-Token 密钥校验失败。")


def validate_push_config(_workflow, raw_config: dict[str, Any]) -> dict[str, Any]:
    config = raw_config if isinstance(raw_config, dict) else {}
    commit_pattern = str(config.get("commit_message_pattern") or "").strip()
    if commit_pattern:
        try:
            re.compile(commit_pattern)
        except re.error as error:
            raise ValueError(f"提交信息正则表达式无效：{error}") from error
    return {
        **_normalize_repo_fields(config),
        "branch_patterns": _normalize_string_list(config.get("branch_patterns")),
        "branch_exclude_patterns": _normalize_string_list(config.get("branch_exclude_patterns")),
        "path_include_patterns": _normalize_string_list(config.get("path_include_patterns")),
        "path_exclude_patterns": _normalize_string_list(config.get("path_exclude_patterns")),
        "author_patterns": _normalize_string_list(config.get("author_patterns")),
        "commit_message_pattern": commit_pattern,
        "ignore_branch_delete": bool(config.get("ignore_branch_delete", True)),
        "ignore_skip_ci": bool(config.get("ignore_skip_ci", True)),
    }


def evaluate_push_webhook(request, _trigger, config: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request.data) if isinstance(request.data, dict) else {}
    object_kind = str(payload.get("object_kind") or payload.get("event_name") or "").strip().lower()
    if object_kind != "push":
        return {
            "matched": False,
            "event_type": object_kind or "unknown",
            "event_summary": f"收到非 Push 事件 ({object_kind or 'unknown'})",
            "reason": "事件类型不是 push，已跳过。",
        }

    repo_ok, repo_reason = _matches_repository(payload, config)
    if not repo_ok:
        return {"matched": False, "event_type": "push", "event_summary": "GitLab Push", "reason": repo_reason}

    raw_ref = str(payload.get("ref") or "")
    branch = raw_ref[len("refs/heads/"):] if raw_ref.startswith("refs/heads/") else raw_ref
    after_sha = str(payload.get("after") or payload.get("checkout_sha") or "")
    before_sha = str(payload.get("before") or "")

    if config.get("ignore_branch_delete", True) and after_sha == ZERO_COMMIT_SHA:
        return {
            "matched": False,
            "event_type": "push",
            "event_summary": f"删除分支 {branch}",
            "reason": "已启用忽略分支删除事件。",
        }

    branch_patterns = config.get("branch_patterns") or []
    if branch_patterns and not _matches_any_glob(branch, branch_patterns):
        return {
            "matched": False,
            "event_type": "push",
            "event_summary": f"Push {branch}",
            "reason": f"分支 {branch} 未匹配白名单规则：{', '.join(branch_patterns)}",
        }

    branch_excludes = config.get("branch_exclude_patterns") or []
    if branch_excludes and _matches_any_glob(branch, branch_excludes):
        return {
            "matched": False,
            "event_type": "push",
            "event_summary": f"Push {branch}",
            "reason": f"分支 {branch} 命中排除规则：{', '.join(branch_excludes)}",
        }

    commits = payload.get("commits") if isinstance(payload.get("commits"), list) else []
    changed_files_set: set[str] = set()
    commit_messages: list[str] = []
    for commit in commits:
        if not isinstance(commit, dict):
            continue
        for key in ("added", "modified", "removed"):
            files = commit.get(key)
            if isinstance(files, list):
                changed_files_set.update(str(file_path) for file_path in files if file_path)
        message = str(commit.get("message") or "")
        if message:
            commit_messages.append(message)
    changed_files = sorted(changed_files_set)

    latest_commit = commits[-1] if commits and isinstance(commits[-1], dict) else {}
    latest_message = str(latest_commit.get("message") or "")
    latest_title = str(latest_commit.get("title") or (latest_message.splitlines()[0] if latest_message else ""))

    if config.get("ignore_skip_ci", True) and latest_message and SKIP_CI_PATTERN.search(latest_message):
        return {
            "matched": False,
            "event_type": "push",
            "event_summary": f"Push {branch} ([skip ci])",
            "reason": "最新提交包含 [skip ci] / [ci skip]，已跳过。",
        }

    author_patterns = config.get("author_patterns") or []
    pusher_name = str(payload.get("user_name") or "")
    pusher_username = str(payload.get("user_username") or "")
    pusher_email = str(payload.get("user_email") or "")
    if author_patterns:
        candidates = [value for value in (pusher_username, pusher_name, pusher_email) if value]
        if not any(_matches_any_glob(candidate, author_patterns) for candidate in candidates):
            return {
                "matched": False,
                "event_type": "push",
                "event_summary": f"Push {branch} by {pusher_username or pusher_name}",
                "reason": f"推送者 {pusher_username or pusher_name} 未匹配过滤规则。",
            }

    commit_pattern = str(config.get("commit_message_pattern") or "").strip()
    if commit_pattern and not any(re.search(commit_pattern, msg) for msg in commit_messages):
        return {
            "matched": False,
            "event_type": "push",
            "event_summary": f"Push {branch}",
            "reason": f"提交说明未匹配正则：{commit_pattern}",
        }

    path_includes = config.get("path_include_patterns") or []
    if path_includes:
        if not any(
            _matches_path_glob(file_path, pattern)
            for file_path in changed_files
            for pattern in path_includes
        ):
            return {
                "matched": False,
                "event_type": "push",
                "event_summary": f"Push {branch}",
                "reason": f"变更文件未命中包含路径规则：{', '.join(path_includes)}",
            }

    path_excludes = config.get("path_exclude_patterns") or []
    if path_excludes and changed_files:
        remaining = [
            file_path
            for file_path in changed_files
            if not any(_matches_path_glob(file_path, pattern) for pattern in path_excludes)
        ]
        if not remaining:
            return {
                "matched": False,
                "event_type": "push",
                "event_summary": f"Push {branch}",
                "reason": "全部变更文件均命中忽略路径规则。",
            }

    short_sha = after_sha[:8]
    commits_count = int(payload.get("total_commits_count") or len(commits))
    outputs = {
        **_common_repo_outputs(payload, "push"),
        "branch": branch,
        "ref": raw_ref,
        "before_sha": before_sha,
        "commit_sha": after_sha,
        "commit_short_sha": short_sha,
        "commit_message": latest_message,
        "commit_title": latest_title,
        "commit_url": str(latest_commit.get("url") or ""),
        "pusher_name": pusher_name,
        "pusher_username": pusher_username,
        "pusher_email": pusher_email,
        "changed_files": changed_files,
        "commits_count": commits_count,
    }
    return {
        "matched": True,
        "event_type": "push",
        "event_summary": f"Push {branch} · {pusher_name or pusher_username or 'GitLab'} ({short_sha})",
        "outputs": outputs,
    }


def validate_merge_request_config(_workflow, raw_config: dict[str, Any]) -> dict[str, Any]:
    config = raw_config if isinstance(raw_config, dict) else {}
    actions = [item.lower() for item in _normalize_string_list(config.get("actions"))]
    if not actions:
        actions = ["open", "update"]
    invalid = [action for action in actions if action not in MR_ACTIONS]
    if invalid:
        raise ValueError(f"Merge Request 动作不支持：{', '.join(invalid)}")
    return {
        **_normalize_repo_fields(config),
        "actions": actions,
        "source_branch_patterns": _normalize_string_list(config.get("source_branch_patterns")),
        "target_branch_patterns": _normalize_string_list(config.get("target_branch_patterns")),
        "label_patterns": _normalize_string_list(config.get("label_patterns")),
        "skip_draft": bool(config.get("skip_draft", True)),
        "only_code_changes_on_update": bool(config.get("only_code_changes_on_update", True)),
    }


def evaluate_merge_request_webhook(request, _trigger, config: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request.data) if isinstance(request.data, dict) else {}
    object_kind = str(payload.get("object_kind") or "").strip().lower()
    if object_kind != "merge_request":
        return {
            "matched": False,
            "event_type": object_kind or "unknown",
            "event_summary": f"收到非 Merge Request 事件 ({object_kind or 'unknown'})",
            "reason": "事件类型不是 merge_request，已跳过。",
        }

    repo_ok, repo_reason = _matches_repository(payload, config)
    if not repo_ok:
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": "GitLab Merge Request",
            "reason": repo_reason,
        }

    attrs = payload.get("object_attributes") if isinstance(payload.get("object_attributes"), dict) else {}
    action = str(attrs.get("action") or "").strip().lower()
    mr_iid = attrs.get("iid") or 0
    mr_title = str(attrs.get("title") or "")
    source_branch = str(attrs.get("source_branch") or "")
    target_branch = str(attrs.get("target_branch") or "")
    is_draft = bool(attrs.get("draft") or attrs.get("work_in_progress"))

    allowed_actions = config.get("actions") or ["open", "update"]
    if action not in allowed_actions:
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": f"MR !{mr_iid} ({action})",
            "reason": f"MR 动作 {action} 未在监听列表（{', '.join(allowed_actions)}）中。",
        }

    if config.get("skip_draft", True) and is_draft:
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": f"MR !{mr_iid} (Draft)",
            "reason": "已开启跳过 Draft / WIP 合并请求。",
        }

    if action == "update" and config.get("only_code_changes_on_update", True):
        if not attrs.get("oldrev"):
            return {
                "matched": False,
                "event_type": "merge_request",
                "event_summary": f"MR !{mr_iid} (update)",
                "reason": "本次 MR 更新未包含新提交（oldrev 为空），已跳过。",
            }

    source_patterns = config.get("source_branch_patterns") or []
    if source_patterns and not _matches_any_glob(source_branch, source_patterns):
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": f"MR !{mr_iid} ({source_branch} -> {target_branch})",
            "reason": f"源分支 {source_branch} 未匹配规则：{', '.join(source_patterns)}",
        }

    target_patterns = config.get("target_branch_patterns") or []
    if target_patterns and not _matches_any_glob(target_branch, target_patterns):
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": f"MR !{mr_iid} ({source_branch} -> {target_branch})",
            "reason": f"目标分支 {target_branch} 未匹配规则：{', '.join(target_patterns)}",
        }

    raw_labels = payload.get("labels") if isinstance(payload.get("labels"), list) else []
    labels = [
        str(item.get("title") or "")
        for item in raw_labels
        if isinstance(item, dict) and item.get("title")
    ]
    label_patterns = config.get("label_patterns") or []
    if label_patterns and not any(_matches_any_glob(label, label_patterns) for label in labels):
        return {
            "matched": False,
            "event_type": "merge_request",
            "event_summary": f"MR !{mr_iid}",
            "reason": f"MR 标签 {labels} 未命中要求标签：{', '.join(label_patterns)}",
        }

    user_info = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    last_commit = attrs.get("last_commit") if isinstance(attrs.get("last_commit"), dict) else {}
    outputs = {
        **_common_repo_outputs(payload, "merge_request"),
        "mr_iid": mr_iid,
        "mr_id": attrs.get("id") or 0,
        "mr_action": action,
        "mr_state": str(attrs.get("state") or ""),
        "mr_title": mr_title,
        "mr_description": str(attrs.get("description") or ""),
        "mr_url": str(attrs.get("url") or ""),
        "source_branch": source_branch,
        "target_branch": target_branch,
        "last_commit_sha": str(last_commit.get("id") or ""),
        "author_name": str(user_info.get("name") or ""),
        "author_username": str(user_info.get("username") or ""),
        "labels": labels,
        "is_draft": is_draft,
    }
    return {
        "matched": True,
        "event_type": "merge_request",
        "event_summary": f"MR !{mr_iid} {action} · {source_branch} → {target_branch}",
        "outputs": outputs,
    }


def validate_tag_push_config(_workflow, raw_config: dict[str, Any]) -> dict[str, Any]:
    config = raw_config if isinstance(raw_config, dict) else {}
    return {
        **_normalize_repo_fields(config),
        "tag_patterns": _normalize_string_list(config.get("tag_patterns")),
        "tag_exclude_patterns": _normalize_string_list(config.get("tag_exclude_patterns")),
        "ignore_tag_delete": bool(config.get("ignore_tag_delete", True)),
    }


def evaluate_tag_push_webhook(request, _trigger, config: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request.data) if isinstance(request.data, dict) else {}
    object_kind = str(payload.get("object_kind") or payload.get("event_name") or "").strip().lower()
    if object_kind != "tag_push":
        return {
            "matched": False,
            "event_type": object_kind or "unknown",
            "event_summary": f"收到非 Tag Push 事件 ({object_kind or 'unknown'})",
            "reason": "事件类型不是 tag_push，已跳过。",
        }

    repo_ok, repo_reason = _matches_repository(payload, config)
    if not repo_ok:
        return {"matched": False, "event_type": "tag_push", "event_summary": "GitLab Tag Push", "reason": repo_reason}

    raw_ref = str(payload.get("ref") or "")
    tag_name = raw_ref[len("refs/tags/"):] if raw_ref.startswith("refs/tags/") else raw_ref
    after_sha = str(payload.get("after") or payload.get("checkout_sha") or "")

    if config.get("ignore_tag_delete", True) and after_sha == ZERO_COMMIT_SHA:
        return {
            "matched": False,
            "event_type": "tag_push",
            "event_summary": f"删除标签 {tag_name}",
            "reason": "已启用忽略标签删除事件。",
        }

    tag_patterns = config.get("tag_patterns") or []
    if tag_patterns and not _matches_any_glob(tag_name, tag_patterns):
        return {
            "matched": False,
            "event_type": "tag_push",
            "event_summary": f"Tag {tag_name}",
            "reason": f"标签 {tag_name} 未匹配规则：{', '.join(tag_patterns)}",
        }

    tag_excludes = config.get("tag_exclude_patterns") or []
    if tag_excludes and _matches_any_glob(tag_name, tag_excludes):
        return {
            "matched": False,
            "event_type": "tag_push",
            "event_summary": f"Tag {tag_name}",
            "reason": f"标签 {tag_name} 命中排除规则：{', '.join(tag_excludes)}",
        }

    outputs = {
        **_common_repo_outputs(payload, "tag_push"),
        "tag_name": tag_name,
        "ref": raw_ref,
        "commit_sha": after_sha,
        "commit_short_sha": after_sha[:8],
        "tag_message": str(payload.get("message") or ""),
        "pusher_name": str(payload.get("user_name") or ""),
        "pusher_username": str(payload.get("user_username") or ""),
    }
    return {
        "matched": True,
        "event_type": "tag_push",
        "event_summary": f"Tag {tag_name} · {after_sha[:8]}",
        "outputs": outputs,
    }


def validate_pipeline_config(_workflow, raw_config: dict[str, Any]) -> dict[str, Any]:
    config = raw_config if isinstance(raw_config, dict) else {}
    statuses = [item.lower() for item in _normalize_string_list(config.get("statuses"))]
    if not statuses:
        statuses = ["success"]
    invalid = [item for item in statuses if item not in PIPELINE_STATUSES]
    if invalid:
        raise ValueError(f"Pipeline 状态不支持：{', '.join(invalid)}")
    return {
        **_normalize_repo_fields(config),
        "statuses": statuses,
        "ref_patterns": _normalize_string_list(config.get("ref_patterns")),
        "sources": [item.lower() for item in _normalize_string_list(config.get("sources"))],
    }


def evaluate_pipeline_webhook(request, _trigger, config: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request.data) if isinstance(request.data, dict) else {}
    object_kind = str(payload.get("object_kind") or "").strip().lower()
    if object_kind != "pipeline":
        return {
            "matched": False,
            "event_type": object_kind or "unknown",
            "event_summary": f"收到非 Pipeline 事件 ({object_kind or 'unknown'})",
            "reason": "事件类型不是 pipeline，已跳过。",
        }

    repo_ok, repo_reason = _matches_repository(payload, config)
    if not repo_ok:
        return {"matched": False, "event_type": "pipeline", "event_summary": "GitLab Pipeline", "reason": repo_reason}

    attrs = payload.get("object_attributes") if isinstance(payload.get("object_attributes"), dict) else {}
    pipeline_id = attrs.get("id") or 0
    pipeline_status = str(attrs.get("status") or "").strip().lower()
    pipeline_ref = str(attrs.get("ref") or "")
    pipeline_source = str(attrs.get("source") or "").strip().lower()

    allowed_statuses = config.get("statuses") or ["success"]
    if pipeline_status not in allowed_statuses:
        return {
            "matched": False,
            "event_type": "pipeline",
            "event_summary": f"Pipeline #{pipeline_id} ({pipeline_status})",
            "reason": f"流水线状态 {pipeline_status} 不在监听列表（{', '.join(allowed_statuses)}）中。",
        }

    ref_patterns = config.get("ref_patterns") or []
    if ref_patterns and not _matches_any_glob(pipeline_ref, ref_patterns):
        return {
            "matched": False,
            "event_type": "pipeline",
            "event_summary": f"Pipeline #{pipeline_id} ({pipeline_ref})",
            "reason": f"分支/标签 {pipeline_ref} 未匹配规则：{', '.join(ref_patterns)}",
        }

    allowed_sources = config.get("sources") or []
    if allowed_sources and pipeline_source not in allowed_sources:
        return {
            "matched": False,
            "event_type": "pipeline",
            "event_summary": f"Pipeline #{pipeline_id} ({pipeline_source})",
            "reason": f"触发来源 {pipeline_source} 未命中过滤规则。",
        }

    user_info = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    outputs = {
        **_common_repo_outputs(payload, "pipeline"),
        "pipeline_id": pipeline_id,
        "pipeline_status": pipeline_status,
        "pipeline_ref": pipeline_ref,
        "pipeline_tag": bool(attrs.get("tag")),
        "pipeline_sha": str(attrs.get("sha") or ""),
        "pipeline_source": pipeline_source,
        "pipeline_duration": int(attrs.get("duration") or 0),
        "pipeline_url": str(attrs.get("url") or ""),
        "trigger_user": str(user_info.get("username") or user_info.get("name") or ""),
    }
    return {
        "matched": True,
        "event_type": "pipeline",
        "event_summary": f"Pipeline #{pipeline_id} {pipeline_status} · {pipeline_ref}",
        "outputs": outputs,
    }


def validate_release_config(_workflow, raw_config: dict[str, Any]) -> dict[str, Any]:
    config = raw_config if isinstance(raw_config, dict) else {}
    actions = [item.lower() for item in _normalize_string_list(config.get("actions"))]
    if not actions:
        actions = ["create"]
    invalid = [item for item in actions if item not in RELEASE_ACTIONS]
    if invalid:
        raise ValueError(f"Release 动作不支持：{', '.join(invalid)}")
    return {
        **_normalize_repo_fields(config),
        "actions": actions,
        "tag_patterns": _normalize_string_list(config.get("tag_patterns")),
    }


def evaluate_release_webhook(request, _trigger, config: dict[str, Any]) -> dict[str, Any]:
    payload = dict(request.data) if isinstance(request.data, dict) else {}
    object_kind = str(payload.get("object_kind") or "").strip().lower()
    if object_kind != "release":
        return {
            "matched": False,
            "event_type": object_kind or "unknown",
            "event_summary": f"收到非 Release 事件 ({object_kind or 'unknown'})",
            "reason": "事件类型不是 release，已跳过。",
        }

    repo_ok, repo_reason = _matches_repository(payload, config)
    if not repo_ok:
        return {"matched": False, "event_type": "release", "event_summary": "GitLab Release", "reason": repo_reason}

    action = str(payload.get("action") or "").strip().lower()
    tag_name = str(payload.get("tag") or "")
    release_name = str(payload.get("name") or tag_name)

    allowed_actions = config.get("actions") or ["create"]
    if action not in allowed_actions:
        return {
            "matched": False,
            "event_type": "release",
            "event_summary": f"Release {release_name} ({action})",
            "reason": f"Release 动作 {action} 不在监听列表（{', '.join(allowed_actions)}）中。",
        }

    tag_patterns = config.get("tag_patterns") or []
    if tag_patterns and not _matches_any_glob(tag_name, tag_patterns):
        return {
            "matched": False,
            "event_type": "release",
            "event_summary": f"Release {release_name}",
            "reason": f"标签 {tag_name} 未匹配规则：{', '.join(tag_patterns)}",
        }

    commit_info = payload.get("commit") if isinstance(payload.get("commit"), dict) else {}
    outputs = {
        **_common_repo_outputs(payload, "release"),
        "release_action": action,
        "release_name": release_name,
        "tag_name": tag_name,
        "release_description": str(payload.get("description") or ""),
        "release_url": str(payload.get("url") or ""),
        "commit_sha": str(commit_info.get("id") or ""),
        "released_at": str(payload.get("released_at") or ""),
    }
    return {
        "matched": True,
        "event_type": "release",
        "event_summary": f"Release {release_name} ({action}) · {tag_name}",
        "outputs": outputs,
    }


def _repo_output_definitions() -> tuple[PluginWorkflowTriggerOutput, ...]:
    return (
        PluginWorkflowTriggerOutput("event_type", "事件类型", "string", "gitlab_event_type"),
        PluginWorkflowTriggerOutput("repo_id", "仓库 ID", "int", "gitlab_repo_id"),
        PluginWorkflowTriggerOutput("repo_name", "仓库名", "string", "gitlab_repo_name"),
        PluginWorkflowTriggerOutput("repo_path", "仓库完整路径", "string", "gitlab_repo_path"),
        PluginWorkflowTriggerOutput("repo_url", "仓库地址", "string", "gitlab_repo_url"),
    )


def get_gitlab_workflow_trigger_types() -> list[PluginWorkflowTriggerType]:
    repo_outputs = _repo_output_definitions()
    raw_output = PluginWorkflowTriggerOutput("raw_payload", "原始事件 JSON", "dict", "")
    return [
        PluginWorkflowTriggerType(
            key="push",
            name="GitLab Push",
            description="代码推送时按分支、变更文件路径、提交者与提交信息过滤并自动触发工作流。",
            icon="icon-[ri--gitlab-line]",
            category="GitLab 触发器",
            kind="webhook",
            supports_auto_sync=True,
            outputs=(
                *repo_outputs,
                PluginWorkflowTriggerOutput("branch", "推送分支名", "string", "gitlab_branch"),
                PluginWorkflowTriggerOutput("ref", "原始 Git Ref", "string", "gitlab_ref"),
                PluginWorkflowTriggerOutput("before_sha", "推送前 SHA", "string", "gitlab_before_sha"),
                PluginWorkflowTriggerOutput("commit_sha", "最新提交 SHA", "string", "gitlab_commit_sha"),
                PluginWorkflowTriggerOutput("commit_short_sha", "最新提交短 SHA", "string", "gitlab_commit_short_sha"),
                PluginWorkflowTriggerOutput("commit_message", "提交说明", "string", "gitlab_commit_message"),
                PluginWorkflowTriggerOutput("commit_title", "提交标题", "string", "gitlab_commit_title"),
                PluginWorkflowTriggerOutput("commit_url", "提交链接", "string", "gitlab_commit_url"),
                PluginWorkflowTriggerOutput("pusher_name", "推送人姓名", "string", "gitlab_pusher_name"),
                PluginWorkflowTriggerOutput("pusher_username", "推送人用户名", "string", "gitlab_pusher_username"),
                PluginWorkflowTriggerOutput("pusher_email", "推送人邮箱", "string", "gitlab_pusher_email"),
                PluginWorkflowTriggerOutput("changed_files", "变更文件列表", "list", "gitlab_changed_files"),
                PluginWorkflowTriggerOutput("commits_count", "提交数量", "int", "gitlab_commits_count"),
                raw_output,
            ),
            validate_config=validate_push_config,
            verify_webhook=verify_gitlab_webhook,
            evaluate_webhook=evaluate_push_webhook,
            sync_external=sync_gitlab_project_hook,
            cleanup_external=cleanup_gitlab_project_hook,
            get_project_readiness=get_gitlab_trigger_readiness,
        ),
        PluginWorkflowTriggerType(
            key="merge_request",
            name="GitLab Merge Request",
            description="合并请求创建、更新、审批或合并时按分支、标签与 Draft 状态过滤触发。",
            icon="icon-[ri--git-pull-request-line]",
            category="GitLab 触发器",
            kind="webhook",
            supports_auto_sync=True,
            outputs=(
                *repo_outputs,
                PluginWorkflowTriggerOutput("mr_iid", "MR 编号 (!iid)", "int", "gitlab_mr_iid"),
                PluginWorkflowTriggerOutput("mr_id", "MR 全局 ID", "int", "gitlab_mr_id"),
                PluginWorkflowTriggerOutput("mr_action", "MR 动作", "string", "gitlab_mr_action"),
                PluginWorkflowTriggerOutput("mr_state", "MR 状态", "string", "gitlab_mr_state"),
                PluginWorkflowTriggerOutput("mr_title", "MR 标题", "string", "gitlab_mr_title"),
                PluginWorkflowTriggerOutput("mr_description", "MR 描述", "string", "gitlab_mr_description"),
                PluginWorkflowTriggerOutput("mr_url", "MR 链接", "string", "gitlab_mr_url"),
                PluginWorkflowTriggerOutput("source_branch", "源分支", "string", "gitlab_source_branch"),
                PluginWorkflowTriggerOutput("target_branch", "目标分支", "string", "gitlab_target_branch"),
                PluginWorkflowTriggerOutput("last_commit_sha", "最新提交 SHA", "string", "gitlab_commit_sha"),
                PluginWorkflowTriggerOutput("author_name", "操作人姓名", "string", "gitlab_author_name"),
                PluginWorkflowTriggerOutput("author_username", "操作人用户名", "string", "gitlab_author_username"),
                PluginWorkflowTriggerOutput("labels", "MR 标签列表", "list", "gitlab_mr_labels"),
                PluginWorkflowTriggerOutput("is_draft", "是否为草稿", "bool", "gitlab_mr_is_draft"),
                raw_output,
            ),
            validate_config=validate_merge_request_config,
            verify_webhook=verify_gitlab_webhook,
            evaluate_webhook=evaluate_merge_request_webhook,
            sync_external=sync_gitlab_project_hook,
            cleanup_external=cleanup_gitlab_project_hook,
            get_project_readiness=get_gitlab_trigger_readiness,
        ),
        PluginWorkflowTriggerType(
            key="tag_push",
            name="GitLab Tag Push",
            description="推送符合规则的 Git 标签（Tag）时自动触发工作流。",
            icon="icon-[ri--price-tag-3-line]",
            category="GitLab 触发器",
            kind="webhook",
            supports_auto_sync=True,
            outputs=(
                *repo_outputs,
                PluginWorkflowTriggerOutput("tag_name", "标签名", "string", "gitlab_tag_name"),
                PluginWorkflowTriggerOutput("ref", "原始 Git Ref", "string", "gitlab_ref"),
                PluginWorkflowTriggerOutput("commit_sha", "标签指向 SHA", "string", "gitlab_commit_sha"),
                PluginWorkflowTriggerOutput("commit_short_sha", "标签短 SHA", "string", "gitlab_commit_short_sha"),
                PluginWorkflowTriggerOutput("tag_message", "标签说明", "string", "gitlab_tag_message"),
                PluginWorkflowTriggerOutput("pusher_name", "推送人姓名", "string", "gitlab_pusher_name"),
                PluginWorkflowTriggerOutput("pusher_username", "推送人用户名", "string", "gitlab_pusher_username"),
                raw_output,
            ),
            validate_config=validate_tag_push_config,
            verify_webhook=verify_gitlab_webhook,
            evaluate_webhook=evaluate_tag_push_webhook,
            sync_external=sync_gitlab_project_hook,
            cleanup_external=cleanup_gitlab_project_hook,
            get_project_readiness=get_gitlab_trigger_readiness,
        ),
        PluginWorkflowTriggerType(
            key="pipeline",
            name="GitLab Pipeline",
            description="GitLab CI 流水线达到指定状态（如 success / failed）时自动触发工作流。",
            icon="icon-[ri--git-commit-line]",
            category="GitLab 触发器",
            kind="webhook",
            supports_auto_sync=True,
            outputs=(
                *repo_outputs,
                PluginWorkflowTriggerOutput("pipeline_id", "流水线 ID", "int", "gitlab_pipeline_id"),
                PluginWorkflowTriggerOutput("pipeline_status", "流水线状态", "string", "gitlab_pipeline_status"),
                PluginWorkflowTriggerOutput("pipeline_ref", "分支或标签", "string", "gitlab_pipeline_ref"),
                PluginWorkflowTriggerOutput("pipeline_tag", "是否为标签触发", "bool", "gitlab_pipeline_tag"),
                PluginWorkflowTriggerOutput("pipeline_sha", "提交 SHA", "string", "gitlab_commit_sha"),
                PluginWorkflowTriggerOutput("pipeline_source", "触发来源", "string", "gitlab_pipeline_source"),
                PluginWorkflowTriggerOutput("pipeline_duration", "执行耗时（秒）", "int", "gitlab_pipeline_duration"),
                PluginWorkflowTriggerOutput("pipeline_url", "流水线链接", "string", "gitlab_pipeline_url"),
                PluginWorkflowTriggerOutput("trigger_user", "触发人", "string", "gitlab_trigger_user"),
                raw_output,
            ),
            validate_config=validate_pipeline_config,
            verify_webhook=verify_gitlab_webhook,
            evaluate_webhook=evaluate_pipeline_webhook,
            sync_external=sync_gitlab_project_hook,
            cleanup_external=cleanup_gitlab_project_hook,
            get_project_readiness=get_gitlab_trigger_readiness,
        ),
        PluginWorkflowTriggerType(
            key="release",
            name="GitLab Release",
            description="创建、更新或删除 GitLab Release 发布时自动触发工作流。",
            icon="icon-[ri--rocket-2-line]",
            category="GitLab 触发器",
            kind="webhook",
            supports_auto_sync=True,
            outputs=(
                *repo_outputs,
                PluginWorkflowTriggerOutput("release_action", "发布动作", "string", "gitlab_release_action"),
                PluginWorkflowTriggerOutput("release_name", "发布名称", "string", "gitlab_release_name"),
                PluginWorkflowTriggerOutput("tag_name", "关联标签名", "string", "gitlab_tag_name"),
                PluginWorkflowTriggerOutput("release_description", "发布说明", "string", "gitlab_release_description"),
                PluginWorkflowTriggerOutput("release_url", "发布链接", "string", "gitlab_release_url"),
                PluginWorkflowTriggerOutput("commit_sha", "关联提交 SHA", "string", "gitlab_commit_sha"),
                PluginWorkflowTriggerOutput("released_at", "发布时间", "string", "gitlab_released_at"),
                raw_output,
            ),
            validate_config=validate_release_config,
            verify_webhook=verify_gitlab_webhook,
            evaluate_webhook=evaluate_release_webhook,
            sync_external=sync_gitlab_project_hook,
            cleanup_external=cleanup_gitlab_project_hook,
            get_project_readiness=get_gitlab_trigger_readiness,
        ),
    ]
