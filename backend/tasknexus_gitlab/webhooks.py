from __future__ import annotations

from typing import Any
import requests

from plugin_system.crypto import decrypt_secret
from time_utils.utils import now

from .config_schema import get_gitlab_project_credentials, normalize_gitlab_base_url

DEFAULT_WEBHOOK_TIMEOUT = 15

TRIGGER_EVENT_FLAGS: dict[str, dict[str, bool]] = {
    "gitlab.push": {
        "push_events": True,
        "merge_requests_events": False,
        "tag_push_events": False,
        "pipeline_events": False,
        "releases_events": False,
        "issues_events": False,
        "note_events": False,
        "job_events": False,
        "wiki_page_events": False,
        "deployment_events": False,
    },
    "gitlab.merge_request": {
        "push_events": False,
        "merge_requests_events": True,
        "tag_push_events": False,
        "pipeline_events": False,
        "releases_events": False,
        "issues_events": False,
        "note_events": False,
        "job_events": False,
        "wiki_page_events": False,
        "deployment_events": False,
    },
    "gitlab.tag_push": {
        "push_events": False,
        "merge_requests_events": False,
        "tag_push_events": True,
        "pipeline_events": False,
        "releases_events": False,
        "issues_events": False,
        "note_events": False,
        "job_events": False,
        "wiki_page_events": False,
        "deployment_events": False,
    },
    "gitlab.pipeline": {
        "push_events": False,
        "merge_requests_events": False,
        "tag_push_events": False,
        "pipeline_events": True,
        "releases_events": False,
        "issues_events": False,
        "note_events": False,
        "job_events": False,
        "wiki_page_events": False,
        "deployment_events": False,
    },
    "gitlab.release": {
        "push_events": False,
        "merge_requests_events": False,
        "tag_push_events": False,
        "pipeline_events": False,
        "releases_events": True,
        "issues_events": False,
        "note_events": False,
        "job_events": False,
        "wiki_page_events": False,
        "deployment_events": False,
    },
}


def resolve_trigger_secret(trigger) -> str:
    encrypted = str(getattr(trigger, "secret_encrypted", "") or "").strip()
    if not encrypted:
        return ""
    return decrypt_secret(encrypted)


def get_gitlab_trigger_readiness(project) -> dict[str, Any]:
    credentials = get_gitlab_project_credentials(project)
    has_token = bool(credentials.get("has_access_token"))
    return {
        "ready": has_token,
        "has_access_token": has_token,
        "base_url": credentials.get("base_url") or "",
        "message": ""
        if has_token
        else "当前项目尚未配置 GitLab Access Token，请先前往项目 GitLab 插件设置完成配置。",
    }


def _require_gitlab_api_credentials(workflow) -> tuple[str, str]:
    project = getattr(workflow, "project", None)
    if project is None:
        raise ValueError("自动同步 GitLab Webhook 需要工作流归属项目。")
    credentials = get_gitlab_project_credentials(project)
    access_token = str(credentials.get("access_token") or "").strip()
    if not access_token:
        raise PermissionError("当前项目尚未配置 GitLab Access Token，请先在项目 GitLab 设置中配置带 api 权限的 Token。")
    return normalize_gitlab_base_url(credentials.get("base_url")), access_token


def _delete_project_hook(base_url: str, access_token: str, repository_id: int, hook_id: int) -> None:
    try:
        response = requests.delete(
            f"{base_url}/api/v4/projects/{repository_id}/hooks/{hook_id}",
            headers={"PRIVATE-TOKEN": access_token},
            timeout=DEFAULT_WEBHOOK_TIMEOUT,
        )
    except requests.RequestException as error:
        raise RuntimeError(f"连接 GitLab 删除 Webhook 失败：{error}") from error
    if response.status_code in (200, 204, 404):
        return
    if response.status_code in (401, 403):
        raise PermissionError(
            "当前项目配置的 GitLab Access Token 缺少 api 权限，无法删除远端 Webhook。"
        )
    raise RuntimeError(f"删除 GitLab Webhook 失败（HTTP {response.status_code}）。")


def sync_gitlab_project_hook(workflow, trigger, callback_url: str) -> dict[str, Any]:
    if not callback_url or not (
        callback_url.startswith("http://") or callback_url.startswith("https://")
    ):
        raise ValueError("回调地址不是有效的 HTTP/HTTPS URL，请先在平台设置中配置站点地址或启用公网中继。")

    config = trigger.config if isinstance(trigger.config, dict) else {}
    raw_repo_id = config.get("repository_id")
    if raw_repo_id in (None, ""):
        raise ValueError("自动同步模式必须先选择目标 GitLab 仓库。")
    try:
        repository_id = int(str(raw_repo_id).strip())
    except (TypeError, ValueError) as error:
        raise ValueError(f"目标 GitLab 仓库 ID 无效：{raw_repo_id}") from error

    base_url, access_token = _require_gitlab_api_credentials(workflow)
    headers = {"PRIVATE-TOKEN": access_token}
    event_flags = TRIGGER_EVENT_FLAGS.get(trigger.trigger_type, TRIGGER_EVENT_FLAGS["gitlab.push"])
    payload: dict[str, Any] = {
        "url": callback_url,
        "token": resolve_trigger_secret(trigger),
        "enable_ssl_verification": bool(config.get("enable_ssl_verification", True)),
        **event_flags,
    }

    previous_state = trigger.external_state if isinstance(trigger.external_state, dict) else {}
    previous_hook_id = previous_state.get("hook_id")
    previous_repo_id = previous_state.get("repository_id")

    if previous_hook_id and previous_repo_id and int(previous_repo_id) != repository_id:
        try:
            _delete_project_hook(base_url, access_token, int(previous_repo_id), int(previous_hook_id))
        except Exception:
            pass
        previous_hook_id = None

    response = None
    if previous_hook_id:
        try:
            response = requests.put(
                f"{base_url}/api/v4/projects/{repository_id}/hooks/{int(previous_hook_id)}",
                headers=headers,
                json=payload,
                timeout=DEFAULT_WEBHOOK_TIMEOUT,
            )
        except requests.RequestException as error:
            raise RuntimeError(f"连接 GitLab 更新 Webhook 失败：{error}") from error
        if response.status_code == 404:
            response = None

    if response is None:
        try:
            response = requests.post(
                f"{base_url}/api/v4/projects/{repository_id}/hooks",
                headers=headers,
                json=payload,
                timeout=DEFAULT_WEBHOOK_TIMEOUT,
            )
        except requests.RequestException as error:
            raise RuntimeError(f"连接 GitLab 注册 Webhook 失败：{error}") from error

    if response.status_code in (401, 403):
        raise PermissionError(
            "当前项目配置的 GitLab Access Token 缺少 api 写权限，无法自动注册 Webhook。"
            "请在项目 GitLab 设置中更新带 api 权限的 Token，或切换为「手动配置 Webhook」模式。"
        )
    if response.status_code not in (200, 201):
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict):
                detail = str(body.get("message") or body.get("error") or "")
        except ValueError:
            detail = response.text[:200]
        raise RuntimeError(f"同步 GitLab Webhook 失败（HTTP {response.status_code}）：{detail}")

    hook_data = response.json() or {}
    return {
        "hook_id": hook_data.get("id"),
        "repository_id": repository_id,
        "callback_url": callback_url,
        "sync_status": "synced",
        "sync_error": "",
        "synced_at": now().isoformat(),
    }


def cleanup_gitlab_project_hook(workflow, trigger) -> None:
    external_state = trigger.external_state if isinstance(trigger.external_state, dict) else {}
    hook_id = external_state.get("hook_id")
    repository_id = external_state.get("repository_id")
    if not hook_id or not repository_id:
        return
    base_url, access_token = _require_gitlab_api_credentials(workflow)
    _delete_project_hook(base_url, access_token, int(repository_id), int(hook_id))
