import requests

from .config_schema import (
    PLUGIN_ID,
    get_gitlab_project_credentials,
    normalize_gitlab_base_url,
)

DEFAULT_REQUEST_TIMEOUT = 15


def list_gitlab_repositories(
    project,
    search: str = "",
    page: int = 1,
    per_page: int = 50,
) -> list[dict]:
    credentials = get_gitlab_project_credentials(project)
    access_token = str(credentials.get("access_token") or "").strip()
    if not access_token:
        return []

    base_url = normalize_gitlab_base_url(credentials.get("base_url"))
    params: dict[str, object] = {
        "membership": "true",
        "simple": "true",
        "archived": "false",
        "order_by": "last_activity_at",
        "sort": "desc",
        "page": max(1, int(page or 1)),
        "per_page": max(1, min(100, int(per_page or 50))),
    }
    keyword = str(search or "").strip()
    if keyword:
        params["search"] = keyword

    try:
        response = requests.get(
            f"{base_url}/api/v4/projects",
            headers={"PRIVATE-TOKEN": access_token},
            params=params,
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"连接 GitLab 服务器失败：{exc}") from exc

    if response.status_code in (401, 403):
        raise PermissionError("GitLab Access Token 认证失败或缺少 read_api 权限")
    if response.status_code != 200:
        raise RuntimeError(f"获取 GitLab 仓库列表失败（HTTP {response.status_code}）")

    payload = response.json()
    if not isinstance(payload, list):
        raise RuntimeError("GitLab 仓库列表响应格式异常")

    repositories: list[dict] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        repo_url = str(item.get("http_url_to_repo") or "").strip()
        if not repo_url:
            continue
        name = str(item.get("name") or "").strip()
        full_path = str(item.get("path_with_namespace") or name or repo_url).strip()
        repositories.append(
            {
                "id": item.get("id"),
                "name": name or full_path.rsplit("/", 1)[-1],
                "full_path": full_path,
                "repo_url": repo_url,
                "web_url": str(item.get("web_url") or "").strip(),
                "default_branch": str(item.get("default_branch") or "").strip(),
                "provider": PLUGIN_ID,
            }
        )
    return repositories


def test_gitlab_access_token(base_url: str, access_token: str) -> dict:
    normalized_base_url = normalize_gitlab_base_url(base_url)
    if not (normalized_base_url.startswith("http://") or normalized_base_url.startswith("https://")):
        raise ValueError("GitLab Base URL 必须以 http:// 或 https:// 开头")

    token = str(access_token or "").strip()
    if not token:
        raise ValueError("请先填写 Access Token 或先保存项目 Access Token")

    headers = {"PRIVATE-TOKEN": token}
    try:
        response = requests.get(
            f"{normalized_base_url}/api/v4/projects",
            headers=headers,
            params={
                "membership": "true",
                "simple": "true",
                "archived": "false",
                "per_page": 1,
            },
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"连接 GitLab 服务器失败：{exc}") from exc

    if response.status_code in (401, 403):
        raise PermissionError("GitLab Access Token 认证失败或缺少 read_api 权限")
    if response.status_code != 200:
        raise RuntimeError(f"测试 GitLab Access Token 失败（HTTP {response.status_code}）")

    payload = response.json()
    if not isinstance(payload, list):
        raise RuntimeError("GitLab 响应格式异常")

    raw_total = response.headers.get("X-Total") or response.headers.get("x-total")
    try:
        repository_count = int(raw_total) if raw_total is not None else len(payload)
    except (TypeError, ValueError):
        repository_count = len(payload)

    username = ""
    try:
        user_response = requests.get(
            f"{normalized_base_url}/api/v4/user",
            headers=headers,
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
        if user_response.status_code == 200:
            user_data = user_response.json() or {}
            if isinstance(user_data, dict):
                username = str(user_data.get("username") or user_data.get("name") or "").strip()
    except requests.RequestException:
        pass

    return {
        "ok": True,
        "base_url": normalized_base_url,
        "repository_count": repository_count,
        "username": username,
    }
