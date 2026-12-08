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


def _require_gitlab_token(project) -> tuple[str, str]:
    credentials = get_gitlab_project_credentials(project)
    access_token = str(credentials.get("access_token") or "").strip()
    if not access_token:
        raise PermissionError("当前项目尚未配置 GitLab Access Token，请先在项目插件设置中完成配置。")
    return normalize_gitlab_base_url(credentials.get("base_url")), access_token


def list_gitlab_branches(project, repository_id) -> list[str]:
    base_url, access_token = _require_gitlab_token(project)
    try:
        response = requests.get(
            f"{base_url}/api/v4/projects/{repository_id}/repository/branches",
            headers={"PRIVATE-TOKEN": access_token},
            params={"per_page": 100},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"连接 GitLab 获取分支失败：{exc}") from exc
    if response.status_code != 200:
        raise RuntimeError(f"获取 GitLab 分支失败（HTTP {response.status_code}）。")
    payload = response.json()
    return [str(item.get("name") or "") for item in payload if isinstance(item, dict) and item.get("name")]


def list_gitlab_tree(
    project,
    repository_id,
    *,
    ref: str = "",
    path: str = "",
    recursive: bool = True,
) -> list[dict]:
    base_url, access_token = _require_gitlab_token(project)
    params: dict[str, object] = {
        "recursive": "true" if recursive else "false",
        "per_page": 100,
    }
    if ref:
        params["ref"] = ref
    if path:
        params["path"] = path
    try:
        response = requests.get(
            f"{base_url}/api/v4/projects/{repository_id}/repository/tree",
            headers={"PRIVATE-TOKEN": access_token},
            params=params,
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"连接 GitLab 获取仓库目录失败：{exc}") from exc
    if response.status_code != 200:
        raise RuntimeError(f"获取 GitLab 目录树失败（HTTP {response.status_code}）。")
    payload = response.json()
    return [
        {
            "id": str(item.get("id") or ""),
            "name": str(item.get("name") or ""),
            "path": str(item.get("path") or ""),
            "type": str(item.get("type") or ""),
        }
        for item in payload
        if isinstance(item, dict)
    ]


def get_gitlab_file_content(
    project,
    repository_id,
    file_path: str,
    *,
    ref: str = "",
) -> dict:
    import base64
    from urllib.parse import quote

    base_url, access_token = _require_gitlab_token(project)
    encoded_path = quote(str(file_path).lstrip("/"), safe="")
    target_ref = str(ref or "").strip()
    if not target_ref:
        branches = list_gitlab_branches(project, repository_id)
        target_ref = branches[0] if branches else "main"

    try:
        response = requests.get(
            f"{base_url}/api/v4/projects/{repository_id}/repository/files/{encoded_path}",
            headers={"PRIVATE-TOKEN": access_token},
            params={"ref": target_ref},
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"连接 GitLab 读取文件内容失败：{exc}") from exc
    if response.status_code != 200:
        raise RuntimeError(f"读取 GitLab 文件 {file_path} 失败（HTTP {response.status_code}）。")
    payload = response.json()
    raw_content = str(payload.get("content") or "")
    encoding = str(payload.get("encoding") or "base64")
    if encoding == "base64":
        decoded = base64.b64decode(raw_content).decode("utf-8", errors="replace")
    else:
        decoded = raw_content
    return {
        "file_name": str(payload.get("file_name") or file_path.rsplit("/", 1)[-1]),
        "file_path": str(payload.get("file_path") or file_path),
        "ref": target_ref,
        "last_commit_id": str(payload.get("last_commit_id") or ""),
        "content": decoded,
    }
