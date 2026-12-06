from urllib.parse import urlparse

from plugin_system.base import ProjectPluginConfigHandler
from plugin_system.crypto import decrypt_secret, encrypt_secret

PLUGIN_ID = "gitlab"
DEFAULT_BASE_URL = "https://gitlab.com"
DEFAULT_GITLAB_SCOPES = (
    "api read_api read_user create_runner manage_runner k8s_proxy "
    "read_repository write_repository read_virtual_registry write_virtual_registry "
    "read_observability write_observability ai_features sudo admin_mode "
    "read_service_ping openid profile email"
)


def default_gitlab_project_config() -> dict:
    return {
        "base_url": DEFAULT_BASE_URL,
        "client_id": "",
        "redirect_uri": "",
        "scopes": DEFAULT_GITLAB_SCOPES,
    }


def normalize_gitlab_base_url(value: object) -> str:
    normalized = str(value or "").strip() or DEFAULT_BASE_URL
    return normalized.rstrip("/")


def mask_secret(secret: str) -> str:
    if not secret:
        return ""
    return f"{secret[:6]}***" if len(secret) > 6 else "***"


def _normalize_host_and_port(url: str) -> tuple[str, int | None] | None:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    port = parsed.port
    if (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443):
        port = None
    return parsed.hostname.lower(), port


def is_same_gitlab_host(repo_url: str, base_url: str) -> bool:
    repo_host = _normalize_host_and_port(repo_url)
    base_host = _normalize_host_and_port(base_url)
    if repo_host is None or base_host is None:
        return False
    return repo_host == base_host


def normalize_gitlab_project_config(raw_config: object) -> dict:
    if raw_config in (None, ""):
        return default_gitlab_project_config()
    if not isinstance(raw_config, dict):
        raise ValueError("GitLab 项目配置必须是 JSON 对象。")

    base_url = normalize_gitlab_base_url(raw_config.get("base_url"))
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        raise ValueError("base_url 必须以 http:// 或 https:// 开头。")

    client_id = str(raw_config.get("client_id") or "").strip()
    redirect_uri = str(raw_config.get("redirect_uri") or "").strip()
    if redirect_uri and not (
        redirect_uri.startswith("http://") or redirect_uri.startswith("https://")
    ):
        raise ValueError("redirect_uri 必须以 http:// 或 https:// 开头。")

    raw_scopes = raw_config.get("scopes")
    if raw_scopes is None:
        scopes = DEFAULT_GITLAB_SCOPES
    else:
        scopes = " ".join(str(raw_scopes).split())

    return {
        "base_url": base_url,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scopes": scopes,
    }


def resolve_decrypted_secret(secrets: dict, key: str) -> str:
    encrypted = str((secrets or {}).get(key) or "").strip()
    if not encrypted:
        return ""
    return decrypt_secret(encrypted)


def resolve_decrypted_client_secret(secrets: dict) -> str:
    return resolve_decrypted_secret(secrets, "client_secret_encrypted")


def resolve_decrypted_access_token(secrets: dict) -> str:
    return resolve_decrypted_secret(secrets, "access_token_encrypted")


def is_gitlab_credentials_complete(config: dict, client_secret: str) -> bool:
    return bool(
        str(config.get("client_id") or "").strip()
        and str(client_secret or "").strip()
        and str(config.get("redirect_uri") or "").strip()
    )


def get_gitlab_project_credentials(project) -> dict:
    from projects.models import ProjectPluginConfig

    if project is None:
        base = default_gitlab_project_config()
        return {
            **base,
            "client_secret": "",
            "access_token": "",
            "has_access_token": False,
            "configured": False,
        }

    project_id = project.id if hasattr(project, "id") else int(project)
    record = ProjectPluginConfig.objects.filter(project_id=project_id, plugin_id=PLUGIN_ID).first()
    raw_config = record.config if record is not None else {}
    raw_secrets = record.secrets if record is not None and isinstance(record.secrets, dict) else {}
    normalized = normalize_gitlab_project_config(raw_config)
    client_secret = resolve_decrypted_client_secret(raw_secrets)
    access_token = resolve_decrypted_access_token(raw_secrets)
    return {
        **normalized,
        "client_secret": client_secret,
        "access_token": access_token,
        "has_access_token": bool(access_token),
        "configured": is_gitlab_credentials_complete(normalized, client_secret),
    }


def is_project_gitlab_configured(project) -> bool:
    return bool(get_gitlab_project_credentials(project).get("configured"))


def is_project_gitlab_token_configured(project) -> bool:
    return bool(get_gitlab_project_credentials(project).get("has_access_token"))


def get_gitlab_project_base_url(project) -> str:
    return str(get_gitlab_project_credentials(project).get("base_url") or "")


def get_gitlab_project_access_token(project, repo_url: str = "") -> str:
    credentials = get_gitlab_project_credentials(project)
    access_token = str(credentials.get("access_token") or "").strip()
    if not access_token:
        return ""
    if repo_url and not is_same_gitlab_host(repo_url, credentials.get("base_url") or ""):
        return ""
    return access_token


class GitLabProjectConfigHandler(ProjectPluginConfigHandler):
    plugin_id = PLUGIN_ID

    def get_default_config(self) -> dict:
        return default_gitlab_project_config()

    def normalize_config(self, value: object) -> dict:
        return normalize_gitlab_project_config(value)

    def serialize_for_project_with_secrets(self, project, config: dict, secrets: dict) -> dict:
        normalized = normalize_gitlab_project_config(config)
        decrypted_secret = resolve_decrypted_client_secret(secrets)
        decrypted_access_token = resolve_decrypted_access_token(secrets)
        return {
            **normalized,
            "client_secret": mask_secret(decrypted_secret),
            "has_client_secret": bool(decrypted_secret),
            "access_token": mask_secret(decrypted_access_token),
            "has_access_token": bool(decrypted_access_token),
            "configured": is_gitlab_credentials_complete(normalized, decrypted_secret),
        }

    def validate_for_project_and_split(
        self,
        project,
        raw_config: object,
        existing_config: dict,
        existing_secrets: dict,
    ) -> tuple[dict, dict]:
        if not isinstance(raw_config, dict):
            raise ValueError("GitLab 项目配置必须是 JSON 对象。")

        merged_input = {**normalize_gitlab_project_config(existing_config), **raw_config}
        normalized_config = normalize_gitlab_project_config(merged_input)
        next_secrets = dict(existing_secrets or {})

        if raw_config.get("clear_client_secret"):
            next_secrets.pop("client_secret_encrypted", None)
        elif "client_secret" in raw_config:
            incoming_secret = str(raw_config.get("client_secret") or "").strip()
            if incoming_secret and not incoming_secret.endswith("***"):
                next_secrets["client_secret_encrypted"] = encrypt_secret(incoming_secret)
            elif not incoming_secret and not raw_config.get("keep_existing_secret", True):
                next_secrets.pop("client_secret_encrypted", None)

        if raw_config.get("clear_access_token"):
            next_secrets.pop("access_token_encrypted", None)
        elif "access_token" in raw_config:
            incoming_token = str(raw_config.get("access_token") or "").strip()
            if incoming_token and not incoming_token.endswith("***"):
                next_secrets["access_token_encrypted"] = encrypt_secret(incoming_token)
            elif not incoming_token and not raw_config.get("keep_existing_access_token", True):
                next_secrets.pop("access_token_encrypted", None)

        return normalized_config, next_secrets
