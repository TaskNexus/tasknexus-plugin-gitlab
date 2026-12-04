import logging
import secrets
from datetime import datetime, timedelta, timezone as datetime_timezone
from typing import Any
from urllib.parse import urlencode

import requests
from django.core.cache import cache
from rest_framework.exceptions import ValidationError

from projects.models import Project, ProjectMember, ProjectPluginConfig
from time_utils.utils import now
from users.models import ExternalUserIdentity

from .config_schema import (
    PLUGIN_ID,
    get_gitlab_project_credentials,
    is_gitlab_credentials_complete,
    normalize_gitlab_base_url,
    normalize_gitlab_project_config,
    resolve_decrypted_client_secret,
)
from .tokens import decrypt_token, encrypt_token

logger = logging.getLogger(__name__)

STATE_CACHE_PREFIX = "gitlab_oauth_state"
STATE_TTL_SECONDS = 600
REFRESH_THRESHOLD = timedelta(minutes=5)
PROJECT_SCOPE_PREFIX = "project:"


class GitLabOAuthError(Exception):
    pass


class GitLabOAuthNotBound(GitLabOAuthError, LookupError):
    pass


def project_identity_scope(project_id: int) -> str:
    return f"{PROJECT_SCOPE_PREFIX}{int(project_id)}"


def parse_project_id_from_scope(scope: str) -> int | None:
    text = str(scope or "").strip()
    if not text.startswith(PROJECT_SCOPE_PREFIX):
        return None
    raw_id = text[len(PROJECT_SCOPE_PREFIX):]
    if not raw_id.isdigit():
        return None
    return int(raw_id)


def get_accessible_projects_for_user(user):
    if getattr(user, "platform_role", "") == "OWNER" or getattr(user, "is_superuser", False):
        return Project.objects.all().order_by("name", "id")
    return Project.objects.filter(members__user=user).distinct().order_by("name", "id")


def get_accessible_project_for_user(user, raw_project_id: Any) -> Project:
    try:
        project_id = int(raw_project_id)
    except (TypeError, ValueError) as exc:
        raise GitLabOAuthError("请指定有效的项目 ID。") from exc

    project = Project.objects.filter(pk=project_id).first()
    if project is None:
        raise GitLabOAuthError("目标项目不存在。")

    if getattr(user, "platform_role", "") == "OWNER" or getattr(user, "is_superuser", False):
        return project

    if not ProjectMember.objects.filter(project=project, user=user).exists():
        raise GitLabOAuthError("你无权访问该项目。")
    return project


def create_gitlab_oauth_state(user_id: int, project_id: int) -> str:
    state = secrets.token_urlsafe(32)
    cache.set(
        f"{STATE_CACHE_PREFIX}:{state}",
        {"user_id": int(user_id), "project_id": int(project_id)},
        STATE_TTL_SECONDS,
    )
    return state


def consume_gitlab_oauth_state(user_id: int, state: str) -> int:
    if not state:
        raise GitLabOAuthError("缺少 OAuth state 参数。")

    cache_key = f"{STATE_CACHE_PREFIX}:{state}"
    cached = cache.get(cache_key)
    cache.delete(cache_key)

    if not isinstance(cached, dict) or int(cached.get("user_id") or 0) != int(user_id):
        raise GitLabOAuthError("OAuth state 无效或已过期，请重新发起绑定。")

    project_id = int(cached.get("project_id") or 0)
    if project_id <= 0:
        raise GitLabOAuthError("OAuth state 缺少项目信息，请重新发起绑定。")
    return project_id


def _expires_at_from_token_data(token_data: dict) -> datetime | None:
    expires_in = token_data.get("expires_in")
    if expires_in in (None, ""):
        return None
    try:
        expires_delta = timedelta(seconds=int(expires_in))
    except (TypeError, ValueError):
        return None

    created_at = token_data.get("created_at")
    if created_at not in (None, ""):
        try:
            issued_at = datetime.fromtimestamp(int(created_at), tz=datetime_timezone.utc)
            return issued_at + expires_delta
        except (TypeError, ValueError, OSError):
            pass

    return now() + expires_delta


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=datetime_timezone.utc)
    return parsed


def _isoformat(value: Any) -> str:
    if value in (None, ""):
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


class GitLabOAuthService:
    def __init__(self, config: dict):
        self.config = dict(config or {})
        self.base_url = normalize_gitlab_base_url(self.config.get("base_url", ""))
        self.client_id = str(self.config.get("client_id", "") or "").strip()
        self.client_secret = str(self.config.get("client_secret", "") or "").strip()
        self.redirect_uri = str(self.config.get("redirect_uri", "") or "").strip()
        self.scopes = str(self.config.get("scopes", "") or "").strip()

    def _require_config(self) -> None:
        missing = [
            label
            for label, value in (
                ("Client ID", self.client_id),
                ("Client Secret", self.client_secret),
                ("Redirect URI", self.redirect_uri),
            )
            if not value
        ]
        if missing:
            raise GitLabOAuthError(f"当前项目的 GitLab OAuth 配置不完整，缺少：{', '.join(missing)}。")

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def get_authorize_url(self, state: str) -> str:
        self._require_config()
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "state": state,
        }
        if self.scopes:
            params["scope"] = self.scopes
        return f"{self._url('/oauth/authorize')}?{urlencode(params)}"

    def exchange_code_for_token(self, code: str) -> dict:
        self._require_config()
        return self._post_token(
            {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": self.redirect_uri,
            }
        )

    def refresh_access_token(self, refresh_token: str) -> dict:
        self._require_config()
        if not refresh_token:
            raise GitLabOAuthError("缺少 GitLab Refresh Token，请重新绑定。")
        return self._post_token(
            {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
                "redirect_uri": self.redirect_uri,
            }
        )

    def _post_token(self, payload: dict) -> dict:
        response = requests.post(
            self._url("/oauth/token"),
            data=payload,
            headers={"Accept": "application/json"},
            timeout=15,
        )
        try:
            data = response.json()
        except ValueError as exc:
            raise GitLabOAuthError("GitLab 返回了无效的令牌响应。") from exc

        if response.status_code >= 400 or data.get("error"):
            detail = data.get("error_description") or data.get("error") or response.text
            raise GitLabOAuthError(f"GitLab 令牌请求失败：{detail}")
        return data

    def get_user_info(self, access_token: str) -> dict:
        response = requests.get(
            self._url("/api/v4/user"),
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=15,
        )
        try:
            data = response.json()
        except ValueError as exc:
            raise GitLabOAuthError("GitLab 返回了无效的用户信息响应。") from exc

        if response.status_code >= 400:
            detail = data.get("message") or response.text
            raise GitLabOAuthError(f"获取 GitLab 用户信息失败：{detail}")
        return data

    def revoke_token(self, token: str) -> None:
        if not token:
            return
        try:
            self._require_config()
            requests.post(
                self._url("/oauth/revoke"),
                data={
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "token": token,
                },
                headers={"Accept": "application/json"},
                timeout=10,
            )
        except (GitLabOAuthError, requests.RequestException):
            logger.warning("撤销 GitLab OAuth 令牌失败。", exc_info=True)


def bind_gitlab_account(user, code: str, state: str) -> tuple[ExternalUserIdentity, Project]:
    if not code:
        raise GitLabOAuthError("缺少授权码 code。")

    project_id = consume_gitlab_oauth_state(user.id, state)
    project = get_accessible_project_for_user(user, project_id)
    credentials = get_gitlab_project_credentials(project)
    service = GitLabOAuthService(credentials)

    token_data = service.exchange_code_for_token(code)
    access_token = str(token_data.get("access_token") or "").strip()
    if not access_token:
        raise GitLabOAuthError("GitLab 令牌响应缺少 access_token。")

    user_info = service.get_user_info(access_token)
    gitlab_user_id = str(user_info.get("id") or "").strip()
    if not gitlab_user_id:
        raise GitLabOAuthError("GitLab 用户信息响应缺少 id。")

    scope = project_identity_scope(project.id)
    base_url = service.base_url
    external_id = f"{base_url}#{gitlab_user_id}"

    duplicate = (
        ExternalUserIdentity.objects.filter(
            provider=PLUGIN_ID,
            scope=scope,
            external_id=external_id,
        )
        .exclude(user=user)
        .first()
    )
    if duplicate is not None:
        raise ValidationError({"detail": "该 GitLab 账号已绑定当前项目的其他用户。"})

    gitlab_username = str(user_info.get("username") or "").strip()
    gitlab_name = str(user_info.get("name") or "").strip()
    gitlab_avatar_url = str(user_info.get("avatar_url") or "").strip()
    gitlab_web_url = str(user_info.get("web_url") or "").strip()
    token_scope = str(token_data.get("scope") or service.scopes or "").strip()
    token_type = str(token_data.get("token_type") or "bearer").strip()
    expires_at = _expires_at_from_token_data(token_data)
    refresh_token = str(token_data.get("refresh_token") or "").strip()

    existing = ExternalUserIdentity.objects.filter(
        user=user,
        provider=PLUGIN_ID,
        scope=scope,
    ).first()
    existing_extra = existing.extra if existing is not None and isinstance(existing.extra, dict) else {}
    encrypted_refresh = (
        encrypt_token(refresh_token)
        if refresh_token
        else str(existing_extra.get("refresh_token_encrypted") or "")
    )

    extra = {
        "base_url": base_url,
        "gitlab_user_id": gitlab_user_id,
        "gitlab_username": gitlab_username,
        "gitlab_name": gitlab_name,
        "gitlab_web_url": gitlab_web_url,
        "scope": token_scope,
        "token_type": token_type,
        "access_token_encrypted": encrypt_token(access_token),
        "refresh_token_encrypted": encrypted_refresh,
        "expires_at": _isoformat(expires_at),
        "last_refreshed_at": "",
    }

    identity, _ = ExternalUserIdentity.objects.update_or_create(
        user=user,
        provider=PLUGIN_ID,
        scope=scope,
        defaults={
            "external_id": external_id,
            "union_id": "",
            "display_name": (gitlab_name or gitlab_username)[:128],
            "avatar_url": gitlab_avatar_url[:1024],
            "extra": extra,
        },
    )
    return identity, project


def is_user_gitlab_bound_for_project(user, project) -> bool:
    if user is None or project is None:
        return False
    project_id = project.id if hasattr(project, "id") else int(project)
    return ExternalUserIdentity.objects.filter(
        user=user,
        provider=PLUGIN_ID,
        scope=project_identity_scope(project_id),
    ).exists()


def get_gitlab_access_token_for_user(user, project=None) -> dict:
    if project is not None:
        project_id = project.id if hasattr(project, "id") else int(project)
        identity = ExternalUserIdentity.objects.filter(
            user=user,
            provider=PLUGIN_ID,
            scope=project_identity_scope(project_id),
        ).first()
        target_project = project
    else:
        identity = (
            ExternalUserIdentity.objects.filter(user=user, provider=PLUGIN_ID)
            .order_by("-updated_at")
            .first()
        )
        parsed_project_id = parse_project_id_from_scope(identity.scope) if identity is not None else None
        target_project = Project.objects.filter(pk=parsed_project_id).first() if parsed_project_id else None

    if identity is None:
        raise GitLabOAuthNotBound("用户尚未绑定当前项目的 GitLab 账号。")

    extra = dict(identity.extra) if isinstance(identity.extra, dict) else {}
    expires_at = _parse_iso_datetime(extra.get("expires_at"))

    if expires_at is not None and expires_at <= now() + REFRESH_THRESHOLD:
        refresh_token = decrypt_token(str(extra.get("refresh_token_encrypted") or ""))
        if not refresh_token:
            raise GitLabOAuthError("GitLab 访问令牌已过期且缺少 Refresh Token，请重新绑定。")

        credentials = get_gitlab_project_credentials(target_project)
        stored_base_url = str(extra.get("base_url") or "").strip()
        if stored_base_url:
            credentials["base_url"] = stored_base_url

        token_data = GitLabOAuthService(credentials).refresh_access_token(refresh_token)
        new_access_token = str(token_data.get("access_token") or "").strip()
        if not new_access_token:
            raise GitLabOAuthError("GitLab 刷新响应缺少 access_token。")

        new_refresh_token = str(token_data.get("refresh_token") or "").strip() or refresh_token
        expires_at = _expires_at_from_token_data(token_data)
        refreshed_at = now()
        extra["scope"] = str(token_data.get("scope") or extra.get("scope") or "").strip()
        extra["token_type"] = str(token_data.get("token_type") or extra.get("token_type") or "bearer").strip()
        extra["expires_at"] = _isoformat(expires_at)
        extra["last_refreshed_at"] = _isoformat(refreshed_at)
        extra["access_token_encrypted"] = encrypt_token(new_access_token)
        extra["refresh_token_encrypted"] = encrypt_token(new_refresh_token)
        identity.extra = extra
        identity.save(update_fields=["extra", "updated_at"])
        access_token = new_access_token
    else:
        access_token = decrypt_token(str(extra.get("access_token_encrypted") or ""))

    return {
        "base_url": str(extra.get("base_url") or ""),
        "access_token": access_token,
        "scope": str(extra.get("scope") or ""),
        "token_type": str(extra.get("token_type") or "bearer"),
        "expires_at": expires_at,
        "gitlab_user_id": str(extra.get("gitlab_user_id") or ""),
        "gitlab_username": str(extra.get("gitlab_username") or ""),
        "identity": identity,
    }


def build_gitlab_auth_environment(user, project) -> dict[str, str]:
    token_info = get_gitlab_access_token_for_user(user, project)
    return {
        "AUTH_GITLAB_BASE_URL": str(token_info.get("base_url") or ""),
        "AUTH_GITLAB_ACCESS_TOKEN": str(token_info.get("access_token") or ""),
        "AUTH_GITLAB_TOKEN_TYPE": str(token_info.get("token_type") or "bearer"),
        "AUTH_GITLAB_SCOPE": str(token_info.get("scope") or ""),
        "AUTH_GITLAB_EXPIRES_AT": _isoformat(token_info.get("expires_at")),
        "AUTH_GITLAB_USER_ID": str(token_info.get("gitlab_user_id") or ""),
        "AUTH_GITLAB_USERNAME": str(token_info.get("gitlab_username") or ""),
    }


def serialize_gitlab_binding(
    identity: ExternalUserIdentity | None,
    *,
    project: Project | None = None,
    configured: bool | None = None,
    config_base_url: str = "",
) -> dict:
    base_payload: dict[str, Any] = {}
    if project is not None:
        base_payload["project_id"] = project.id
        base_payload["project_name"] = project.name
    if configured is not None:
        base_payload["configured"] = configured

    if identity is None:
        return {
            **base_payload,
            "bound": False,
            "base_url": config_base_url,
        }

    extra = identity.extra if isinstance(identity.extra, dict) else {}
    return {
        **base_payload,
        "bound": True,
        "base_url": str(extra.get("base_url") or config_base_url),
        "gitlab_user_id": str(extra.get("gitlab_user_id") or ""),
        "gitlab_username": str(extra.get("gitlab_username") or ""),
        "gitlab_name": str(extra.get("gitlab_name") or identity.display_name or ""),
        "gitlab_avatar_url": str(identity.avatar_url or ""),
        "gitlab_web_url": str(extra.get("gitlab_web_url") or ""),
        "scope": str(extra.get("scope") or ""),
        "token_type": str(extra.get("token_type") or "bearer"),
        "expires_at": extra.get("expires_at") or None,
        "last_refreshed_at": extra.get("last_refreshed_at") or None,
        "updated_at": identity.updated_at,
    }


def list_user_gitlab_accounts(user) -> list[dict]:
    projects = list(get_accessible_projects_for_user(user))
    if not projects:
        return []

    project_ids = [project.id for project in projects]
    config_records = {
        record.project_id: record
        for record in ProjectPluginConfig.objects.filter(
            project_id__in=project_ids,
            plugin_id=PLUGIN_ID,
        )
    }
    identities_by_project_id: dict[int, ExternalUserIdentity] = {}
    for identity in ExternalUserIdentity.objects.filter(user=user, provider=PLUGIN_ID):
        parsed_project_id = parse_project_id_from_scope(identity.scope)
        if parsed_project_id is not None:
            identities_by_project_id[parsed_project_id] = identity

    items = []
    for project in projects:
        record = config_records.get(project.id)
        normalized = normalize_gitlab_project_config(record.config if record is not None else {})
        client_secret = resolve_decrypted_client_secret(
            record.secrets if record is not None and isinstance(record.secrets, dict) else {}
        )
        configured = is_gitlab_credentials_complete(normalized, client_secret)
        identity = identities_by_project_id.get(project.id)
        if not configured and identity is None:
            continue
        items.append(
            serialize_gitlab_binding(
                identity,
                project=project,
                configured=configured,
                config_base_url=normalized["base_url"],
            )
        )
    return items


def unbind_gitlab_account(user, project: Project) -> None:
    scope = project_identity_scope(project.id)
    identity = ExternalUserIdentity.objects.filter(
        user=user,
        provider=PLUGIN_ID,
        scope=scope,
    ).first()
    if identity is None:
        raise GitLabOAuthNotBound("当前项目未绑定 GitLab 账号。")

    extra = identity.extra if isinstance(identity.extra, dict) else {}
    credentials = get_gitlab_project_credentials(project)
    stored_base_url = str(extra.get("base_url") or "").strip()
    if stored_base_url:
        credentials["base_url"] = stored_base_url

    service = GitLabOAuthService(credentials)
    access_token = decrypt_token(str(extra.get("access_token_encrypted") or ""))
    refresh_token = decrypt_token(str(extra.get("refresh_token_encrypted") or ""))
    service.revoke_token(access_token)
    if refresh_token:
        service.revoke_token(refresh_token)
    identity.delete()
