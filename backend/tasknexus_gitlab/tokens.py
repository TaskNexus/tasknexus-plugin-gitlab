import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


def _get_fernet_key() -> bytes:
    configured_key = (
        os.environ.get("GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY", "").strip()
        or str(getattr(settings, "GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY", "") or "").strip()
    )
    if configured_key:
        key = configured_key.encode("utf-8")
        try:
            Fernet(key)
        except Exception as exc:
            raise ImproperlyConfigured("GITLAB_OAUTH_TOKEN_ENCRYPTION_KEY 必须是有效的 Fernet 密钥。") from exc
        return key

    digest = hashlib.sha256(str(settings.SECRET_KEY).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _fernet() -> Fernet:
    return Fernet(_get_fernet_key())


def encrypt_token(token: str) -> str:
    if not token:
        return ""
    return _fernet().encrypt(token.encode("utf-8")).decode("utf-8")


def decrypt_token(encrypted_token: str) -> str:
    if not encrypted_token:
        return ""
    try:
        return _fernet().decrypt(encrypted_token.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ImproperlyConfigured("已存储的 GitLab OAuth 令牌无法解密，请重新绑定。") from exc
