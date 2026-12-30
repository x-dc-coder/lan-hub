"""无状态 HMAC-SHA256 会话令牌与常量时间口令校验（纯标准库）。"""

from __future__ import annotations

import base64
from collections.abc import Callable
import hashlib
import hmac
from http.cookies import CookieError, SimpleCookie
import json
import time
from typing import Any

DEFAULT_COOKIE_NAME = "lan_hub_session"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def verify_password(candidate: str, expected: str) -> bool:
    """使用 hmac.compare_digest 执行常量时间口令比对，拒绝空串匹配。"""
    if not candidate or not expected:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def build_set_cookie(
    token: str,
    *,
    cookie_name: str = DEFAULT_COOKIE_NAME,
    secure: bool = True,
    max_age: int | None = None,
) -> str:
    """构造带 HttpOnly / SameSite=Strict（及 TLS 时 Secure）属性的 Set-Cookie 头。"""
    parts = [f"{cookie_name}={token}", "Path=/", "HttpOnly", "SameSite=Strict"]
    if max_age is not None:
        parts.append(f"Max-Age={max(0, int(max_age))}")
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def build_clear_cookie(
    *,
    cookie_name: str = DEFAULT_COOKIE_NAME,
    secure: bool = True,
) -> str:
    """构造用于注销会话的过期 Cookie 头。"""
    return build_set_cookie("", cookie_name=cookie_name, secure=secure, max_age=0)


def extract_token_from_cookie(
    cookie_header: str | None,
    *,
    cookie_name: str = DEFAULT_COOKIE_NAME,
) -> str | None:
    """从 Cookie 请求头解析会话令牌；格式异常时安全返回 None。"""
    if not cookie_header:
        return None
    jar = SimpleCookie()
    try:
        jar.load(cookie_header)
    except CookieError:
        return None
    morsel = jar.get(cookie_name)
    if morsel is None or not morsel.value:
        return None
    return morsel.value


class SessionManager:
    """无状态 HMAC-SHA256 会话签名与校验器。"""

    def __init__(
        self,
        secret: str,
        ttl_sec: int = 86400,
        *,
        clock: Callable[[], float] = time.time,
        cookie_name: str = DEFAULT_COOKIE_NAME,
    ) -> None:
        if not secret:
            raise ValueError("session secret 不能为空")
        if ttl_sec <= 0:
            raise ValueError("session ttl_sec 必须大于 0")
        self._secret = secret.encode("utf-8")
        self._ttl_sec = int(ttl_sec)
        self._clock = clock
        self.cookie_name = cookie_name

    @property
    def ttl_sec(self) -> int:
        return self._ttl_sec

    def _sign(self, body_b64: str) -> str:
        digest = hmac.new(self._secret, body_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def create_token(self, username: str = "admin") -> tuple[str, int]:
        """签发新令牌，返回 (token, expires_at_unix)。"""
        now = int(self._clock())
        exp = now + self._ttl_sec
        payload = {"sub": username, "iat": now, "exp": exp}
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        body_b64 = _b64url_encode(raw)
        sig_b64 = self._sign(body_b64)
        return f"{body_b64}.{sig_b64}", exp

    def verify_token(self, token: str | None) -> dict[str, Any] | None:
        """校验签名与过期时间；失败统一返回 None。"""
        if not token or "." not in token:
            return None
        parts = token.split(".")
        if len(parts) != 2:
            return None
        body_b64, sig_b64 = parts
        if not body_b64 or not sig_b64:
            return None
        expected_sig = self._sign(body_b64)
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None
        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(payload, dict):
            return None
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp <= int(self._clock()):
            return None
        return payload

    def build_set_cookie(self, token: str, *, secure: bool = True) -> str:
        return build_set_cookie(
            token,
            cookie_name=self.cookie_name,
            secure=secure,
            max_age=self._ttl_sec,
        )

    def build_clear_cookie(self, *, secure: bool = True) -> str:
        return build_clear_cookie(cookie_name=self.cookie_name, secure=secure)

    def extract_token(self, cookie_header: str | None) -> str | None:
        return extract_token_from_cookie(cookie_header, cookie_name=self.cookie_name)
