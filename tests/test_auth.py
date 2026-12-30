"""auth 模块单元测试：常量时间校验、无状态 HMAC-SHA256 会话与 Cookie 属性。"""

from __future__ import annotations

import pytest

from lan_hub.auth import (
    DEFAULT_COOKIE_NAME,
    SessionManager,
    build_clear_cookie,
    build_set_cookie,
    extract_token_from_cookie,
    verify_password,
)


def test_verify_password_constant_time_behavior() -> None:
    assert verify_password("s3cr3t-pass-1234", "s3cr3t-pass-1234") is True
    assert verify_password("s3cr3t-pass-1235", "s3cr3t-pass-1234") is False
    assert verify_password("", "s3cr3t-pass-1234") is False
    assert verify_password("", "") is False


def test_session_token_roundtrip_and_expiry() -> None:
    now = [1_700_000_000.0]
    mgr = SessionManager(secret="unit-test-hmac-secret-key-012345", ttl_sec=60, clock=lambda: now[0])

    token, exp = mgr.create_token("admin")
    assert exp == 1_700_000_060

    payload = mgr.verify_token(token)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["exp"] == 1_700_000_060

    # 过期前 1 秒仍有效
    now[0] = 1_700_000_059.0
    assert mgr.verify_token(token) is not None

    # 到达过期时间即失效
    now[0] = 1_700_000_060.0
    assert mgr.verify_token(token) is None


def test_session_token_rejects_tampering_and_wrong_secret() -> None:
    mgr = SessionManager(secret="unit-test-hmac-secret-key-aaaaaa", ttl_sec=300, clock=lambda: 1000.0)
    other = SessionManager(secret="unit-test-hmac-secret-key-bbbbbb", ttl_sec=300, clock=lambda: 1000.0)

    token, _ = mgr.create_token("admin")
    body, sig = token.split(".", 1)
    flipped_char = "A" if sig[0] != "A" else "B"
    tampered = f"{body}.{flipped_char}{sig[1:]}"

    assert mgr.verify_token(tampered) is None
    assert mgr.verify_token("not-a-valid-token") is None
    assert mgr.verify_token(None) is None
    assert other.verify_token(token) is None


def test_cookie_headers_and_extraction() -> None:
    hdr_tls = build_set_cookie("tok.sig", secure=True, max_age=3600)
    assert f"{DEFAULT_COOKIE_NAME}=tok.sig" in hdr_tls
    assert "HttpOnly" in hdr_tls
    assert "SameSite=Strict" in hdr_tls
    assert "Secure" in hdr_tls
    assert "Max-Age=3600" in hdr_tls
    assert "Path=/" in hdr_tls

    hdr_plain = build_set_cookie("tok.sig", secure=False, max_age=60)
    assert "HttpOnly" in hdr_plain
    assert "SameSite=Strict" in hdr_plain
    assert "Secure" not in hdr_plain

    hdr_clear = build_clear_cookie(secure=True)
    assert "Max-Age=0" in hdr_clear
    assert "HttpOnly" in hdr_clear
    assert "SameSite=Strict" in hdr_clear
    assert "Secure" in hdr_clear

    cookie_hdr = f"other=1; {DEFAULT_COOKIE_NAME}=tok.sig; theme=dark"
    assert extract_token_from_cookie(cookie_hdr) == "tok.sig"
    assert extract_token_from_cookie(None) is None
    assert extract_token_from_cookie("other=1") is None


def test_session_manager_rejects_empty_secret_or_ttl() -> None:
    with pytest.raises(ValueError):
        SessionManager(secret="", ttl_sec=60)
    with pytest.raises(ValueError):
        SessionManager(secret="unit-test-hmac-secret-key-aaaaaa", ttl_sec=0)
