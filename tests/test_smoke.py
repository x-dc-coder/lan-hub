"""lan-hub 初始化骨架冒烟测试。"""

from __future__ import annotations

import pytest

import lan_hub
from lan_hub.config import (
    ConfigError,
    DEFAULT_BIND_PORT,
    DEFAULT_METRICS_INTERVAL_SEC,
    DEFAULT_METRICS_RETENTION_SEC,
    DEFAULT_UPSNAP_URL,
    HubConfig,
)

# 仅供单元测试使用的非真实凭据示例
_TEST_PASSWORD = "test-only-strong-pass-9f8e7d6c"
_TEST_SESSION_SECRET = "test-only-session-key-1a2b3c4d5e6f"


def _valid_env(**overrides: str) -> dict[str, str]:
    base = {
        "LAN_HUB_HOST": "127.0.0.1",
        "LAN_HUB_PORT": "8443",
        "LAN_HUB_TLS_ENABLED": "true",
        "LAN_HUB_TLS_CERT": "/etc/letsencrypt/live/lan.dc-sy.cn/fullchain.pem",
        "LAN_HUB_TLS_KEY": "/etc/letsencrypt/live/lan.dc-sy.cn/privkey.pem",
        "LAN_HUB_UPSNAP_URL": "http://127.0.0.1:8090",
        "LAN_HUB_ADMIN_PASSWORD": _TEST_PASSWORD,
        "LAN_HUB_SESSION_SECRET": _TEST_SESSION_SECRET,
    }
    base.update(overrides)
    return base


def test_package_version_and_defaults() -> None:
    assert lan_hub.__version__ == "0.1.0"
    cfg = HubConfig()
    assert cfg.port == DEFAULT_BIND_PORT == 8443
    assert cfg.upsnap_url == DEFAULT_UPSNAP_URL == "http://127.0.0.1:8090"
    assert cfg.metrics_retention_sec == DEFAULT_METRICS_RETENTION_SEC == 3600
    assert cfg.metrics_interval_sec == DEFAULT_METRICS_INTERVAL_SEC == 10
    assert cfg.admin_password is None
    assert cfg.session_secret is None


def test_valid_env_passes_validation() -> None:
    cfg = HubConfig.from_env(_valid_env())
    cfg.validate()
    assert cfg.port == 8443
    assert cfg.tls_enabled is True


@pytest.mark.parametrize("bad_password", ["", "   ", "changeme", "password", "<secret>", "short"])
def test_rejects_empty_or_placeholder_admin_password(bad_password: str) -> None:
    cfg = HubConfig.from_env(_valid_env(LAN_HUB_ADMIN_PASSWORD=bad_password))
    with pytest.raises(ConfigError):
        cfg.validate()


def test_rejects_non_loopback_upsnap_url() -> None:
    cfg = HubConfig.from_env(_valid_env(LAN_HUB_UPSNAP_URL="http://192.168.220.1:8090"))
    with pytest.raises(ConfigError, match="回环地址"):
        cfg.validate()


@pytest.mark.parametrize("bad_port", ["0", "70000", "10000", "18020", "19999"])
def test_rejects_invalid_or_reserved_scan_port(bad_port: str) -> None:
    cfg = HubConfig.from_env(_valid_env(LAN_HUB_PORT=bad_port))
    with pytest.raises(ConfigError):
        cfg.validate()


def test_rejects_tls_without_cert_or_key() -> None:
    cfg = HubConfig.from_env(_valid_env(LAN_HUB_TLS_CERT="", LAN_HUB_TLS_KEY=""))
    with pytest.raises(ConfigError, match="TLS"):
        cfg.validate()


def test_cli_version_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        lan_hub.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "0.1.0" in captured.out


def test_extended_config_defaults_and_validation() -> None:
    cfg = HubConfig.from_env(_valid_env())
    cfg.validate()
    assert cfg.upsnap_wake_path_template == "/api/upsnap/wake/{upsnap_id}"
    assert cfg.wol_broadcast_ip == "255.255.255.255"
    assert cfg.tailscale_expected_version == "1.106.6"
    assert cfg.session_ttl_sec == 86400


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE", "http://evil.example/wake/{upsnap_id}"),
        ("LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE", "/api/upsnap/wake/fixed"),
        ("LAN_HUB_WOL_BROADCAST_IP", "not-an-ip"),
        ("LAN_HUB_SESSION_TTL_SEC", "0"),
    ],
)
def test_rejects_invalid_extended_config(key: str, value: str) -> None:
    cfg = HubConfig.from_env(_valid_env(**{key: value}))
    with pytest.raises(ConfigError):
        cfg.validate()


def test_cli_check_config_with_env_and_serve_parser(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for key, val in _valid_env().items():
        monkeypatch.setenv(key, val)
    assert lan_hub.main(["--check-config"]) == 0
    assert "[config-ok]" in capsys.readouterr().out
    parser = lan_hub.build_parser()
    parsed = parser.parse_args(["serve"])
    assert parsed.command == "serve"
