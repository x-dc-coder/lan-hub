"""lan-hub 配置安全边界与 CLI 冒烟测试。"""

from __future__ import annotations

import pytest

import lan_hub
from lan_hub.config import (
    ConfigError,
    DEFAULT_AUTH_MODE,
    DEFAULT_BIND_PORT,
    DEFAULT_METRICS_INTERVAL_SEC,
    DEFAULT_METRICS_RETENTION_SEC,
    DEFAULT_PING_TIMEOUT_SEC,
    DEFAULT_PROCESS_TOP_N,
    DEFAULT_TELEMETRY_TIMEOUT_SEC,
    DEFAULT_UPSNAP_URL,
    HubConfig,
)


def _valid_env(**overrides: str) -> dict[str, str]:
    base = {
        "LAN_HUB_HOST": "127.0.0.1",
        "LAN_HUB_PORT": "8443",
        "LAN_HUB_TLS_ENABLED": "false",
        "LAN_HUB_AUTH_MODE": "none",
        "LAN_HUB_UPSNAP_URL": "http://127.0.0.1:8090",
    }
    base.update(overrides)
    return base


def test_package_version_and_lan_only_defaults() -> None:
    assert lan_hub.__version__ == "0.1.0"
    cfg = HubConfig()
    assert cfg.port == DEFAULT_BIND_PORT == 8443
    assert cfg.tls_enabled is False
    assert cfg.auth_mode == DEFAULT_AUTH_MODE == "none"
    assert cfg.upsnap_url == DEFAULT_UPSNAP_URL == "http://127.0.0.1:8090"
    assert cfg.metrics_retention_sec == DEFAULT_METRICS_RETENTION_SEC == 3600
    assert cfg.metrics_interval_sec == DEFAULT_METRICS_INTERVAL_SEC == 10
    assert cfg.process_top_n == DEFAULT_PROCESS_TOP_N == 15
    assert cfg.telemetry_timeout_sec == DEFAULT_TELEMETRY_TIMEOUT_SEC == 3.0
    assert cfg.ping_timeout_sec == DEFAULT_PING_TIMEOUT_SEC == 5.0
    assert not hasattr(cfg, "admin_password")
    assert not hasattr(cfg, "session_secret")


def test_valid_env_without_secrets_passes_validation() -> None:
    cfg = HubConfig.from_env(_valid_env())
    cfg.validate()
    assert cfg.port == 8443
    assert cfg.tls_enabled is False
    assert cfg.auth_mode == "none"


@pytest.mark.parametrize(
    ("bad_mode", "match"),
    [
        ("casdoor", "Casdoor"),
        ("Casdoor", "Casdoor"),
        ("password", "none"),
        ("basic", "none"),
        ("", "none"),
    ],
)
def test_rejects_unsupported_auth_mode(bad_mode: str, match: str) -> None:
    cfg = HubConfig.from_env(_valid_env(LAN_HUB_AUTH_MODE=bad_mode))
    with pytest.raises(ConfigError, match=match):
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


def test_rejects_tls_without_cert_or_key_when_explicitly_enabled() -> None:
    cfg = HubConfig.from_env(
        _valid_env(LAN_HUB_TLS_ENABLED="true", LAN_HUB_TLS_CERT="", LAN_HUB_TLS_KEY="")
    )
    with pytest.raises(ConfigError, match="TLS"):
        cfg.validate()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE", "http://evil.example/wake/{upsnap_id}"),
        ("LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE", "/api/upsnap/wake/fixed"),
        ("LAN_HUB_WOL_BROADCAST_IP", "not-an-ip"),
        ("LAN_HUB_PROCESS_TOP_N", "0"),
        ("LAN_HUB_PROCESS_TOP_N", "101"),
        ("LAN_HUB_TELEMETRY_TIMEOUT_SEC", "0"),
        ("LAN_HUB_TELEMETRY_TIMEOUT_SEC", "31"),
        ("LAN_HUB_PING_TIMEOUT_SEC", "-1"),
        ("LAN_HUB_PING_TIMEOUT_SEC", "31"),
    ],
)
def test_rejects_invalid_extended_config(key: str, value: str) -> None:
    cfg = HubConfig.from_env(_valid_env(**{key: value}))
    with pytest.raises(ConfigError):
        cfg.validate()


def test_cli_version_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        lan_hub.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "0.1.0" in captured.out


def test_cli_check_config_zero_secret_defaults(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for env_key in (
        "LAN_HUB_HOST",
        "LAN_HUB_PORT",
        "LAN_HUB_TLS_ENABLED",
        "LAN_HUB_TLS_CERT",
        "LAN_HUB_TLS_KEY",
        "LAN_HUB_AUTH_MODE",
        "LAN_HUB_UPSNAP_URL",
        "LAN_HUB_PROCESS_TOP_N",
        "LAN_HUB_TELEMETRY_TIMEOUT_SEC",
        "LAN_HUB_PING_TIMEOUT_SEC",
        "LAN_HUB_NODE_ID",
        "LAN_HUB_CLOUD_PANEL_URL",
        "LAN_HUB_CLOUD_HEALTHZ_URL",
        "LAN_HUB_CLOUD_CHECK_INTERVAL_SEC",
        "LAN_HUB_CLOUD_FAIL_THRESHOLD",
        "LAN_HUB_CLOUD_ALERT_WEBHOOK_URL",
        "LAN_HUB_CLOUD_INGEST_URL",
        "LAN_HUB_CLOUD_INGEST_TOKEN",
        "LAN_HUB_CLOUD_SYNC_INTERVAL_SEC",
        "LAN_HUB_CLOUD_TIMEOUT_SEC",
        "LAN_HUB_GPU_TEMP_WARN_C",
        "LAN_HUB_DISK_WARN_PCT",
    ):
        monkeypatch.delenv(env_key, raising=False)
    assert lan_hub.main(["--check-config"]) == 0
    out = capsys.readouterr().out
    assert "[config-ok]" in out
    assert "auth_mode=none" in out
    assert "tls=False" in out

    parser = lan_hub.build_parser()
    assert parser.parse_args(["serve"]).command == "serve"
