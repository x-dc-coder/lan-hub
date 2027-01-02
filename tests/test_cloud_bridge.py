"""cloud_bridge 与云端配置边界单元测试（纯内存依赖注入、零真实外网、零 sleep）。"""

from __future__ import annotations

import json
from typing import Any

import pytest

from lan_hub.cloud_bridge import CloudBridge
from lan_hub.config import ConfigError, HubConfig
from lan_hub.devices import DeviceRecord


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


def _sample_devices() -> list[DeviceRecord]:
    return [
        DeviceRecord(
            device_id="dc-pi",
            name="Raspberry Pi",
            role="router",
            ip="192.168.220.1",
            mac=None,
            tailnet_ip="100.64.0.1",
            source="devices.yaml",
            lease_state="unknown",
            capabilities=("monitor",),
            telemetry_mode="local",
        ),
        DeviceRecord(
            device_id="gpu220",
            name="GPU 220",
            role="gpu",
            ip="192.168.220.22",
            mac="aa:bb:cc:dd:ee:22",
            tailnet_ip="100.64.0.22",
            source="devices.yaml",
            lease_state="active",
            capabilities=("monitor",),
            telemetry_mode="http_json",
            gpu_model="RTX 4090",
        ),
        DeviceRecord(
            device_id="desktop-dc",
            name="Desktop DC",
            role="workstation",
            ip="192.168.220.10",
            mac="aa:bb:cc:dd:ee:01",
            tailnet_ip="100.64.0.10",
            source="devices.yaml",
            lease_state="active",
            capabilities=("wol", "shutdown", "monitor"),
            telemetry_mode="ssh_readonly",
            gpu_model="RTX 4080",
        ),
        DeviceRecord(
            device_id="desktop-jwd",
            name="Desktop JWD",
            role="workstation",
            ip="192.168.220.11",
            mac="aa:bb:cc:dd:ee:02",
            tailnet_ip="100.64.0.11",
            source="devices.yaml",
            lease_state="absent",
            capabilities=("wol",),
            telemetry_mode="none",
        ),
    ]


def test_cloud_config_defaults_and_secret_redaction() -> None:
    cfg = HubConfig()
    cfg.validate()
    assert cfg.node_id == "dc-pi"
    assert cfg.cloud_panel_url == ""
    assert cfg.cloud_healthz_url == ""
    assert cfg.cloud_check_interval_sec == 60
    assert cfg.cloud_fail_threshold == 3
    assert cfg.cloud_alert_webhook_url == ""
    assert cfg.cloud_ingest_url == ""
    assert cfg.cloud_ingest_token == ""
    assert cfg.cloud_sync_interval_sec == 300
    assert cfg.cloud_timeout_sec == 5.0
    assert cfg.gpu_temp_warn_c == 85.0
    assert cfg.disk_warn_pct == 90.0

    custom = HubConfig.from_env(
        _valid_env(
            LAN_HUB_NODE_ID="dc-pi-home",
            LAN_HUB_CLOUD_PANEL_URL="https://monitor.dc-sy.cn/",
            LAN_HUB_CLOUD_HEALTHZ_URL="https://monitor.dc-sy.cn/api/healthz",
            LAN_HUB_CLOUD_CHECK_INTERVAL_SEC="30",
            LAN_HUB_CLOUD_FAIL_THRESHOLD="2",
            LAN_HUB_CLOUD_ALERT_WEBHOOK_URL="https://hook.example.test/secret-key-999",
            LAN_HUB_CLOUD_INGEST_URL="https://monitor.dc-sy.cn/api/ingest",
            LAN_HUB_CLOUD_INGEST_TOKEN="super-secret-ingest-token",
            LAN_HUB_CLOUD_SYNC_INTERVAL_SEC="120",
            LAN_HUB_CLOUD_TIMEOUT_SEC="4.5",
            LAN_HUB_GPU_TEMP_WARN_C="82.5",
            LAN_HUB_DISK_WARN_PCT="88.0",
        )
    )
    custom.validate()
    assert custom.node_id == "dc-pi-home"
    assert custom.cloud_panel_url == "https://monitor.dc-sy.cn"
    assert custom.cloud_healthz_url == "https://monitor.dc-sy.cn/api/healthz"
    assert custom.cloud_ingest_url == "https://monitor.dc-sy.cn/api/ingest"
    # 敏感凭据不得出现在 repr 中
    rendered = repr(custom)
    assert "super-secret-ingest-token" not in rendered
    assert "secret-key-999" not in rendered


@pytest.mark.parametrize(
    ("overrides",),
    [
        ({"LAN_HUB_NODE_ID": ""},),
        ({"LAN_HUB_NODE_ID": "a" * 81},),
        ({"LAN_HUB_NODE_ID": "dc-pi\nbad"},),
        ({"LAN_HUB_CLOUD_PANEL_URL": "ftp://monitor.dc-sy.cn"},),
        ({"LAN_HUB_CLOUD_HEALTHZ_URL": "not-a-url"},),
        ({"LAN_HUB_CLOUD_ALERT_WEBHOOK_URL": "javascript:alert(1)"},),
        ({"LAN_HUB_CLOUD_INGEST_URL": "https://monitor.dc-sy.cn/api/ingest"},),
        ({"LAN_HUB_CLOUD_INGEST_URL": "https://monitor.dc-sy.cn/api/ingest", "LAN_HUB_CLOUD_INGEST_TOKEN": "bad\ntoken"},),
        ({"LAN_HUB_CLOUD_CHECK_INTERVAL_SEC": "9"},),
        ({"LAN_HUB_CLOUD_CHECK_INTERVAL_SEC": "3601"},),
        ({"LAN_HUB_CLOUD_FAIL_THRESHOLD": "0"},),
        ({"LAN_HUB_CLOUD_FAIL_THRESHOLD": "21"},),
        ({"LAN_HUB_CLOUD_SYNC_INTERVAL_SEC": "29"},),
        ({"LAN_HUB_CLOUD_SYNC_INTERVAL_SEC": "3601"},),
        ({"LAN_HUB_CLOUD_TIMEOUT_SEC": "0"},),
        ({"LAN_HUB_CLOUD_TIMEOUT_SEC": "30.5"},),
        ({"LAN_HUB_GPU_TEMP_WARN_C": "0"},),
        ({"LAN_HUB_DISK_WARN_PCT": "101"},),
    ],
)
def test_cloud_config_rejects_invalid_values(overrides: dict[str, str]) -> None:
    cfg = HubConfig.from_env(_valid_env(**overrides))
    with pytest.raises(ConfigError):
        cfg.validate()


def test_cloud_bridge_unconfigured_makes_zero_requests() -> None:
    calls: list[Any] = []

    def fail_transport(*args: Any) -> tuple[int, str]:
        calls.append(args)
        raise AssertionError("未配置云端地址时严禁发起网络请求")

    bridge = CloudBridge(HubConfig(), http_transport=fail_transport)
    assert bridge.enabled is False
    snap = bridge.check_cloud_health()
    assert snap["enabled"] is False
    assert snap["status"] == "unconfigured"
    assert snap["ingest_enabled"] is False
    bridge.sync_to_cloud(_sample_devices(), [])
    bridge.tick(lambda: _sample_devices(), lambda: [])
    assert calls == []


def test_cloud_watchdog_states_and_edge_triggered_webhook() -> None:
    responses: list[tuple[int, str] | Exception] = [
        (200, json.dumps({"ok": True, "mode": "live", "version": "1.4.0", "collectors": {"sys": {"last_error": None}}})),
        (200, json.dumps({"ok": True, "mode": "mock", "version": "1.4.0"})),
        (200, json.dumps({"ok": True, "mode": "live", "version": "1.4.0", "collectors": {"frp": {"last_error": "timeout"}}})),
        OSError("network down"),
        (502, "bad gateway"),
        (200, json.dumps({"ok": False, "mode": "live"})),  # 第 3 次失败 -> 触发 firing webhook
        OSError("still down"),                              # 第 4 次失败 -> 防抖不重复发
        (200, json.dumps({"ok": True, "mode": "snapshot", "version": "1.4.1"})),  # 恢复 -> 发 1 次 ok webhook
        (200, json.dumps({"ok": True, "mode": "live", "version": "1.4.1"})),      # 持续正常 -> 不重发
    ]
    webhooks: list[dict[str, Any]] = []
    now = [1_700_000_000.0]
    mono = [100.0]

    def fake_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, str]:
        if url.startswith("https://hook.example.test/"):
            webhooks.append(json.loads((body or b"{}").decode("utf-8")))
            return 200, '{"ok":true}'
        mono[0] += 0.042
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    cfg = HubConfig(
        cloud_panel_url="https://monitor.dc-sy.cn",
        cloud_healthz_url="https://monitor.dc-sy.cn/api/healthz",
        cloud_fail_threshold=3,
        cloud_alert_webhook_url="https://hook.example.test/secret-token-123",
    )
    bridge = CloudBridge(
        cfg,
        http_transport=fake_transport,
        clock=lambda: now[0],
        monotonic=lambda: mono[0],
    )

    s1 = bridge.check_cloud_health()
    assert s1["status"] == "ok"
    assert s1["cloud_mode"] == "live"
    assert s1["cloud_version"] == "1.4.0"
    assert s1["latency_ms"] == pytest.approx(42.0, abs=1.0)
    assert s1["consecutive_failures"] == 0

    s2 = bridge.check_cloud_health()
    assert s2["status"] == "degraded"
    assert s2["cloud_mode"] == "mock"

    s3 = bridge.check_cloud_health()
    assert s3["status"] == "degraded"

    assert bridge.check_cloud_health()["consecutive_failures"] == 1
    assert bridge.check_cloud_health()["consecutive_failures"] == 2
    assert webhooks == []

    s_trip = bridge.check_cloud_health()
    assert s_trip["status"] == "unreachable"
    assert s_trip["consecutive_failures"] == 3
    assert len(webhooks) == 1
    assert webhooks[0]["msgtype"] == "text"
    assert "content" in webhooks[0]["text"]
    assert webhooks[0]["level"] == "crit"
    assert webhooks[0]["state"] == "firing"
    assert webhooks[0]["source"] == "lan_hub_watchdog"

    # 第 4 次连续失败不重复轰炸
    s_still = bridge.check_cloud_health()
    assert s_still["consecutive_failures"] == 4
    assert len(webhooks) == 1

    # 恢复 ok 发送一次恢复通知
    s_rec = bridge.check_cloud_health()
    assert s_rec["status"] == "ok"
    assert s_rec["consecutive_failures"] == 0
    assert len(webhooks) == 2
    assert webhooks[1]["state"] == "ok"
    assert webhooks[1]["source"] == "lan_hub_watchdog"

    # 再次 ok 不重复发送
    bridge.check_cloud_health()
    assert len(webhooks) == 2

    # snapshot 严禁泄露 webhook URL
    dumped = json.dumps(bridge.snapshot(), ensure_ascii=False)
    assert "secret-token-123" not in dumped
    assert "hook.example.test" not in dumped


def test_cloud_sync_summary_and_hardware_alert_lifecycle() -> None:
    sent_requests: list[tuple[dict[str, str], dict[str, Any]]] = []
    now = [1_700_000_100.0]

    def fake_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, str]:
        assert method == "POST"
        assert url == "https://monitor.dc-sy.cn/api/ingest"
        sent_requests.append((headers, json.loads((body or b"{}").decode("utf-8"))))
        return 200, '{"ok":true}'

    cfg = HubConfig(
        node_id="dc-pi",
        cloud_ingest_url="https://monitor.dc-sy.cn/api/ingest",
        cloud_ingest_token="ingest-secret-xyz",
        gpu_temp_warn_c=85.0,
        disk_warn_pct=90.0,
    )
    bridge = CloudBridge(cfg, http_transport=fake_transport, clock=lambda: now[0])
    devices = _sample_devices()

    # 1. 首次同步：gpu220 91.5°C（crit）+ dc-pi 磁盘 92%（warn）
    nodes_alert = [
        {
            "device_id": "dc-pi",
            "name": "Raspberry Pi",
            "status": "ok",
            "metrics": {"cpu_pct": 12.0, "disk_used_pct": 92.0},
        },
        {
            "device_id": "gpu220",
            "name": "GPU 220",
            "status": "ok",
            "metrics": {
                "disk_used_pct": 40.0,
                "gpu": {"temp_c": 91.5, "vram_pct": 62.4, "util_pct": 95.0},
            },
        },
        {
            "device_id": "desktop-dc",
            "name": "Desktop DC",
            "status": "ok",
            "metrics": {
                "disk_used_pct": 55.0,
                "gpu": {"temp_c": 65.0, "vram_pct": 30.0, "util_pct": 20.0},
            },
        },
        {"device_id": "desktop-jwd", "name": "Desktop JWD", "status": "unconfigured", "metrics": None},
    ]
    snap = bridge.sync_to_cloud(devices, nodes_alert)
    assert snap["last_ingest_ok"] is True
    assert snap["last_ingest_error"] is None
    assert len(sent_requests) == 2

    # 请求 1：results lan_summary
    h1, b1 = sent_requests[0]
    assert h1["Authorization"] == "Bearer ingest-secret-xyz"
    assert len(b1["results"]) == 1
    res = b1["results"][0]
    assert res["node_id"] == "dc-pi"
    assert res["group"] == "lan_summary"
    assert res["payload"]["devices_total"] == 4
    assert res["payload"]["devices_online"] == 3
    assert res["payload"]["leases_active"] == 2
    assert res["payload"]["gpu_nodes_online"] == 2
    assert res["payload"]["max_gpu_temp_c"] == 91.5
    assert res["payload"]["max_vram_percent"] == 62.4
    assert res["payload"]["wan_ok"] == 1
    metric_map = {m["name"]: m["value"] for m in res["metrics"]}
    assert metric_map["max_gpu_temp_c"] == 91.5
    assert metric_map["max_vram_percent"] == 62.4
    assert metric_map["wan_ok"] == 1.0

    # 请求 2：events 统一事件契约 v1
    h2, b2 = sent_requests[1]
    assert h2["Authorization"] == "Bearer ingest-secret-xyz"
    assert b2["schema_version"] == 1
    ev_by_rule = {e["rule_id"]: e for e in b2["events"]}
    assert ev_by_rule["gpu-overtemp-gpu220"]["severity"] == "crit"
    assert ev_by_rule["gpu-overtemp-gpu220"]["state"] == "firing"
    assert ev_by_rule["gpu-overtemp-gpu220"]["ttl_sec"] == 900
    assert ev_by_rule["disk-high-dc-pi"]["severity"] == "warn"
    assert ev_by_rule["disk-high-dc-pi"]["state"] == "firing"

    # 2. 第二次同步：全部回落正常 -> 发送一次 state=ok 恢复事件
    sent_requests.clear()
    now[0] += 300.0
    nodes_ok = [
        {"device_id": "dc-pi", "name": "Raspberry Pi", "status": "ok", "metrics": {"disk_used_pct": 50.0}},
        {"device_id": "gpu220", "name": "GPU 220", "status": "ok", "metrics": {"disk_used_pct": 40.0, "gpu": {"temp_c": 60.0, "vram_pct": 20.0}}},
    ]
    bridge.sync_to_cloud(devices, nodes_ok)
    assert len(sent_requests) == 2
    ok_events = {e["rule_id"]: e for e in sent_requests[1][1]["events"]}
    assert ok_events["gpu-overtemp-gpu220"]["state"] == "ok"
    assert ok_events["disk-high-dc-pi"]["state"] == "ok"

    # 3. 第三次同步：无 GPU 数据且无事件 -> 仅发 1 次 results，且 metrics 不含 None
    sent_requests.clear()
    now[0] += 300.0
    bridge.sync_to_cloud(devices, [{"device_id": "dc-pi", "name": "Pi", "status": "ok", "metrics": {"disk_used_pct": 50.0}}])
    assert len(sent_requests) == 1
    metric_names = {m["name"] for m in sent_requests[0][1]["results"][0]["metrics"]}
    assert "max_gpu_temp_c" not in metric_names
    assert "max_vram_percent" not in metric_names

    # snapshot 不泄露 token
    assert "ingest-secret-xyz" not in json.dumps(bridge.snapshot(), ensure_ascii=False)


def test_cloud_sync_failure_and_tick_throttling() -> None:
    calls: list[str] = []
    mono = [1000.0]

    def fake_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, str]:
        calls.append(f"{method} {url}")
        if "ingest" in url:
            raise OSError("connection refused")
        return 200, json.dumps({"ok": True, "mode": "live", "version": "1.0.0"})

    cfg = HubConfig(
        cloud_healthz_url="https://monitor.dc-sy.cn/api/healthz",
        cloud_check_interval_sec=60,
        cloud_ingest_url="https://monitor.dc-sy.cn/api/ingest",
        cloud_ingest_token="top-secret-token",
        cloud_sync_interval_sec=300,
    )
    bridge = CloudBridge(cfg, http_transport=fake_transport, monotonic=lambda: mono[0])

    # 首次 tick 两个动作都会触发
    bridge.tick(lambda: _sample_devices(), lambda: [])
    assert len(calls) == 2
    snap = bridge.snapshot()
    assert snap["status"] == "ok"
    assert snap["last_ingest_ok"] is False
    assert snap["last_ingest_error"] is not None
    assert "top-secret-token" not in snap["last_ingest_error"]

    # 30s 后 tick：均未到期，不触发
    mono[0] += 30.0
    bridge.tick(lambda: _sample_devices(), lambda: [])
    assert len(calls) == 2

    # 再过 35s（总 65s）：仅触发 healthz
    mono[0] += 35.0
    bridge.tick(lambda: _sample_devices(), lambda: [])
    assert len(calls) == 3
    assert calls[-1].endswith("/api/healthz")

    # 再过 240s（总 305s）：两个都再次到期
    mono[0] += 240.0
    bridge.tick(lambda: _sample_devices(), lambda: [])
    assert len(calls) == 5


def test_cloud_watchdog_degraded_recovery_and_webhook_error_logging(caplog: pytest.LogCaptureFixture) -> None:
    """审查回归 2.2 + 1.1：unreachable -> degraded 须重置告警标志并通知；Webhook 失败写脱敏日志。"""
    import logging

    responses: list[tuple[int, str] | Exception] = [
        OSError("down 1"),
        OSError("down 2"),  # 达到阈值 2 -> firing
        (200, json.dumps({"ok": True, "mode": "live", "collectors": {"frp": {"consecutive_errors": 3, "last_error": "err"}}})),
        (200, json.dumps({"ok": True, "mode": "live", "collectors": {"frp": {"consecutive_errors": 0, "last_error": None, "last_ok": 1700000010.0}}})),
    ]
    webhooks: list[dict[str, Any]] = []

    def fake_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, str]:
        if "hook.example.test" in url:
            payload = json.loads((body or b"{}").decode("utf-8"))
            webhooks.append(payload)
            if len(webhooks) == 1:
                return 502, "bad gateway"
            return 200, '{"ok":true}'
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    logger = logging.getLogger("test_cloud_bridge_audit")
    cfg = HubConfig(
        cloud_healthz_url="https://monitor.dc-sy.cn/api/healthz",
        cloud_fail_threshold=2,
        cloud_alert_webhook_url="https://hook.example.test/my-secret-key",
    )
    bridge = CloudBridge(cfg, http_transport=fake_transport, logger=logger)

    with caplog.at_level(logging.WARNING, logger="test_cloud_bridge_audit"):
        assert bridge.check_cloud_health()["status"] == "unreachable"
        assert bridge.check_cloud_health()["status"] == "unreachable"
        assert len(webhooks) == 1
        assert webhooks[0]["state"] == "firing"

        # unreachable -> degraded：重置 _cloud_alert_firing 并发出一次恢复提示
        s_deg = bridge.check_cloud_health()
        assert s_deg["status"] == "degraded"
        assert len(webhooks) == 2
        assert webhooks[1]["state"] == "ok"
        assert "降级" in webhooks[1]["body"]

        # degraded -> ok：不重复发送 ok 恢复通知
        s_ok = bridge.check_cloud_health()
        assert s_ok["status"] == "ok"
        assert len(webhooks) == 2

    log_text = "\n".join(r.getMessage() for r in caplog.records)
    assert "status=502" in log_text
    assert "my-secret-key" not in log_text
    assert "hook.example.test" not in log_text
