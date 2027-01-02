"""server 模块集成测试：纯内网免登录、三大核心 API/SSE、离线 UI 与禁用 access log。"""

from __future__ import annotations

from collections.abc import Iterator
import http.client
import json
import logging
from pathlib import Path
import socket
from typing import Any

import pytest

from lan_hub.actions import UpSnapClient
from lan_hub.cloud_bridge import CloudBridge
from lan_hub.config import HubConfig
from lan_hub.server import LanHubService
from lan_hub.tailnet import TailnetClient, assert_no_sensitive_keys
from lan_hub.telemetry import TelemetryCollector


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if not (10000 <= port <= 19999):
            return port


@pytest.fixture()
def hub_env(tmp_path: Path) -> Iterator[tuple[LanHubService, int, _ListHandler, list[str]]]:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "servers": {
                    "dc-pi": {
                        "name": "Raspberry Pi",
                        "role": "router",
                        "ip": "192.168.220.1",
                        "tailnet_ip": "100.64.0.1",
                    },
                    "desktop-dc": {
                        "name": "Desktop DC",
                        "role": "workstation",
                        "ip": "192.168.220.10",
                        "mac": "aa:bb:cc:dd:ee:01",
                        "tailnet_ip": "100.64.0.10",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: dc-pi
    telemetry_mode: local
  - device_id: desktop-dc
    upsnap_id: dc-upsnap-1
    telemetry_mode: http_json
    telemetry_url: http://192.168.220.10:18025/api/status
    capabilities: [wol, monitor]
  - device_id: desktop-jwd
    name: Desktop JWD
    role: workstation
    ip: 192.168.220.11
    mac: aa:bb:cc:dd:ee:02
""",
        encoding="utf-8",
    )
    wake_calls: list[str] = []
    config = HubConfig(
        host="127.0.0.1",
        port=_pick_free_port(),
        tls_enabled=False,
        auth_mode="none",
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        upsnap_url="http://127.0.0.1:8090",
        metrics_retention_sec=60,
        metrics_interval_sec=10,
    )
    upsnap = UpSnapClient(
        "http://127.0.0.1:8090",
        transport=lambda method, url, timeout: wake_calls.append(f"{method} {url}") or (200, "{}"),
        wol_sender=lambda mac, bcast, port: wake_calls.append(f"WOL {mac}")
        or {"ok": True, "packet_bytes": 102},
    )

    def fake_ts_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        if cmd[:2] == ["tailscale", "ping"]:
            return (
                0,
                "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 1.5ms\n"
                "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 2.5ms\n",
                "",
            )
        return (
            0,
            json.dumps(
                {
                    "Version": "1.106.6",
                    "BackendState": "Running",
                    "Self": {
                        "HostName": "dc-pi",
                        "OS": "linux",
                        "TailscaleIPs": ["100.64.0.1"],
                        "Online": True,
                        "NodeKey": "nodekey:secret-self",
                    },
                    "Peer": {
                        "nodekey:p1": {
                            "HostName": "desktop-dc",
                            "OS": "windows",
                            "TailscaleIPs": ["100.64.0.10"],
                            "Online": True,
                            "CurAddr": "192.168.220.10:41641",
                            "PublicKey": "nodekey:secret-peer",
                        }
                    },
                }
            ),
            "",
        )

    tailnet = TailnetClient(runner=fake_ts_runner, expected_version="1.106.6")
    sample_metrics = {
        "timestamp": 1_700_000_000.0,
        "platform": "linux",
        "degraded": False,
        "cpu_pct": 14.2,
        "load_1m": 0.25,
        "load_5m": 0.20,
        "load_15m": 0.15,
        "uptime_sec": 3600.0,
        "mem_total_mb": 4096.0,
        "mem_used_mb": 1024.0,
        "mem_available_mb": 3072.0,
        "mem_used_pct": 25.0,
        "disk_used_pct": 31.0,
        "disk_free_gb": 44.2,
    }
    telemetry = TelemetryCollector(
        host_metrics_collector=lambda: dict(sample_metrics),
        process_collector=lambda limit: [
            {"pid": 10, "name": "python3", "state": "S", "rss_mb": 64.5, "threads": 2}
        ][:limit],
        http_transport=lambda url, timeout: (
            200,
            json.dumps(
                {
                    "cpu_pct": 22.0,
                    "mem_used_pct": 55.0,
                    "load_1m": 0.8,
                    "disk_used_pct": 40.0,
                    "disk_free_gb": 100.0,
                    "processes": [
                        {"pid": 99, "name": "worker", "state": "R", "rss_mb": 512.0, "threads": 6}
                    ],
                }
            ),
        ),
        cache_ttl_sec=0.0,
    )

    log_handler = _ListHandler()
    logger = logging.getLogger(f"lan_hub.test.{id(tmp_path)}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(log_handler)

    service = LanHubService(
        config,
        upsnap_client=upsnap,
        tailnet_client=tailnet,
        metrics_collector=lambda: dict(sample_metrics),
        telemetry_collector=telemetry,
        logger=logger,
        start_sampler=False,
    )
    service.sample_once()
    service.start()
    port = int(service.server_address[1])
    try:
        yield service, port, log_handler, wake_calls
    finally:
        service.stop()
        logger.removeHandler(log_handler)


def _request(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
) -> tuple[int, http.client.HTTPMessage, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    headers: dict[str, str] = {}
    payload_bytes: bytes | None = None
    if body is not None:
        payload_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        return resp.status, resp.headers, data
    finally:
        conn.close()


def test_offline_index_and_healthz_auth_mode_none(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
) -> None:
    _, port, log_handler, _ = hub_env
    status, headers, body = _request(port, "GET", "/")
    assert status == 200
    assert "text/html" in headers.get("Content-Type", "")
    assert headers.get("X-Lan-Hub-Auth-Mode") == "none"
    lowered = body.lower().replace("http://www.w3.org/2000/svg", "")
    assert "https://cdn" not in lowered
    assert "http://" not in lowered
    assert "https://" not in lowered
    assert "loginform" not in lowered
    assert "casdoor" in lowered
    assert 'data-theme="light"' in body
    assert 'data-theme="dark"' in body
    assert 'id="shutdownModal"' in body
    assert "/api/v1/ui-config" in body
    assert "/api/v1/cloud/status" in body
    assert 'id="cloudStatusChip"' in body
    assert "/shutdown" in body
    assert '<circle cx="12" cy="12" r="3.4" fill="var(--accent)"/>' in body

    h_status, h_headers, h_body = _request(port, "GET", "/healthz")
    assert h_status == 200
    assert h_headers.get("X-Lan-Hub-Auth-Mode") == "none"
    health = json.loads(h_body)
    assert health["status"] == "ok"
    assert health["mode"] == "lan-only"
    assert health["auth_mode"] == "none"
    assert health["metrics_points"] == 1

    # 禁用逐请求 HTTP access log
    assert not any("GET /" in msg or "GET /healthz" in msg for msg in log_handler.messages)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/api/v1/auth/login", {"password": "x"}),
        ("GET", "/api/v1/auth/me", None),
        ("POST", "/api/v1/auth/logout", None),
        ("GET", "/api/v1/devices/desktop-dc/desktop-status", None),
    ],
)
def test_removed_auth_and_tailremote_endpoints_return_404(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    _, port, _, _ = hub_env
    assert _request(port, method, path, body=body)[0] == 404


def test_lan_only_core_endpoints_and_sse(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
) -> None:
    _, port, log_handler, wake_calls = hub_env

    # /devices 免登录直取
    dev_status, dev_headers, dev_body = _request(port, "GET", "/api/v1/devices")
    assert dev_status == 200
    assert dev_headers.get("X-Lan-Hub-Auth-Mode") == "none"
    dev_data = json.loads(dev_body)
    assert dev_data["lease_file_available"] is False
    by_id = {d["device_id"]: d for d in dev_data["devices"]}
    assert by_id["dc-pi"]["telemetry_mode"] == "local"
    assert by_id["desktop-dc"]["lease_state"] == "unknown"

    # /nodes/telemetry 与 /nodes/{id}/telemetry
    all_tel_status, _, all_tel_body = _request(port, "GET", "/api/v1/nodes/telemetry")
    assert all_tel_status == 200
    nodes = json.loads(all_tel_body)["nodes"]
    nodes_by_id = {n["device_id"]: n for n in nodes}
    assert nodes_by_id["dc-pi"]["status"] == "ok"
    assert nodes_by_id["dc-pi"]["processes"][0]["name"] == "python3"
    assert nodes_by_id["desktop-dc"]["status"] == "ok"
    assert nodes_by_id["desktop-jwd"]["status"] == "unconfigured"

    one_tel_status, _, one_tel_body = _request(port, "GET", "/api/v1/nodes/dc-pi/telemetry")
    assert one_tel_status == 200
    assert json.loads(one_tel_body)["metrics"]["cpu_pct"] == 14.2

    miss_tel_status, _, _ = _request(port, "GET", "/api/v1/nodes/nonexistent/telemetry")
    assert miss_tel_status == 404

    # /devices/{id}/wake：UpSnap + UDP 兜底 + 404 + 审计日志
    w1_status, _, w1_body = _request(port, "POST", "/api/v1/devices/desktop-dc/wake")
    assert w1_status == 200
    assert json.loads(w1_body)["method"] == "upsnap"

    w2_status, _, w2_body = _request(port, "POST", "/api/v1/devices/desktop-jwd/wake")
    assert w2_status == 200
    assert json.loads(w2_body)["method"] == "udp_wol"
    assert len(wake_calls) == 2
    assert any("wake_succeeded" in msg for msg in log_handler.messages)

    w404_status, _, _ = _request(port, "POST", "/api/v1/devices/nonexistent/wake")
    assert w404_status == 404

    # /tailnet/status（零敏感键）
    tn_status, _, tn_body = _request(port, "GET", "/api/v1/tailnet/status")
    assert tn_status == 200
    tn = json.loads(tn_body)
    assert tn["version_match"] is True
    assert_no_sensitive_keys(tn)

    # /tailnet/ping（正常探测 + 非法目标 400）
    ping_status, _, ping_body = _request(
        port, "POST", "/api/v1/tailnet/ping", body={"target": "100.64.0.10", "count": 2}
    )
    assert ping_status == 200
    ping_res = json.loads(ping_body)
    assert ping_res["reachable"] is True
    assert ping_res["path_type"] == "direct"
    assert ping_res["avg_ms"] == 2.0

    bad_ping_status, _, _ = _request(
        port, "POST", "/api/v1/tailnet/ping", body={"target": "bad;whoami"}
    )
    assert bad_ping_status == 400

    # /metrics/recent 与 /metrics/stream?max_events=1
    mr_status, _, mr_body = _request(port, "GET", "/api/v1/metrics/recent")
    assert mr_status == 200
    assert len(json.loads(mr_body)["points"]) == 1

    sse_status, sse_headers, sse_body = _request(port, "GET", "/api/v1/metrics/stream?max_events=1")
    assert sse_status == 200
    assert "text/event-stream" in sse_headers.get("Content-Type", "")
    assert "event: snapshot" in sse_body
    assert "data: " in sse_body


def test_favicon_no_content_and_tcp_nodelay_and_wbufsize(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
) -> None:
    from lan_hub.server import LanHubHandler

    _, port, _, _ = hub_env
    status, _, body = _request(port, "GET", "/favicon.ico")
    assert status == 204
    assert body == ""
    assert LanHubHandler.wbufsize == -1

    # 验证 setup() 会对 socket 设置 TCP_NODELAY=1
    recorded_opts: list[tuple[int, int, int]] = []

    class FakeConn:
        def setsockopt(self, level: int, optname: int, value: int) -> None:
            recorded_opts.append((level, optname, value))

        def makefile(self, mode: str, bufsize: int) -> Any:
            return None

    handler = object.__new__(LanHubHandler)
    handler.request = FakeConn()  # type: ignore[assignment]
    handler.rbufsize = -1
    handler.wbufsize = LanHubHandler.wbufsize
    handler.timeout = None
    handler.disable_nagle_algorithm = False
    handler.setup()
    assert (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) in recorded_opts


def test_server_local_telemetry_reuses_metrics_buffer_without_double_sample(
    tmp_path: Path,
) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text('{"devices":[]}', encoding="utf-8")
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: dc-pi
    name: Raspberry Pi
    role: router
    telemetry_mode: local
""",
        encoding="utf-8",
    )
    calls = [0]

    def counting_metrics() -> dict[str, Any]:
        calls[0] += 1
        return {
            "timestamp": 1_700_000_000.0 + calls[0],
            "platform": "linux",
            "degraded": False,
            "cpu_pct": 12.5,
            "mem_used_pct": 30.0,
        }

    cfg = HubConfig(
        host="127.0.0.1",
        port=_pick_free_port(),
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        metrics_interval_sec=10,
    )
    service = LanHubService(
        cfg,
        metrics_collector=counting_metrics,
        start_sampler=False,
    )
    assert service.state.telemetry_collector._cache_ttl_sec == 25.0
    assert service.state.tailnet_client._cache_ttl_sec == 5.0

    # 冷 buffer 时采集会回落调用一次 record_sample() 并写入 buffer
    service.start()
    port = int(service.server_address[1])
    try:
        st, _, body = _request(port, "GET", "/api/v1/nodes/dc-pi/telemetry")
        assert st == 200
        assert json.loads(body)["metrics"]["cpu_pct"] == 12.5
        assert calls[0] == 1
        assert len(service.state.metrics_buffer) == 1

        # 再执行 sample_once()（计数=2）后，强制刷新 telemetry 仍必须复用 metrics_buffer.latest()
        service.sample_once()
        assert calls[0] == 2
        records, _, _ = service.state.load_devices()
        snaps = service.state.telemetry_collector.collect_all(records, force_refresh=True)
        assert snaps[0]["status"] == "ok"
        assert calls[0] == 2
    finally:
        service.stop()


def test_cloud_status_ui_config_and_tailnet_diagnostics_endpoints(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text('{"devices":[]}', encoding="utf-8")
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: dc-pi
    name: Raspberry Pi
    role: router
    ip: 192.168.220.1
    tailnet_ip: 100.64.0.1
    telemetry_mode: local
  - device_id: desktop-dc
    name: Desktop DC
    role: workstation
    ip: 192.168.220.10
    tailnet_ip: 100.64.0.10
    telemetry_mode: http_json
    telemetry_url: http://192.168.220.10:18025/api/status
""",
        encoding="utf-8",
    )

    cfg = HubConfig(
        host="127.0.0.1",
        port=_pick_free_port(),
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        cloud_panel_url="https://monitor.dc-sy.cn",
        cloud_healthz_url="https://monitor.dc-sy.cn/api/healthz",
        cloud_alert_webhook_url="https://hook.example.test/secret-hook",
        cloud_ingest_url="https://monitor.dc-sy.cn/api/ingest",
        cloud_ingest_token="secret-ingest-tok",
    )

    def fake_cloud_http(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, str]:
        return 200, json.dumps({"ok": True, "mode": "live", "version": "2.0.0"})

    bridge = CloudBridge(cfg, http_transport=fake_cloud_http)
    bridge.check_cloud_health()

    ts_client = TailnetClient(
        runner=lambda cmd, timeout: (
            0,
            json.dumps(
                {
                    "Version": "1.106.6",
                    "BackendState": "Running",
                    "Self": {
                        "HostName": "dc-pi",
                        "OS": "linux",
                        "TailscaleIPs": ["100.64.0.1"],
                        "Online": True,
                    },
                    "Peer": {
                        "nodekey:p1": {
                            "HostName": "desktop-dc",
                            "OS": "windows",
                            "TailscaleIPs": ["100.64.0.10"],
                            "Online": True,
                            "Active": True,
                            "CurAddr": "",
                            "Relay": "sha",
                        }
                    },
                }
            ),
            "",
        ),
        expected_version="1.106.6",
    )
    tel_collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "cpu_pct": 10.0, "mem_used_pct": 20.0},
        process_collector=lambda limit: [],
        http_transport=lambda url, timeout: (200, json.dumps({"cpu_pct": 30.0, "mem_used_pct": 40.0})),
        cache_ttl_sec=0.0,
    )

    service = LanHubService(
        cfg,
        tailnet_client=ts_client,
        telemetry_collector=tel_collector,
        cloud_bridge=bridge,
        start_sampler=False,
    )
    service.start()
    port = int(service.server_address[1])
    try:
        st_cloud, _, body_cloud = _request(port, "GET", "/api/v1/cloud/status")
        assert st_cloud == 200
        cloud = json.loads(body_cloud)
        assert cloud["enabled"] is True
        assert cloud["status"] == "ok"
        assert cloud["cloud_mode"] == "live"
        assert cloud["cloud_version"] == "2.0.0"
        assert cloud["panel_url"] == "https://monitor.dc-sy.cn"
        assert cloud["ingest_enabled"] is True
        assert "secret-ingest-tok" not in body_cloud
        assert "secret-hook" not in body_cloud

        st_ui, _, body_ui = _request(port, "GET", "/api/v1/ui-config")
        assert st_ui == 200
        ui_cfg = json.loads(body_ui)
        assert ui_cfg["cloud_panel_url"] == "https://monitor.dc-sy.cn"
        assert ui_cfg["cloud_bridge_enabled"] is True

        st_tn, _, body_tn = _request(port, "GET", "/api/v1/tailnet/status")
        assert st_tn == 200
        tn = json.loads(body_tn)
        assert_no_sensitive_keys(tn)
        assert tn["diagnostics"]["available"] is True
        kinds = {(a["device_id"], a["kind"]) for a in tn["diagnostics"]["anomalies"]}
        assert ("desktop-dc", "lan_derp_degraded") in kinds
    finally:
        service.stop()
