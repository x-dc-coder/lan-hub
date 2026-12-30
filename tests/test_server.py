"""server 模块集成测试：鉴权红线、全部阶段 1 API/SSE 端点、静态页离线可用与零 access log。"""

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
from lan_hub.config import HubConfig
from lan_hub.server import LanHubService
from lan_hub.tailnet import TailnetClient, assert_no_sensitive_keys

_TEST_PASS = "server-test-pass-987654"
_TEST_SECRET = "server-test-hmac-secret-0123456789abcdef"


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
                    "desktop-dc": {
                        "name": "Desktop DC",
                        "role": "workstation",
                        "ip": "192.168.220.10",
                        "mac": "aa:bb:cc:dd:ee:01",
                        "tailnet_ip": "100.64.0.10",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: desktop-dc
    upsnap_id: dc-upsnap-1
    tailremote_url: https://desktop-dc.lan.dc-sy.cn:7444
    capabilities: [wol, tailremote]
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
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        upsnap_url="http://127.0.0.1:8090",
        metrics_retention_sec=60,
        metrics_interval_sec=10,
        admin_password=_TEST_PASS,
        session_secret=_TEST_SECRET,
    )
    upsnap = UpSnapClient(
        "http://127.0.0.1:8090",
        transport=lambda method, url, timeout: wake_calls.append(f"{method} {url}") or (200, "{}"),
        wol_sender=lambda mac, bcast, port: wake_calls.append(f"WOL {mac}") or {"ok": True, "packet_bytes": 102},
    )
    tailnet = TailnetClient(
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
        ),
        expected_version="1.106.6",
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
        desktop_prober=lambda host, port, timeout: {
            "reachable": True,
            "host": host,
            "port": port,
            "latency_ms": 3.2,
            "error": None,
        },
        metrics_collector=lambda: {
            "timestamp": 1_700_000_000.0,
            "platform": "linux",
            "degraded": False,
            "load_1m": 0.25,
            "load_5m": 0.20,
            "load_15m": 0.15,
            "uptime_sec": 3600.0,
            "mem_total_mb": 4096.0,
            "mem_used_mb": 1024.0,
            "mem_available_mb": 3072.0,
            "mem_used_pct": 25.0,
        },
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
    cookie: str | None = None,
) -> tuple[int, http.client.HTTPMessage, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    headers: dict[str, str] = {}
    payload_bytes: bytes | None = None
    if body is not None:
        payload_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookie is not None:
        headers["Cookie"] = cookie
    try:
        conn.request(method, path, body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        return resp.status, resp.headers, data
    finally:
        conn.close()


def test_public_endpoints_and_offline_index(hub_env: tuple[LanHubService, int, _ListHandler, list[str]]) -> None:
    _, port, log_handler, _ = hub_env
    status, headers, body = _request(port, "GET", "/")
    assert status == 200
    assert "text/html" in headers.get("Content-Type", "")
    lowered = body.lower().replace("http://www.w3.org/2000/svg", "")
    assert "https://cdn" not in lowered
    assert "http://" not in lowered
    assert "https://" not in lowered
    assert "lan-hub" in body

    h_status, _, h_body = _request(port, "GET", "/healthz")
    assert h_status == 200
    health = json.loads(h_body)
    assert health["status"] == "ok"
    assert health["metrics_points"] == 1

    # 禁用逐请求 HTTP access log
    assert not any("GET /" in msg or "GET /healthz" in msg for msg in log_handler.messages)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/auth/me"),
        ("POST", "/api/v1/auth/logout"),
        ("GET", "/api/v1/devices"),
        ("POST", "/api/v1/devices/desktop-dc/wake"),
        ("GET", "/api/v1/devices/desktop-dc/desktop-status"),
        ("GET", "/api/v1/tailnet/status"),
        ("GET", "/api/v1/metrics/recent"),
        ("GET", "/api/v1/metrics/stream?max_events=1"),
    ],
)
def test_unauthenticated_api_returns_401(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
    method: str,
    path: str,
) -> None:
    _, port, _, _ = hub_env
    status, _, _ = _request(port, method, path)
    assert status == 401


def test_authenticated_stage1_workflow_and_sse(
    hub_env: tuple[LanHubService, int, _ListHandler, list[str]],
) -> None:
    _, port, log_handler, wake_calls = hub_env

    # 错误口令拒绝且日志不泄露口令明文
    bad_status, _, _ = _request(port, "POST", "/api/v1/auth/login", body={"password": "wrong-password-1"})
    assert bad_status == 401
    assert any("login_failure" in msg for msg in log_handler.messages)
    assert not any("wrong-password-1" in msg for msg in log_handler.messages)

    # 正确登录并校验 Cookie 属性
    ok_status, headers, _ = _request(port, "POST", "/api/v1/auth/login", body={"password": _TEST_PASS})
    assert ok_status == 200
    set_cookie = headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    cookie_pair = set_cookie.split(";", 1)[0]

    # /auth/me
    me_status, _, me_body = _request(port, "GET", "/api/v1/auth/me", cookie=cookie_pair)
    assert me_status == 200
    assert json.loads(me_body)["username"] == "admin"

    # /devices（租约缺失优雅标 unknown）
    dev_status, _, dev_body = _request(port, "GET", "/api/v1/devices", cookie=cookie_pair)
    assert dev_status == 200
    dev_data = json.loads(dev_body)
    assert dev_data["lease_file_available"] is False
    by_id = {d["device_id"]: d for d in dev_data["devices"]}
    assert by_id["desktop-dc"]["lease_state"] == "unknown"

    # /devices/{id}/wake：UpSnap + UDP 兜底 + 404
    w1_status, _, w1_body = _request(port, "POST", "/api/v1/devices/desktop-dc/wake", cookie=cookie_pair)
    assert w1_status == 200
    assert json.loads(w1_body)["method"] == "upsnap"

    w2_status, _, w2_body = _request(port, "POST", "/api/v1/devices/desktop-jwd/wake", cookie=cookie_pair)
    assert w2_status == 200
    assert json.loads(w2_body)["method"] == "udp_wol"
    assert len(wake_calls) == 2

    w404_status, _, _ = _request(port, "POST", "/api/v1/devices/nonexistent/wake", cookie=cookie_pair)
    assert w404_status == 404

    # /devices/{id}/desktop-status
    ds_status, _, ds_body = _request(
        port, "GET", "/api/v1/devices/desktop-dc/desktop-status", cookie=cookie_pair
    )
    assert ds_status == 200
    ds = json.loads(ds_body)
    assert ds["reachable"] is True
    assert ds["tailremote_url"] == "https://desktop-dc.lan.dc-sy.cn:7444"

    # /tailnet/status（零敏感键）
    tn_status, _, tn_body = _request(port, "GET", "/api/v1/tailnet/status", cookie=cookie_pair)
    assert tn_status == 200
    tn = json.loads(tn_body)
    assert tn["version_match"] is True
    assert_no_sensitive_keys(tn)

    # /metrics/recent
    mr_status, _, mr_body = _request(port, "GET", "/api/v1/metrics/recent", cookie=cookie_pair)
    assert mr_status == 200
    assert len(json.loads(mr_body)["points"]) == 1

    # /metrics/stream?max_events=1（立即返回 snapshot SSE 帧并退出）
    sse_status, sse_headers, sse_body = _request(
        port, "GET", "/api/v1/metrics/stream?max_events=1", cookie=cookie_pair
    )
    assert sse_status == 200
    assert "text/event-stream" in sse_headers.get("Content-Type", "")
    assert "event: snapshot" in sse_body
    assert "data: " in sse_body

    # /auth/logout
    out_status, out_headers, _ = _request(port, "POST", "/api/v1/auth/logout", cookie=cookie_pair)
    assert out_status == 200
    assert "Max-Age=0" in out_headers.get("Set-Cookie", "")
