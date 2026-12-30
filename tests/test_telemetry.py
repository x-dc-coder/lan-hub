"""telemetry 模块单元测试：多主机可插拔只读采集、安全校验与内存缓存降级。"""

from __future__ import annotations

import json
import subprocess

import pytest

from lan_hub.devices import DeviceRecord
from lan_hub.telemetry import (
    TelemetryCollector,
    validate_ssh_target,
    validate_telemetry_url,
)


def _make_device(
    device_id: str,
    *,
    telemetry_mode: str = "none",
    telemetry_url: str | None = None,
    ssh_target: str | None = None,
) -> DeviceRecord:
    return DeviceRecord(
        device_id=device_id,
        name=device_id,
        role="node",
        ip="192.168.220.22",
        mac=None,
        tailnet_ip="100.64.0.22",
        source="devices.yaml",
        lease_state="unknown",
        capabilities=(),
        upsnap_id=None,
        telemetry_mode=telemetry_mode,
        telemetry_url=telemetry_url,
        ssh_target=ssh_target,
    )


@pytest.mark.parametrize(
    "good_url",
    [
        "http://127.0.0.1:8080/status",
        "http://192.168.220.22:18025/api/status",
        "http://100.64.0.22:9100/metrics.json",
        "http://gpu220.tailnet.local:18025/api/status",
    ],
)
def test_validate_telemetry_url_allows_internal_endpoints(good_url: str) -> None:
    assert validate_telemetry_url(good_url) == good_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://192.168.220.22/status",
        "http://8.8.8.8:8080/status",
        "http://1.1.1.1/status",
        "http://192.168.220.22:18020/v1/models",
        "http://100.64.0.22:18020/v1/chat/completions",
    ],
)
def test_validate_telemetry_url_rejects_public_or_inference_api(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_telemetry_url(bad_url)


@pytest.mark.parametrize("bad_target", ["", "-oProxyCommand=id", "user@host;rm -rf /", "a b", "host$(id)"])
def test_validate_ssh_target_rejects_injection(bad_target: str) -> None:
    with pytest.raises(ValueError):
        validate_ssh_target(bad_target)


def test_telemetry_collector_local_http_ssh_and_none() -> None:
    http_calls: list[tuple[str, float]] = []
    ssh_cmds: list[list[str]] = []

    def fake_http(url: str, timeout: float) -> tuple[int, str]:
        http_calls.append((url, timeout))
        return (
            200,
            json.dumps(
                {
                    "cpu_pct": 12.5,
                    "mem_used_pct": 48.0,
                    "load_1m": 0.65,
                    "disk_used_pct": 33.0,
                    "disk_free_gb": 120.5,
                    "processes": [
                        {"pid": 123, "name": "vllm", "state": "S", "rss_mb": 1024.0, "threads": 8}
                    ],
                }
            ),
        )

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        ssh_cmds.append(cmd)
        return (
            0,
            json.dumps(
                {
                    "load_1m": 0.9,
                    "mem_used_pct": 62.5,
                    "disk_used_pct": 55.0,
                    "disk_free_gb": 80.0,
                    "processes": [
                        {"pid": 456, "name": "python3", "state": "R", "rss_mb": 512.0, "threads": 3}
                    ],
                }
            ),
            "",
        )

    now = [100.0]
    collector = TelemetryCollector(
        host_metrics_collector=lambda: {
            "timestamp": now[0],
            "degraded": False,
            "cpu_pct": 9.0,
            "mem_used_pct": 20.0,
            "load_1m": 0.12,
            "disk_used_pct": 18.0,
            "disk_free_gb": 40.0,
            "uptime_sec": 3600.0,
        },
        process_collector=lambda limit: [
            {"pid": 1, "name": "systemd", "state": "S", "rss_mb": 14.0, "threads": 1}
        ][:limit],
        http_transport=fake_http,
        ssh_runner=fake_ssh,
        process_top_n=10,
        timeout_sec=2.5,
        cache_ttl_sec=5.0,
        clock=lambda: now[0],
    )

    devices = [
        _make_device("dc-pi", telemetry_mode="local"),
        _make_device(
            "gpu220",
            telemetry_mode="http_json",
            telemetry_url="http://192.168.220.22:18025/api/status",
        ),
        _make_device(
            "desktop-dc",
            telemetry_mode="ssh_readonly",
            ssh_target="lanhub@100.64.0.10",
        ),
        _make_device("printer", telemetry_mode="none"),
    ]

    first = collector.collect_all(devices)
    by_id = {n["device_id"]: n for n in first}
    assert by_id["dc-pi"]["status"] == "ok"
    assert by_id["dc-pi"]["metrics"]["cpu_pct"] == 9.0
    assert by_id["dc-pi"]["processes"][0]["name"] == "systemd"
    assert by_id["gpu220"]["status"] == "ok"
    assert by_id["gpu220"]["metrics"]["mem_used_pct"] == 48.0
    assert by_id["desktop-dc"]["status"] == "ok"
    assert by_id["desktop-dc"]["metrics"]["load_1m"] == 0.9
    assert by_id["printer"]["status"] == "unconfigured"

    # 参数数组无 shell 注入
    assert ssh_cmds[0][0] == "ssh"
    assert "BatchMode=yes" in ssh_cmds[0]
    assert "lanhub@100.64.0.10" in ssh_cmds[0]

    # TTL 内命中纯内存缓存，不重复请求上游
    now[0] = 102.0
    collector.collect_device(devices[1])
    assert len(http_calls) == 1

    # 过期后重新请求
    now[0] = 110.0
    collector.collect_device(devices[1])
    assert len(http_calls) == 2


def test_telemetry_collector_graceful_unreachable_on_errors() -> None:
    def fail_http(url: str, timeout: float) -> tuple[int, str]:
        raise OSError("connection refused")

    def timeout_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        http_transport=fail_http,
        ssh_runner=timeout_ssh,
        cache_ttl_sec=0.0,
    )

    bad_url_node = collector.collect_device(
        _make_device("bad-url", telemetry_mode="http_json", telemetry_url="http://192.168.220.22:18020/v1/models")
    )
    assert bad_url_node["status"] == "unreachable"
    assert "18020" in bad_url_node["error"]

    down_http = collector.collect_device(
        _make_device("gpu220", telemetry_mode="http_json", telemetry_url="http://192.168.220.22:18025/api/status")
    )
    assert down_http["status"] == "unreachable"

    down_ssh = collector.collect_device(
        _make_device("desktop-dc", telemetry_mode="ssh_readonly", ssh_target="lanhub@100.64.0.10")
    )
    assert down_ssh["status"] == "unreachable"
    assert "超时" in down_ssh["error"]

    # 设备列表无 local 节点时自动注入本机 local 节点
    all_nodes = collector.collect_all([_make_device("printer", telemetry_mode="none")])
    assert [n["device_id"] for n in all_nodes] == ["local", "printer"]
