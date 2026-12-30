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

    # 过期后同步重新请求（显式 allow_stale=False）
    now[0] = 110.0
    collector.collect_device(devices[1], allow_stale=False)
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


def test_windows_probe_script_uses_double_math_and_valid_ps() -> None:
    import base64
    import re
    import shutil

    from lan_hub.telemetry import _SSH_WINDOWS_PROBE_CMD

    assert len(_SSH_WINDOWS_PROBE_CMD) < 7500
    assert _SSH_WINDOWS_PROBE_CMD.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")
    b64_part = _SSH_WINDOWS_PROBE_CMD.split("-EncodedCommand ", 1)[1].strip()
    decoded = base64.b64decode(b64_part).decode("utf-16le")

    assert "[math]::Max(0," not in decoded
    assert "[math]::Min(100," not in decoded
    assert "[math]::Max(0.0,[double](" in decoded
    assert "[math]::Min(100.0,[double](" in decoded

    sleep_match = re.search(r"Start-Sleep -Milliseconds (\d+)", decoded)
    assert sleep_match is not None
    sleep_ms = int(sleep_match.group(1))
    assert 400 <= sleep_ms <= 500
    assert f"{sleep_ms / 1000:.2f}*[double]$nc" in decoded

    # 在 Windows 本机真实执行探针命令，验证零语法错误且返回合法 JSON
    ps_exe = shutil.which("powershell")
    if ps_exe is not None:
        args = _SSH_WINDOWS_PROBE_CMD.split()
        args[0] = ps_exe
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20.0,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        payload = json.loads(completed.stdout.strip())
        assert isinstance(payload, dict)
        assert isinstance(payload.get("mem_used_mb"), (int, float))
        assert payload["mem_used_mb"] > 0
        procs = payload.get("processes")
        assert isinstance(procs, list) and len(procs) >= 1
        assert len(procs) <= 15
        # 确认不会把所有 mem_used_mb/rss_mb/mem_pct/cpu_pct 粗暴截断成整数
        assert any(
            isinstance(p.get("rss_mb"), float) or isinstance(p.get("mem_pct"), float)
            for p in procs
        )


def test_linux_probe_script_filters_self_pid_and_valid_syntax() -> None:
    from lan_hub.telemetry import _LINUX_PROBE_SCRIPT

    compile(_LINUX_PROBE_SCRIPT, "<linux_probe>", "exec")
    assert "os.getpid()" in _LINUX_PROBE_SCRIPT
    assert "top_cpu=" in _LINUX_PROBE_SCRIPT
    assert "top_mem=" in _LINUX_PROBE_SCRIPT
    assert "[:15]" in _LINUX_PROBE_SCRIPT


def test_normalize_processes_list_preserves_high_cpu_low_rss() -> None:
    from lan_hub.telemetry import _normalize_processes_list

    raw_procs = [
        {
            "pid": 100 + i,
            "name": f"mem-{i}",
            "state": "S",
            "rss_mb": float(100 + i * 10),
            "threads": 2,
            "cpu_pct": 0.0,
            "mem_pct": 1.0,
        }
        for i in range(19)
    ]
    raw_procs.append(
        {
            "pid": 9999,
            "name": "cpu-burner",
            "state": "R",
            "rss_mb": 1.0,
            "threads": 1,
            "cpu_pct": 95.0,
            "mem_pct": 0.0,
        }
    )
    normalized = _normalize_processes_list({"processes": raw_procs}, limit=15)
    assert len(normalized) == 15
    assert any(p["pid"] == 9999 for p in normalized)
    # 仍按 (-rss_mb, pid) 排序以兼容既有断言
    rss_values = [p["rss_mb"] for p in normalized]
    assert rss_values == sorted(rss_values, reverse=True)


def test_telemetry_collector_swr_singleflight_and_post_collect_timestamp() -> None:
    import threading
    import time

    now = [100.0]
    call_count = [0]
    call_lock = threading.Lock()
    second_started = threading.Event()
    allow_second_finish = threading.Event()

    def fake_http(url: str, timeout: float) -> tuple[int, str]:
        with call_lock:
            call_count[0] += 1
            idx = call_count[0]
        if idx == 1:
            # 模拟慢请求耗时 2.5s：缓存时间戳应在完成后记录为 102.5
            now[0] = 102.5
            return 200, json.dumps({"cpu_pct": 11.0, "processes": []})
        second_started.set()
        allow_second_finish.wait(timeout=2.0)
        return 200, json.dumps({"cpu_pct": 77.0, "processes": []})

    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": now[0], "degraded": False},
        process_collector=lambda limit: [],
        http_transport=fake_http,
        cache_ttl_sec=5.0,
        timeout_sec=3.0,
        clock=lambda: now[0],
    )
    dev = _make_device(
        "gpu220",
        telemetry_mode="http_json",
        telemetry_url="http://192.168.220.22:18025/api/status",
    )

    # 1. 冷启动同步等待
    first = collector.collect_device(dev)
    assert first["metrics"]["cpu_pct"] == 11.0
    assert call_count[0] == 1

    # 2. 完成时刻为 102.5，故在 106.0（距完成 3.5s < 5.0s，但距开始 6.0s > 5.0s）仍应命中缓存
    now[0] = 106.0
    cached = collector.collect_device(dev)
    assert cached["metrics"]["cpu_pct"] == 11.0
    assert call_count[0] == 1

    # 3. 超过完成时刻 TTL（108.0 - 102.5 = 5.5s）：并发 5 次应全部立即返回旧值，仅触发 1 次后台刷新
    now[0] = 108.0
    t0 = time.monotonic()
    stale_results = [collector.collect_device(dev) for _ in range(5)]
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5
    assert all(r["metrics"]["cpu_pct"] == 11.0 for r in stale_results)
    assert second_started.wait(timeout=2.0)
    assert call_count[0] == 2

    # 4. 放行后台刷新后等待落缓存，再次读取得到新值
    allow_second_finish.set()
    deadline = time.monotonic() + 2.0
    latest_cpu = 11.0
    while time.monotonic() < deadline:
        latest_cpu = collector.collect_device(dev)["metrics"]["cpu_pct"]
        if latest_cpu == 77.0:
            break
        time.sleep(0.01)
    assert latest_cpu == 77.0
    assert call_count[0] == 2
