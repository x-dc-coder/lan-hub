"""跨平台遥测、真实 gpu220 Schema、SSH 密钥隔离与并发采集 TDD 测试。"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import socket
import threading
import time
from typing import Any

import pytest

from lan_hub.config import HubConfig
from lan_hub.devices import DeviceRecord, load_devices, parse_devices_yaml
from lan_hub.server import LanHubService
from lan_hub.telemetry import TelemetryCollector, validate_ssh_identity


def _make_device(
    device_id: str,
    *,
    telemetry_mode: str = "none",
    telemetry_url: str | None = None,
    ssh_target: str | None = None,
    ssh_os: str = "linux",
    ssh_identity: str | None = None,
    gpu_model: str | None = None,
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
        capabilities=("monitor",),
        telemetry_mode=telemetry_mode,
        telemetry_url=telemetry_url,
        ssh_target=ssh_target,
        gpu_model=gpu_model,
        ssh_os=ssh_os,
        ssh_identity=ssh_identity,
    )


# ---------------------------------------------------------------------------
# 1. devices.py: ssh_os 与 ssh_identity 解析、合并、回落与序列化
# ---------------------------------------------------------------------------


def test_devices_ssh_os_and_identity_parse_merge_and_fallback(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_id": "win-ws",
                        "name": "Win WS",
                        "role": "workstation",
                        "ip": "192.168.220.10",
                        "ssh_os": "windows",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: win-ws
    telemetry_mode: ssh_readonly
    ssh_target: "lanhub@100.64.0.10"
    ssh_identity: "/etc/lan-hub/keys/ro_ed25519"
  - device_id: linux-node
    name: Linux Node
    role: server
    telemetry_mode: ssh_readonly
    ssh_target: "ops@100.64.0.30"
    ssh_os: linux
    ssh_identity: "/etc/lan-hub/keys/linux_ro"
  - device_id: invalid-os-node
    name: Invalid OS
    ssh_os: macos_unknown
""",
        encoding="utf-8",
    )
    res = load_devices(inv, dev_yaml, tmp_path / "missing.leases")
    by_id = {d["device_id"]: d for d in res["devices"]}

    # 未在 devices.yaml 中覆写 ssh_os 时保留 inventory 中的 windows
    assert by_id["win-ws"]["ssh_os"] == "windows"
    assert by_id["win-ws"]["ssh_identity"] == "/etc/lan-hub/keys/ro_ed25519"
    assert by_id["linux-node"]["ssh_os"] == "linux"
    assert by_id["linux-node"]["ssh_identity"] == "/etc/lan-hub/keys/linux_ro"
    # 非法 ssh_os 回落为 linux
    assert by_id["invalid-os-node"]["ssh_os"] == "linux"
    assert by_id["invalid-os-node"]["ssh_identity"] is None


def test_devices_example_yaml_has_valid_ssh_os() -> None:
    example_path = Path(__file__).resolve().parents[1] / "deploy" / "devices.example.yaml"
    entries = parse_devices_yaml(example_path.read_text(encoding="utf-8"))
    by_id = {e["device_id"]: e for e in entries}
    assert by_id["desktop-dc"]["ssh_os"] == "windows"


# ---------------------------------------------------------------------------
# 2. telemetry.py: gpu220:18025/api/status 真实 Schema 与远端 history 灌入
# ---------------------------------------------------------------------------


def test_gpu220_real_http_json_schema_and_history_seeding() -> None:
    real_payload = {
        "gpu": {
            "available": True,
            "name": "NVIDIA GeForce RTX 3090",
            "mem_used_mib": 36,
            "mem_total_mib": 24576,
            "mem_pct": 0.1,
            "util_gpu_pct": 0,
            "temp_c": 47,
            "power_w": 19.4,
            "power_limit_w": 350.0,
        },
        "host": {
            "mem_total_gib": 125.5,
            "mem_used_gib": 2.4,
            "mem_avail_gib": 123.1,
            "mem_pct": 1.9,
            "load_1m": 0.06,
            "load_5m": 0.04,
            "load_15m": 0.0,
            "cpu_cores": 20,
        },
        "history": [
            {"t": "16:58:01", "vram": 24, "util": 5, "pwr": 25.0},
            {"t": "16:58:11", "vram": 36, "util": 12, "pwr": 20.0},
        ],
    }

    now = [1_700_000_000.0]
    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": now[0], "degraded": False},
        process_collector=lambda limit: [],
        http_transport=lambda url, timeout: (200, json.dumps(real_payload)),
        cache_ttl_sec=0.0,
        history_capacity=60,
        clock=lambda: now[0],
    )
    gpu_dev = _make_device(
        "gpu220",
        telemetry_mode="http_json",
        telemetry_url="http://192.168.220.22:18025/api/status",
    )

    detail = collector.collect_by_id("gpu220", [gpu_dev])
    assert detail is not None
    assert detail["status"] == "ok"

    metrics = detail["metrics"]
    assert metrics["cpu_cores"] == 20
    assert metrics["load_1m"] == 0.06
    assert metrics["load_5m"] == 0.04
    assert metrics["load_15m"] == 0.0
    assert metrics["mem_total_mb"] == round(125.5 * 1024, 1)
    assert metrics["mem_used_mb"] == round(2.4 * 1024, 1)
    assert metrics["mem_available_mb"] == round(123.1 * 1024, 1)
    assert metrics["mem_used_pct"] == 1.9

    gpu = metrics["gpu"]
    assert gpu["model"] == "NVIDIA GeForce RTX 3090"
    assert gpu["util_pct"] == 0.0
    assert gpu["vram_used_mb"] == 36.0
    assert gpu["vram_total_mb"] == 24576.0
    assert gpu["vram_pct"] == 0.1
    assert gpu["temp_c"] == 47.0
    assert gpu["power_w"] == 19.4
    assert gpu["power_max_w"] == 350.0

    # 首屏 RingBuffer 少于 2 个点时，自动灌入远端 history（字段齐备且 ts 为数值时间戳）
    hist = detail["history"]
    assert len(hist) >= 2
    assert isinstance(hist[0]["ts"], (int, float))
    assert hist[0]["gpu_util_pct"] == 5.0
    assert hist[0]["gpu_vram_pct"] == 0.1
    assert hist[1]["gpu_util_pct"] == 12.0
    assert hist[0]["ts"] <= hist[1]["ts"]
    assert "gpu_temp_c" in hist[0]

    # 再次采集时 RingBuffer 已有 >=2 个点，不应重复灌入整段远端 history
    before_len = len(hist)
    now[0] += 10.0
    detail2 = collector.collect_by_id("gpu220", [gpu_dev])
    assert detail2 is not None
    assert len(detail2["history"]) == before_len + 1


def test_gpu220_remote_history_capped_at_60() -> None:
    many_points = [
        {"t": f"16:{i // 60:02d}:{i % 60:02d}", "vram": 100, "util": i % 100, "pwr": 50.0}
        for i in range(85)
    ]
    payload = {
        "gpu": {"available": True, "name": "RTX 3090", "mem_total_mib": 24576, "util_gpu_pct": 10},
        "host": {"cpu_cores": 8},
        "history": many_points,
    }
    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        http_transport=lambda url, timeout: (200, json.dumps(payload)),
        cache_ttl_sec=0.0,
        history_capacity=120,
        clock=lambda: 1_700_000_000.0,
    )
    gpu_dev = _make_device(
        "gpu220",
        telemetry_mode="http_json",
        telemetry_url="http://192.168.220.22:18025/api/status",
    )
    detail = collector.collect_by_id("gpu220", [gpu_dev])
    assert detail is not None
    # 最多灌入 60 点 + 当前实时点 = 61 点
    assert len(detail["history"]) == 61
    assert detail["history"][0]["gpu_util_pct"] == 25.0


# ---------------------------------------------------------------------------
# 3. ssh_identity 校验、Linux/Windows 双平台命令构造与 stdout JSON 容错
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_identity",
    [
        "",
        "   ",
        "-oProxyCommand=id",
        "-i/etc/passwd",
        "/tmp/key\nInjected",
        "/tmp/key\x00bad",
    ],
)
def test_validate_ssh_identity_rejects_injection(bad_identity: str) -> None:
    with pytest.raises(ValueError):
        validate_ssh_identity(bad_identity)


def test_ssh_readonly_windows_command_identity_and_dirty_stdout_json() -> None:
    captured_cmds: list[list[str]] = []
    noisy_stdout = (
        "#< CLIXML\n"
        "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"></Objs>\n"
        "Welcome to Windows OpenSSH\n"
        + json.dumps(
            {
                "cpu_pct": 24.5,
                "cpu_cores": 16,
                "cpu_detail": "16 核 · 3.4 GHz",
                "mem_total_mb": 65536.0,
                "mem_used_mb": 16384.0,
                "mem_available_mb": 49152.0,
                "mem_used_pct": 25.0,
                "uptime_sec": 7200.0,
                "gpu": {
                    "model": "NVIDIA GeForce RTX 4090",
                    "util_pct": 42.0,
                    "vram_used_mb": 8192.0,
                    "vram_total_mb": 24576.0,
                    "vram_pct": 33.3,
                    "temp_c": 61.0,
                    "power_w": 220.5,
                    "power_max_w": 450.0,
                },
                "processes": [
                    {
                        "pid": 4321,
                        "name": "python",
                        "state": "R",
                        "rss_mb": 2048.0,
                        "threads": 12,
                        "cpu_pct": 18.2,
                        "mem_pct": 3.1,
                    }
                ],
            }
        )
        + "\nTrailing diagnostic line\n"
    )

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        captured_cmds.append(cmd)
        return 0, noisy_stdout, ""

    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        ssh_runner=fake_ssh,
        cache_ttl_sec=0.0,
    )
    win_dev = _make_device(
        "desktop-dc",
        telemetry_mode="ssh_readonly",
        ssh_target="lanhub@100.64.0.10",
        ssh_os="windows",
        ssh_identity="/etc/lan-hub/keys/ro_win",
    )

    snap = collector.collect_device(win_dev)
    assert snap["status"] == "ok"
    assert snap["metrics"]["cpu_pct"] == 24.5
    assert snap["metrics"]["cpu_detail"] == "16 核 · 3.4 GHz"
    assert snap["metrics"]["gpu"]["model"] == "NVIDIA GeForce RTX 4090"
    assert snap["processes"][0]["name"] == "python"

    cmd = captured_cmds[0]
    assert "-i" in cmd
    idx_i = cmd.index("-i")
    assert cmd[idx_i + 1] == "/etc/lan-hub/keys/ro_win"
    assert "IdentitiesOnly=yes" in cmd
    remote_cmd = cmd[-1]
    assert remote_cmd.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")
    assert len(remote_cmd) < 7500
    b64_part = remote_cmd.split("-EncodedCommand ", 1)[1].strip()
    decoded_ps = base64.b64decode(b64_part).decode("utf-16le")
    assert "$ProgressPreference='SilentlyContinue'" in decoded_ps
    assert "[Console]::OutputEncoding=[Text.Encoding]::UTF8" in decoded_ps
    assert "Win32_Processor" in decoded_ps
    assert "Win32_OperatingSystem" in decoded_ps
    assert "Get-Process" in decoded_ps
    assert "nvidia-smi" in decoded_ps


def test_ssh_readonly_linux_command_and_invalid_identity_rejected() -> None:
    captured_cmds: list[list[str]] = []

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        captured_cmds.append(cmd)
        return (
            0,
            "MOTD banner\n"
            + json.dumps(
                {
                    "cpu_pct": 15.2,
                    "cpu_cores": 8,
                    "load_1m": 0.45,
                    "mem_total_mb": 16384.0,
                    "mem_used_mb": 4096.0,
                    "mem_used_pct": 25.0,
                    "disk_used_pct": 40.0,
                    "disk_free_gb": 100.0,
                    "temp_c": 52.0,
                    "gpu": None,
                    "processes": [],
                }
            ),
            "",
        )

    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        ssh_runner=fake_ssh,
        cache_ttl_sec=0.0,
    )
    linux_dev = _make_device(
        "linux-node",
        telemetry_mode="ssh_readonly",
        ssh_target="ops@100.64.0.30",
        ssh_os="linux",
        ssh_identity="/etc/lan-hub/keys/ro_linux",
    )
    snap = collector.collect_device(linux_dev)
    assert snap["status"] == "ok"
    assert snap["metrics"]["cpu_pct"] == 15.2
    assert snap["metrics"]["temp_c"] == 52.0

    cmd = captured_cmds[0]
    assert "-i" in cmd
    assert cmd[cmd.index("-i") + 1] == "/etc/lan-hub/keys/ro_linux"
    assert "IdentitiesOnly=yes" in cmd
    remote_cmd = cmd[-1]
    assert "python3 -c" in remote_cmd
    assert "/proc/stat" in remote_cmd
    assert "nvidia-smi" in remote_cmd

    # 非法 ssh_identity 在发起 ssh 前直接拒绝
    bad_dev = _make_device(
        "bad-key",
        telemetry_mode="ssh_readonly",
        ssh_target="ops@100.64.0.31",
        ssh_identity="-oProxyCommand=evil",
    )
    bad_snap = collector.collect_device(bad_dev)
    assert bad_snap["status"] == "unreachable"
    assert "ssh_identity" in bad_snap["error"]
    assert len(captured_cmds) == 1


# ---------------------------------------------------------------------------
# 4. TelemetryCollector.collect_all 并发提速与顺序一致性
# ---------------------------------------------------------------------------


def test_collect_all_runs_concurrently_and_preserves_order() -> None:
    barrier = threading.Barrier(3, timeout=2.0)

    def slow_http(url: str, timeout: float) -> tuple[int, str]:
        barrier.wait()
        delay = 0.08 if "n1" in url else (0.04 if "n2" in url else 0.0)
        time.sleep(delay)
        return 200, json.dumps({"cpu_pct": 10.0, "processes": []})

    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        http_transport=slow_http,
        cache_ttl_sec=0.0,
    )
    devices = [
        _make_device("local-pi", telemetry_mode="local"),
        _make_device("n1", telemetry_mode="http_json", telemetry_url="http://192.168.220.11:18025/n1"),
        _make_device("n2", telemetry_mode="http_json", telemetry_url="http://192.168.220.12:18025/n2"),
        _make_device("n3", telemetry_mode="http_json", telemetry_url="http://192.168.220.13:18025/n3"),
    ]
    start = time.monotonic()
    result = collector.collect_all(devices)
    elapsed = time.monotonic() - start
    # 若为串行会直接 Barrier 超时；并发下应全部通过且顺序严格一致
    assert [n["device_id"] for n in result] == ["local-pi", "n1", "n2", "n3"]
    assert all(n["status"] == "ok" for n in result)
    assert elapsed < 1.5


# ---------------------------------------------------------------------------
# 5. server.py 后台 _sampler_loop 异步调用 collect_all 且容错
# ---------------------------------------------------------------------------


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if not (10000 <= port <= 19999):
            return port


def test_sampler_loop_calls_collect_all_and_survives_errors(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text('{"devices":[]}', encoding="utf-8")
    dev_yaml = tmp_path / "devices.yaml"
    dev_yaml.write_text(
        """
devices:
  - device_id: dc-pi
    telemetry_mode: local
""",
        encoding="utf-8",
    )
    called = threading.Event()

    class FailingTelemetry(TelemetryCollector):
        def collect_all(self, devices: list[DeviceRecord]) -> list[dict[str, Any]]:
            called.set()
            raise RuntimeError("模拟遥测异常")

    cfg = HubConfig(
        host="127.0.0.1",
        port=_pick_free_port(),
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        metrics_interval_sec=1,
    )
    service = LanHubService(
        cfg,
        metrics_collector=lambda: {"timestamp": 1.0, "degraded": False, "cpu_pct": 5.0},
        telemetry_collector=FailingTelemetry(cache_ttl_sec=0.0),
        start_sampler=True,
    )
    service.start()
    try:
        assert called.wait(timeout=2.0)
        assert len(service.state.metrics_buffer) >= 1
    finally:
        service.stop()
