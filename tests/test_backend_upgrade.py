"""lan-hub 后端升级 TDD 测试：配置扩展、设备元数据、WOL 多帧、受控关机、扩展遥测与新 API。"""

from __future__ import annotations

from collections import namedtuple
from collections.abc import Iterator
import http.client
import json
import logging
from pathlib import Path
import socket
import subprocess
from typing import Any

import pytest

from lan_hub.actions import (
    ActionError,
    UpSnapClient,
    send_wol_udp,
    shutdown_device,
)
from lan_hub.config import (
    ConfigError,
    DEFAULT_SUBNET_CIDR,
    DEFAULT_UPSNAP_PUBLIC_URL,
    DEFAULT_WOL_REPEAT,
    HubConfig,
)
from lan_hub.devices import DeviceRecord, load_devices, parse_devices_yaml
from lan_hub.metrics import HostProcessCollector, collect_host_metrics, collect_top_processes
from lan_hub.server import LanHubService
from lan_hub.telemetry import TelemetryCollector

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


# ---------------------------------------------------------------------------
# 1. config.py 扩展配置
# ---------------------------------------------------------------------------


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


def test_config_new_defaults_and_env_override() -> None:
    cfg = HubConfig()
    assert cfg.upsnap_public_url == DEFAULT_UPSNAP_PUBLIC_URL == "http://192.168.220.1:8090"
    assert cfg.subnet_cidr == DEFAULT_SUBNET_CIDR == "192.168.220.0/24"
    assert cfg.wol_repeat == DEFAULT_WOL_REPEAT == 3

    custom = HubConfig.from_env(
        _valid_env(
            LAN_HUB_UPSNAP_PUBLIC_URL="http://100.64.0.1:8090/",
            LAN_HUB_SUBNET_CIDR="192.168.10.0/24",
            LAN_HUB_WOL_REPEAT="5",
        )
    )
    custom.validate()
    assert custom.upsnap_public_url == "http://100.64.0.1:8090"
    assert custom.subnet_cidr == "192.168.10.0/24"
    assert custom.wol_repeat == 5


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("LAN_HUB_UPSNAP_PUBLIC_URL", "ftp://192.168.220.1:8090"),
        ("LAN_HUB_UPSNAP_PUBLIC_URL", "http://8.8.8.8:8090"),
        ("LAN_HUB_UPSNAP_PUBLIC_URL", "not-a-url"),
        ("LAN_HUB_SUBNET_CIDR", "not-a-cidr"),
        ("LAN_HUB_WOL_REPEAT", "0"),
        ("LAN_HUB_WOL_REPEAT", "6"),
    ],
)
def test_config_rejects_invalid_new_fields(key: str, value: str) -> None:
    cfg = HubConfig.from_env(_valid_env(**{key: value}))
    with pytest.raises(ConfigError):
        cfg.validate()


# ---------------------------------------------------------------------------
# 2. devices.py 元数据扩展与 deploy/devices.example.yaml
# ---------------------------------------------------------------------------


def test_devices_metadata_fields_parse_merge_and_fallback(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "servers": {
                    "gpu220": {
                        "name": "GPU 220",
                        "role": "gpu",
                        "ip": "192.168.220.22",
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
    name: Desktop DC
    role: workstation
    ip: 192.168.220.10
    mac: aa:bb:cc:dd:ee:01
    os_name: Windows 11 Pro
    hardware: "i7-13700K / 64GB"
    gpu_model: "RTX 4090"
    shutdown_mode: ssh_windows
    ssh_target: "lanhub@100.64.0.10"
    capabilities: [wol, shutdown, monitor]
  - device_id: gpu220
    os_name: Ubuntu 24.04
    hardware: "EPYC / 256GB"
    gpu_model: "2x RTX 4090"
    shutdown_mode: invalid_mode
    capabilities: [monitor]
""",
        encoding="utf-8",
    )
    res = load_devices(inv, dev_yaml, tmp_path / "missing.leases")
    by_id = {d["device_id"]: d for d in res["devices"]}

    dc = by_id["desktop-dc"]
    assert dc["os_name"] == "Windows 11 Pro"
    assert dc["hardware"] == "i7-13700K / 64GB"
    assert dc["gpu_model"] == "RTX 4090"
    assert dc["shutdown_mode"] == "ssh_windows"

    gpu = by_id["gpu220"]
    assert gpu["os_name"] == "Ubuntu 24.04"
    assert gpu["hardware"] == "EPYC / 256GB"
    assert gpu["gpu_model"] == "2x RTX 4090"
    assert gpu["shutdown_mode"] == "none"


def test_example_devices_yaml_matches_four_standard_assets() -> None:
    example_path = Path(__file__).resolve().parents[1] / "deploy" / "devices.example.yaml"
    entries = parse_devices_yaml(example_path.read_text(encoding="utf-8"))
    by_id = {e["device_id"]: e for e in entries}
    assert set(by_id.keys()) == {"dc-pi", "desktop-dc", "desktop-jwd", "gpu220"}

    for dev_id in ("desktop-dc", "desktop-jwd"):
        assert "wol" in by_id[dev_id]["capabilities"]
        assert "shutdown" in by_id[dev_id]["capabilities"]
    for dev_id in ("dc-pi", "gpu220"):
        assert "wol" not in by_id[dev_id]["capabilities"]
        assert "shutdown" not in by_id[dev_id]["capabilities"]


# ---------------------------------------------------------------------------
# 3. actions.py 多帧 WOL 与受控远程关机
# ---------------------------------------------------------------------------


def test_send_wol_udp_repeat_frames_and_bounds() -> None:
    sent: list[tuple[bytes, tuple[str, int]]] = []

    class FakeSocket:
        def __init__(self) -> None:
            self.closed = False

        def setsockopt(self, level: int, optname: int, value: int) -> None:
            return

        def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
            sent.append((data, addr))
            return len(data)

        def close(self) -> None:
            self.closed = True

    sock = FakeSocket()
    res = send_wol_udp(
        "aa:bb:cc:dd:ee:01",
        "192.168.220.255",
        port=9,
        repeat=3,
        socket_factory=lambda: sock,
    )
    assert res["ok"] is True
    assert res["frames_sent"] == 3
    assert res["packet_bytes"] == 102
    assert len(sent) == 3
    assert sock.closed is True

    with pytest.raises(ActionError):
        send_wol_udp("aa:bb:cc:dd:ee:01", "192.168.220.255", repeat=0, socket_factory=FakeSocket)
    with pytest.raises(ActionError):
        send_wol_udp("aa:bb:cc:dd:ee:01", "192.168.220.255", repeat=6, socket_factory=FakeSocket)


def test_upsnap_client_passes_repeat_when_supported_and_compat_with_3arg_sender() -> None:
    received: list[tuple[str, str, int, int]] = []

    def sender_with_repeat(mac: str, bcast: str, port: int, *, repeat: int = 1) -> dict[str, Any]:
        received.append((mac, bcast, port, repeat))
        return {"ok": True, "packet_bytes": 102, "frames_sent": repeat}

    client = UpSnapClient("http://127.0.0.1:8090", wol_sender=sender_with_repeat)
    dev = DeviceRecord(
        device_id="desktop-jwd",
        name="Desktop JWD",
        role="workstation",
        ip="192.168.220.11",
        mac="aa:bb:cc:dd:ee:02",
        tailnet_ip="100.64.0.11",
        source="devices.yaml",
        lease_state="active",
        capabilities=("wol",),
    )
    res = client.wake_device(dev, broadcast_ip="192.168.220.255", repeat=4)
    assert res["frames_sent"] == 4
    assert received == [("aa:bb:cc:dd:ee:02", "192.168.220.255", 9, 4)]

    # 兼容旧 3 参 wol_sender
    legacy_client = UpSnapClient(
        "http://127.0.0.1:8090",
        wol_sender=lambda mac, bcast, port: {"ok": True, "packet_bytes": 102},
    )
    legacy_res = legacy_client.wake_device(dev, broadcast_ip="192.168.220.255", repeat=3)
    assert legacy_res["ok"] is True
    assert legacy_res["frames_sent"] == 1


def test_shutdown_device_modes_and_guards() -> None:
    cmds: list[tuple[list[str], float]] = []
    http_calls: list[tuple[str, str, float]] = []

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        cmds.append((cmd, timeout))
        return 0, "", ""

    def fake_http(method: str, url: str, timeout: float) -> tuple[int, str]:
        http_calls.append((method, url, timeout))
        return 200, '{"ok":true}'

    dev_win = DeviceRecord(
        device_id="desktop-dc",
        name="Desktop DC",
        role="workstation",
        ip="192.168.220.10",
        mac="aa:bb:cc:dd:ee:01",
        tailnet_ip="100.64.0.10",
        source="devices.yaml",
        lease_state="active",
        capabilities=("wol", "shutdown"),
        ssh_target="lanhub@100.64.0.10",
        shutdown_mode="ssh_windows",
    )
    res_win = shutdown_device(dev_win, ssh_runner=fake_ssh)
    assert res_win["ok"] is True
    assert res_win["method"] == "ssh_windows"
    assert cmds[0][0] == [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=3",
        "lanhub@100.64.0.10",
        "shutdown.exe -s -t 5",
    ]
    assert "/" not in cmds[0][0][-1]

    dev_linux = DeviceRecord(
        device_id="node-linux",
        name="Node Linux",
        role="server",
        ip="192.168.220.50",
        mac=None,
        tailnet_ip="100.64.0.50",
        source="devices.yaml",
        lease_state="active",
        capabilities=("shutdown",),
        ssh_target="ops@100.64.0.50",
        shutdown_mode="ssh_linux",
    )
    res_linux = shutdown_device(dev_linux, ssh_runner=fake_ssh)
    assert res_linux["ok"] is True
    assert res_linux["method"] == "ssh_linux"
    assert cmds[1][0][-1] == "sudo -n systemctl poweroff"

    dev_upsnap = DeviceRecord(
        device_id="desktop-jwd",
        name="Desktop JWD",
        role="workstation",
        ip="192.168.220.11",
        mac="aa:bb:cc:dd:ee:02",
        tailnet_ip="100.64.0.11",
        source="devices.yaml",
        lease_state="active",
        capabilities=("wol", "shutdown"),
        upsnap_id="jwd/id 1",
        shutdown_mode="upsnap",
    )
    client = UpSnapClient("http://127.0.0.1:8090", transport=fake_http)
    res_upsnap = client.shutdown_device(dev_upsnap)
    assert res_upsnap["ok"] is True
    assert res_upsnap["method"] == "upsnap"
    assert http_calls == [("POST", "http://127.0.0.1:8090/api/upsnap/shutdown/jwd%2Fid%201", 3.0)]

    # 拒绝无 shutdown 能力或 shutdown_mode == none
    dev_no_cap = DeviceRecord(
        device_id="dc-pi",
        name="Pi",
        role="router",
        ip="192.168.220.1",
        mac=None,
        tailnet_ip="100.64.0.1",
        source="devices.yaml",
        lease_state="unknown",
        capabilities=("monitor",),
        shutdown_mode="ssh_linux",
        ssh_target="pi@127.0.0.1",
    )
    with pytest.raises(ActionError):
        shutdown_device(dev_no_cap, ssh_runner=fake_ssh)

    dev_mode_none = DeviceRecord(
        device_id="gpu220",
        name="GPU 220",
        role="gpu",
        ip="192.168.220.22",
        mac=None,
        tailnet_ip="100.64.0.22",
        source="devices.yaml",
        lease_state="unknown",
        capabilities=("shutdown",),
        shutdown_mode="none",
    )
    with pytest.raises(ActionError):
        shutdown_device(dev_mode_none, ssh_runner=fake_ssh)

    # 非法 ssh_target 或超时
    dev_bad_target = DeviceRecord(
        device_id="bad",
        name="Bad",
        role="workstation",
        ip="192.168.220.99",
        mac=None,
        tailnet_ip=None,
        source="devices.yaml",
        lease_state="unknown",
        capabilities=("shutdown",),
        shutdown_mode="ssh_windows",
        ssh_target="user@host;whoami",
    )
    with pytest.raises(ActionError):
        shutdown_device(dev_bad_target, ssh_runner=fake_ssh)

    def timeout_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    with pytest.raises(ActionError, match="超时"):
        shutdown_device(dev_win, ssh_runner=timeout_ssh)


# ---------------------------------------------------------------------------
# 4. metrics.py cpu_cores、temp_c 与进程 mem_pct / cpu_pct
# ---------------------------------------------------------------------------


def test_collect_host_metrics_cpu_cores_and_temp_c(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "loadavg").write_text("0.50 0.40 0.30 1/100 10\n", encoding="utf-8")
    (proc / "uptime").write_text("120.0 240.0\n", encoding="utf-8")
    (proc / "meminfo").write_text(
        "MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\n", encoding="utf-8"
    )
    (proc / "cpuinfo").write_text(
        "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n",
        encoding="utf-8",
    )
    thermal = tmp_path / "temp"
    thermal.write_text("51234\n", encoding="utf-8")

    sample = collect_host_metrics(
        proc_root=proc,
        disk_path=tmp_path,
        thermal_path=thermal,
        disk_usage_fn=lambda _p: _DiskUsage(total=100, used=20, free=80),
        clock=lambda: 100.0,
    )
    assert sample["cpu_cores"] == 4
    assert sample["temp_c"] == 51.2

    missing_thermal = collect_host_metrics(
        proc_root=proc,
        disk_path=tmp_path,
        thermal_path=tmp_path / "no-such-temp",
        disk_usage_fn=lambda _p: _DiskUsage(total=100, used=20, free=80),
        clock=lambda: 100.0,
    )
    assert missing_thermal["temp_c"] is None


def test_collect_top_processes_with_usage_and_delta_cpu(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").write_text(
        "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n", encoding="utf-8"
    )
    (proc / "stat").write_text("cpu  100 0 0 300 0 0 0 0\n", encoding="utf-8")

    p1 = proc / "100"
    p1.mkdir()
    (p1 / "status").write_text(
        "Name:\tpython3\nState:\tR (running)\nVmRSS:\t  262144 kB\nThreads:\t4\n",
        encoding="utf-8",
    )
    # 13 个状态字段后第 14/15 为 utime/stime
    (p1 / "stat").write_text(
        "100 (python3) R 1 1 1 0 -1 0 0 0 0 0 20 5 0 0 20 0 4 0 0 0 0\n",
        encoding="utf-8",
    )

    items = collect_top_processes(proc_root=proc, limit=5, include_usage=True)
    assert len(items) == 1
    assert items[0]["mem_pct"] == 25.0
    assert items[0]["cpu_pct"] == 0.0

    collector = HostProcessCollector(proc_root=proc)
    first = collector(5)
    assert first[0]["mem_pct"] == 25.0
    assert first[0]["cpu_pct"] == 0.0

    # 推进总 ticks 400 -> 500 (+100)，进程 ticks 25 -> 55 (+30) => 30.0%
    (proc / "stat").write_text("cpu  160 0 0 340 0 0 0 0\n", encoding="utf-8")
    (p1 / "stat").write_text(
        "100 (python3) R 1 1 1 0 -1 0 0 0 0 0 45 10 0 0 20 0 4 0 0 0 0\n",
        encoding="utf-8",
    )
    second = collector(5)
    assert second[0]["cpu_pct"] == 30.0


# ---------------------------------------------------------------------------
# 5. telemetry.py GPU 归一化、RingBuffer history、设备元数据与 ssh_setup_hint
# ---------------------------------------------------------------------------


def test_telemetry_gpu_normalization_history_and_hints() -> None:
    tick = [100.0]
    collector = TelemetryCollector(
        host_metrics_collector=lambda: {
            "timestamp": tick[0],
            "degraded": False,
            "cpu_pct": 12.0,
            "cpu_cores": 4,
            "temp_c": 46.5,
            "mem_used_pct": 30.0,
        },
        process_collector=lambda limit: [
            {
                "pid": 1,
                "name": "systemd",
                "state": "S",
                "rss_mb": 16.0,
                "threads": 1,
                "cpu_pct": 0.4,
                "mem_pct": 0.8,
            }
        ][:limit],
        http_transport=lambda url, timeout: (
            200,
            json.dumps(
                {
                    "cpu_pct": 35.0,
                    "cpu_cores": 32,
                    "cpu_detail": "EPYC 7543",
                    "temp_c": 61.0,
                    "mem_used_pct": 52.0,
                    "gpu_util_pct": 88.0,
                    "vram_used_mb": 12288.0,
                    "vram_total_mb": 24576.0,
                    "gpu_temp_c": 71.0,
                    "gpu_power_w": 310.5,
                    "gpu_power_max_w": 450.0,
                    "processes": [
                        {
                            "pid": 77,
                            "name": "vllm",
                            "state": "R",
                            "rss_mb": 4096.0,
                            "threads": 16,
                            "cpu_pct": 120.5,
                            "mem_pct": 20.0,
                        }
                    ],
                }
            ),
        ),
        ssh_runner=lambda cmd, timeout: (255, "", "Permission denied (publickey)"),
        cache_ttl_sec=0.0,
        history_capacity=2,
        clock=lambda: tick[0],
    )

    gpu_dev = DeviceRecord(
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
        telemetry_url="http://192.168.220.22:18025/api/status",
        os_name="Ubuntu 24.04",
        hardware="EPYC / 256GB",
        gpu_model="RTX 4090",
        shutdown_mode="none",
    )
    ssh_dev = DeviceRecord(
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
        ssh_target="lanhub@100.64.0.10",
        os_name="Windows 11",
        hardware="i7 / 64GB",
        gpu_model="RTX 4080",
        shutdown_mode="ssh_windows",
    )

    snap1 = collector.collect_device(gpu_dev)
    assert snap1["mac"] == "aa:bb:cc:dd:ee:22"
    assert snap1["os_name"] == "Ubuntu 24.04"
    assert snap1["hardware"] == "EPYC / 256GB"
    assert snap1["gpu_model"] == "RTX 4090"
    assert snap1["capabilities"] == ["monitor"]
    assert snap1["shutdown_mode"] == "none"
    assert snap1["metrics"]["cpu_cores"] == 32
    assert snap1["metrics"]["cpu_detail"] == "EPYC 7543"
    assert snap1["metrics"]["temp_c"] == 61.0
    assert snap1["metrics"]["gpu"] == {
        "model": "RTX 4090",
        "util_pct": 88.0,
        "vram_used_mb": 12288.0,
        "vram_total_mb": 24576.0,
        "vram_pct": 50.0,
        "temp_c": 71.0,
        "power_w": 310.5,
        "power_max_w": 450.0,
    }
    assert snap1["processes"][0]["cpu_pct"] == 120.5
    assert snap1["processes"][0]["mem_pct"] == 20.0

    tick[0] = 110.0
    collector.collect_device(gpu_dev)
    tick[0] = 120.0
    detail = collector.collect_by_id("gpu220", [gpu_dev, ssh_dev])
    assert detail is not None
    assert len(detail["history"]) == 2
    assert [pt["ts"] for pt in detail["history"]] == [110.0, 120.0]
    assert detail["history"][0]["gpu_util_pct"] == 88.0
    assert detail["history"][0]["gpu_vram_pct"] == 50.0

    ssh_detail = collector.collect_by_id("desktop-dc", [gpu_dev, ssh_dev])
    assert ssh_detail is not None
    assert ssh_detail["status"] == "unreachable"
    assert ssh_detail["ssh_setup_hint"] is not None
    assert "lanhub@100.64.0.10" in ssh_detail["ssh_setup_hint"]


# ---------------------------------------------------------------------------
# 6. server.py 新端点：/api/v1/ui-config、/api/v1/devices/<id>/shutdown、wake repeat
# ---------------------------------------------------------------------------


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if not (10000 <= port <= 19999):
            return port


def _request(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    headers: dict[str, str] = {}
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@pytest.fixture()
def v2_service(tmp_path: Path) -> Iterator[tuple[int, _ListHandler, list[str]]]:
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
    telemetry_mode: local
    capabilities: [monitor]
  - device_id: desktop-dc
    name: Desktop DC
    role: workstation
    ip: 192.168.220.10
    mac: aa:bb:cc:dd:ee:01
    ssh_target: "lanhub@100.64.0.10"
    shutdown_mode: ssh_windows
    capabilities: [wol, shutdown, monitor]
  - device_id: desktop-jwd
    name: Desktop JWD
    role: workstation
    ip: 192.168.220.11
    mac: aa:bb:cc:dd:ee:02
    ssh_target: "lanhub@100.64.0.11"
    shutdown_mode: ssh_windows
    capabilities: [wol, shutdown]
  - device_id: gpu220
    name: GPU 220
    role: gpu
    ip: 192.168.220.22
    shutdown_mode: none
    capabilities: [monitor]
""",
        encoding="utf-8",
    )
    events: list[str] = []

    def fake_wol(mac: str, bcast: str, port: int, *, repeat: int = 1) -> dict[str, Any]:
        events.append(f"WOL {mac} repeat={repeat}")
        return {"ok": True, "packet_bytes": 102, "frames_sent": repeat}

    class FakeControlClient(UpSnapClient):
        def shutdown_device(self, device: DeviceRecord, *, ssh_runner: Any = None) -> dict[str, Any]:
            if device.device_id == "desktop-jwd":
                raise ActionError("模拟 SSH 失败")
            return super().shutdown_device(
                device,
                ssh_runner=lambda cmd, timeout: events.append(f"SHUT {device.device_id}") or (0, "", ""),
            )

    cfg = HubConfig(
        host="127.0.0.1",
        port=_pick_free_port(),
        inventory_path=inv,
        devices_path=dev_yaml,
        dnsmasq_leases_path=tmp_path / "missing.leases",
        upsnap_public_url="http://192.168.220.1:8090",
        subnet_cidr="192.168.220.0/24",
        wol_broadcast_ip="192.168.220.255",
        wol_repeat=4,
    )
    handler = _ListHandler()
    logger = logging.getLogger(f"lan_hub.v2.{id(tmp_path)}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)

    service = LanHubService(
        cfg,
        upsnap_client=FakeControlClient("http://127.0.0.1:8090", wol_sender=fake_wol),
        logger=logger,
        start_sampler=False,
    )
    service.start()
    try:
        yield service.server_address[1], handler, events
    finally:
        service.stop()
        logger.removeHandler(handler)


def test_ui_config_shutdown_and_wake_repeat(
    v2_service: tuple[int, _ListHandler, list[str]],
) -> None:
    port, log_handler, events = v2_service

    # GET /api/v1/ui-config
    st, body = _request(port, "GET", "/api/v1/ui-config")
    assert st == 200
    ui_cfg = json.loads(body)
    assert ui_cfg == {
        "version": "0.1.0",
        "subnet_cidr": "192.168.220.0/24",
        "upsnap_public_url": "http://192.168.220.1:8090",
        "wol_broadcast_ip": "192.168.220.255",
        "wol_repeat": 4,
        "auth_mode": "none",
        "metrics_interval_sec": 10,
        "cloud_panel_url": "",
        "cloud_bridge_enabled": False,
    }

    # POST wake 传递 repeat
    wst, wbody = _request(port, "POST", "/api/v1/devices/desktop-dc/wake")
    assert wst == 200
    assert json.loads(wbody)["frames_sent"] == 4
    assert "WOL aa:bb:cc:dd:ee:01 repeat=4" in events

    # POST shutdown: 缺少 confirm -> 400
    assert _request(port, "POST", "/api/v1/devices/desktop-dc/shutdown", body={})[0] == 400
    assert (
        _request(port, "POST", "/api/v1/devices/desktop-dc/shutdown", body={"confirm": False})[0]
        == 400
    )

    # 404 未找到设备
    assert (
        _request(port, "POST", "/api/v1/devices/ghost/shutdown", body={"confirm": True})[0] == 404
    )

    # 403 未启用 shutdown 或 mode == none
    assert (
        _request(port, "POST", "/api/v1/devices/dc-pi/shutdown", body={"confirm": True})[0] == 403
    )
    assert (
        _request(port, "POST", "/api/v1/devices/gpu220/shutdown", body={"confirm": True})[0] == 403
    )

    # 200 关机成功 + 审计日志
    ok_st, ok_body = _request(
        port, "POST", "/api/v1/devices/desktop-dc/shutdown", body={"confirm": True}
    )
    assert ok_st == 200
    assert json.loads(ok_body)["method"] == "ssh_windows"
    assert "SHUT desktop-dc" in events
    assert any("shutdown_succeeded" in m for m in log_handler.messages)

    # 502 关机失败 + 审计日志
    fail_st, fail_body = _request(
        port, "POST", "/api/v1/devices/desktop-jwd/shutdown", body={"confirm": True}
    )
    assert fail_st == 502
    assert json.loads(fail_body)["ok"] is False
    assert any("shutdown_failed" in m for m in log_handler.messages)
