"""tailnet 模块单元测试：双层白名单脱敏、路径分类、按需 tailscale ping 与故障降级。"""

from __future__ import annotations

import json
import subprocess

import pytest

from lan_hub.devices import DeviceRecord
from lan_hub.tailnet import (
    TailnetClient,
    assert_no_sensitive_keys,
    classify_connection_path,
    diagnose_lan_tailnet,
    parse_tailscale_ping_output,
    ping_tailnet_peer,
    validate_ping_target,
)


def _sample_tailscale_json(version: str = "1.106.6-t123456") -> str:
    payload = {
        "Version": version,
        "BackendState": "Running",
        "Self": {
            "ID": "self-id",
            "HostName": "dc-pi",
            "DNSName": "dc-pi.tail.example.",
            "OS": "linux",
            "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
            "Online": True,
            "PublicKey": "nodekey:11111111111111111111",
            "NodeKey": "nodekey:22222222222222222222",
            "MachineKey": "mkey:33333333333333333333",
            "PrivateKey": "privkey:44444444444444444444",
        },
        "Peer": {
            "nodekey:deadbeef": {
                "HostName": "desktop-dc",
                "DNSName": "desktop-dc.tail.example.",
                "OS": "windows",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": True,
                "Active": True,
                "CurAddr": "192.168.220.10:41641",
                "PeerRelay": "",
                "Relay": "sha",
                "RxBytes": 1024,
                "TxBytes": 2048,
                "PublicKey": "nodekey:aaaaaaaaaaaaaaaaaaaa",
                "Key": "nodekey:bbbbbbbbbbbbbbbbbbbb",
                "ExtraNote": "leaked privkey:xyz",
            },
            "nodekey:cafebabe": {
                "HostName": "desktop-jwd",
                "DNSName": "desktop-jwd.tail.example.",
                "OS": "windows",
                "TailscaleIPs": ["100.64.0.11"],
                "Online": True,
                "Active": False,
                "CurAddr": "",
                "PeerRelay": "relay-node:4000",
                "Relay": "hkg",
                "MachineKey": "mkey:cccccccccccccccccccc",
            },
            "nodekey:00001111": {
                "HostName": "gpu220",
                "DNSName": "gpu220.tail.example.",
                "OS": "linux",
                "TailscaleIPs": ["100.64.0.22"],
                "Online": False,
                "CurAddr": "",
                "PeerRelay": "",
                "Relay": "sha",
            },
        },
    }
    return json.dumps(payload)


def test_classify_connection_path() -> None:
    assert classify_connection_path({"CurAddr": "192.168.220.10:41641", "Relay": "sha"}) == "direct"
    assert classify_connection_path({"CurAddr": "", "PeerRelay": "100.64.0.99:4000", "Relay": "sha"}) == "peer_relay"
    assert classify_connection_path({"CurAddr": "", "PeerRelay": "", "Relay": "sha"}) == "derp"
    assert classify_connection_path({"Online": True, "Active": True, "CurAddr": "", "Relay": "headscale"}) == "derp"
    assert classify_connection_path({"Online": True, "Active": False, "CurAddr": "", "Relay": "headscale"}) == "idle"
    assert classify_connection_path({"Online": False, "Active": False, "CurAddr": "", "Relay": "headscale"}) == "none"
    assert classify_connection_path({"CurAddr": "", "PeerRelay": "", "Relay": ""}) == "none"


def test_tailnet_status_double_whitelist_sanitizes_all_keys() -> None:
    client = TailnetClient(
        runner=lambda cmd, timeout: (0, _sample_tailscale_json("1.106.6-t99"), ""),
        expected_version="1.106.6",
    )
    status = client.get_status()
    assert status["available"] is True
    assert status["actual_version"] == "1.106.6-t99"
    assert status["version_match"] is True
    assert status["self"]["hostname"] == "dc-pi"
    assert status["summary"]["peer_count"] == 3
    assert status["summary"]["online_peers"] == 2

    by_host = {p["hostname"]: p for p in status["peers"]}
    assert by_host["desktop-dc"]["path_type"] == "direct"
    assert by_host["desktop-dc"]["display_name"] == "desktop-dc"
    assert by_host["desktop-jwd"]["path_type"] == "peer_relay"
    assert by_host["gpu220"]["path_type"] == "none"


def test_tailnet_display_name_prefers_dns_short_name_and_marks_idle() -> None:
    payload = {
        "Version": "1.106.6",
        "BackendState": "Running",
        "Self": {
            "HostName": "dc-pi",
            "DNSName": "dc-pi.vpn.dc-sy.cn.",
            "OS": "linux",
            "TailscaleIPs": ["100.64.0.7"],
            "Online": True,
        },
        "Peer": {
            "nodekey:iphone": {
                "HostName": "localhost",
                "DNSName": "iphone-jwd.vpn.dc-sy.cn.",
                "OS": "iOS",
                "TailscaleIPs": ["100.64.0.12"],
                "Online": True,
                "Active": False,
                "CurAddr": "",
                "Relay": "headscale",
            },
            "nodekey:offline": {
                "HostName": "DC's OPPO Pad Mini",
                "DNSName": "oppo-pad-mini.vpn.dc-sy.cn.",
                "OS": "android",
                "TailscaleIPs": ["100.64.0.4"],
                "Online": False,
                "Active": False,
                "CurAddr": "",
                "Relay": "headscale",
            },
        },
    }
    client = TailnetClient(runner=lambda cmd, timeout: (0, json.dumps(payload), ""))
    status = client.get_status()
    by_name = {p["display_name"]: p for p in status["peers"]}
    assert "iphone-jwd" in by_name
    assert by_name["iphone-jwd"]["path_type"] == "idle"
    assert "oppo-pad-mini" in by_name
    assert by_name["oppo-pad-mini"]["path_type"] == "none"
    assert status["summary"]["derp_peers"] == 0
    assert status["summary"]["idle_peers"] == 1

    assert_no_sensitive_keys(status)
    dumped = json.dumps(status).lower()
    for forbidden in ("nodekey", "publickey", "machinekey", "privkey", "mkey:"):
        assert forbidden not in dumped


def test_tailnet_version_mismatch_and_failure_degradation() -> None:
    mismatch_client = TailnetClient(
        runner=lambda cmd, timeout: (0, _sample_tailscale_json("1.104.0"), ""),
        expected_version="1.106.6",
    )
    assert mismatch_client.get_status()["version_match"] is False

    def raise_missing(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise FileNotFoundError("tailscale not found")

    missing = TailnetClient(runner=raise_missing).get_status()
    assert missing["available"] is False
    assert missing["peers"] == []

    def raise_timeout(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    timed_out = TailnetClient(runner=raise_timeout).get_status()
    assert timed_out["available"] is False
    assert "超时" in timed_out["error"]


@pytest.mark.parametrize("good_target", ["100.64.0.10", "fd7a:115c:a1e0::1", "desktop-dc", "gpu220.tail.local"])
def test_validate_ping_target_accepts_valid_inputs(good_target: str) -> None:
    assert validate_ping_target(good_target) == good_target


@pytest.mark.parametrize("bad_target", ["", "-c", "100.64.0.10;id", "host name", "host'quote", "a" * 64])
def test_validate_ping_target_rejects_injection(bad_target: str) -> None:
    with pytest.raises(ValueError):
        validate_ping_target(bad_target)


def test_parse_tailscale_ping_output_direct_relay_and_derp() -> None:
    direct = parse_tailscale_ping_output(
        "pong from desktop-dc (100.64.0.10) via DERP(sha) in 35ms\n"
        "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 1.2ms\n"
        "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 2.8ms\n"
    )
    assert direct["path_type"] == "direct"
    assert direct["via"] == "192.168.220.10:41641"
    assert direct["min_ms"] == 1.2
    assert direct["max_ms"] == 35.0
    assert direct["avg_ms"] == 13.0
    assert len(direct["samples_ms"]) == 3

    relay = parse_tailscale_ping_output(
        "pong from desktop-jwd (100.64.0.11) via peer-relay(100.64.0.99:4000) in 18ms\n"
    )
    assert relay["path_type"] == "peer_relay"
    assert relay["min_ms"] == 18.0

    derp = parse_tailscale_ping_output(
        "pong from gpu220 (100.64.0.22) via DERP(sha) in 42.5ms\n"
    )
    assert derp["path_type"] == "derp"
    assert derp["avg_ms"] == 42.5


def test_ping_tailnet_peer_success_and_errors() -> None:
    recorded_cmds: list[tuple[list[str], float]] = []

    def fake_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        recorded_cmds.append((cmd, timeout))
        return (
            0,
            "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 2ms\n"
            "pong from desktop-dc (100.64.0.10) via 192.168.220.10:41641 in 4ms\n",
            "",
        )

    res = ping_tailnet_peer("100.64.0.10", count=2, timeout_sec=4.0, runner=fake_runner)
    assert res["reachable"] is True
    assert res["target"] == "100.64.0.10"
    assert res["path_type"] == "direct"
    assert res["min_ms"] == 2.0
    assert res["avg_ms"] == 3.0
    assert res["max_ms"] == 4.0
    assert recorded_cmds == [(["tailscale", "ping", "--c", "2", "100.64.0.10"], 4.0)]
    assert_no_sensitive_keys(res)

    def raise_timeout(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    timed_out = ping_tailnet_peer("desktop-dc", count=3, timeout_sec=2.0, runner=raise_timeout)
    assert timed_out["reachable"] is False
    assert "超时" in timed_out["error"]

    with pytest.raises(ValueError):
        ping_tailnet_peer("-evil", runner=fake_runner)


def test_tailnet_client_ttl_cache_swr_and_default_uncached() -> None:
    import threading
    import time

    calls = [0]
    lock = threading.Lock()
    second_started = threading.Event()
    release_second = threading.Event()
    now = [100.0]

    def runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        with lock:
            calls[0] += 1
            idx = calls[0]
        if idx >= 2 and second_started.is_set() is False and release_second.is_set() is False:
            second_started.set()
            release_second.wait(timeout=2.0)
        version = "1.106.6" if idx == 1 else "1.106.7"
        return 0, _sample_tailscale_json(version), ""

    # 默认 cache_ttl_sec=0.0 不缓存
    uncached = TailnetClient(runner=lambda c, t: (0, _sample_tailscale_json("1.106.6"), ""))
    uncached_calls = [0]

    def counting_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        uncached_calls[0] += 1
        return 0, _sample_tailscale_json("1.106.6"), ""

    uncached = TailnetClient(runner=counting_runner)
    uncached.get_status()
    uncached.get_status()
    assert uncached_calls[0] == 2

    # 启用 cache_ttl_sec=5.0：命中缓存 + SWR 后台刷新
    cached = TailnetClient(runner=runner, cache_ttl_sec=5.0, clock=lambda: now[0])
    s1 = cached.get_status()
    assert s1["actual_version"] == "1.106.6"
    assert calls[0] == 1

    now[0] = 102.0
    s2 = cached.get_status()
    assert s2["actual_version"] == "1.106.6"
    assert calls[0] == 1

    now[0] = 106.0
    s3 = cached.get_status()
    assert s3["actual_version"] == "1.106.6"
    assert second_started.wait(timeout=2.0)
    assert calls[0] == 2

    release_second.set()
    deadline = time.monotonic() + 2.0
    ver = "1.106.6"
    while time.monotonic() < deadline:
        ver = cached.get_status()["actual_version"]
        if ver == "1.106.7":
            break
        time.sleep(0.01)
    assert ver == "1.106.7"


def test_diagnose_lan_tailnet_detects_offline_derp_and_version_drift() -> None:
    devices = [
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
            device_id="desktop-dc",
            name="Desktop DC",
            role="workstation",
            ip="192.168.220.10",
            mac="aa:bb:cc:dd:ee:01",
            tailnet_ip="100.64.0.10",
            source="devices.yaml",
            lease_state="active",
            capabilities=("wol",),
            telemetry_mode="ssh_readonly",
        ),
        DeviceRecord(
            device_id="gpu220",
            name="GPU 220",
            role="gpu",
            ip="192.168.220.22",
            mac="aa:bb:cc:dd:ee:22",
            tailnet_ip="100.64.0.22",
            source="devices.yaml",
            lease_state="absent",
            capabilities=("monitor",),
            telemetry_mode="http_json",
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
        DeviceRecord(
            device_id="lease-aabbcc",
            name="phone",
            role="dynamic",
            ip="192.168.220.99",
            mac="aa:bb:cc:00:00:01",
            tailnet_ip=None,
            source="dnsmasq",
            lease_state="active",
            capabilities=(),
            telemetry_mode="none",
        ),
    ]
    telemetry_nodes = [
        {"device_id": "dc-pi", "status": "ok"},
        {"device_id": "desktop-dc", "status": "ok"},
        {"device_id": "gpu220", "status": "ok"},
        {"device_id": "desktop-jwd", "status": "unconfigured"},
    ]
    tailnet_status = {
        "available": True,
        "expected_version": "1.106.6",
        "actual_version": "1.104.0",
        "version_match": False,
        "self": {
            "hostname": "dc-pi",
            "display_name": "dc-pi",
            "tailscale_ips": ["100.64.0.1"],
            "online": True,
            "version_matches_expected": False,
        },
        "peers": [
            {
                "hostname": "desktop-dc",
                "display_name": "desktop-dc",
                "tailscale_ips": ["100.64.0.10"],
                "online": True,
                "path_type": "derp",
                "version_matches_expected": False,
            },
            {
                "hostname": "gpu220",
                "display_name": "gpu220",
                "tailscale_ips": ["100.64.0.22"],
                "online": False,
                "path_type": "none",
            },
            {
                "hostname": "desktop-jwd",
                "display_name": "desktop-jwd",
                "tailscale_ips": ["100.64.0.11"],
                "online": False,
                "path_type": "none",
            },
        ],
    }

    diag = diagnose_lan_tailnet(devices, telemetry_nodes, tailnet_status)
    assert diag["available"] is True
    by_key = {(a["device_id"], a["kind"]): a for a in diag["anomalies"]}

    # gpu220 遥测可达但 Tailnet 离线 -> lan_online_tailnet_offline
    assert ("gpu220", "lan_online_tailnet_offline") in by_key
    assert by_key[("gpu220", "lan_online_tailnet_offline")]["severity"] == "warn"
    # desktop-dc 同局域网在线但走 DERP -> lan_derp_degraded
    assert ("desktop-dc", "lan_derp_degraded") in by_key
    assert by_key[("desktop-dc", "lan_derp_degraded")]["severity"] == "warn"
    # dc-pi 与 desktop-dc 版本漂移 -> tailscale_version_drift
    assert ("dc-pi", "tailscale_version_drift") in by_key
    assert by_key[("dc-pi", "tailscale_version_drift")]["severity"] == "info"
    assert ("desktop-dc", "tailscale_version_drift") in by_key
    # dc-pi 本机在线不误报离线；desktop-jwd 关机不误报；dynamic 租约不误报
    assert ("dc-pi", "lan_online_tailnet_offline") not in by_key
    assert all(a["device_id"] != "desktop-jwd" for a in diag["anomalies"])
    assert all(a["device_id"] != "lease-aabbcc" for a in diag["anomalies"])

    # Tailnet 不可用时安全降级
    unavail = diagnose_lan_tailnet(devices, telemetry_nodes, {"available": False, "peers": []})
    assert unavail["available"] is False
    assert unavail["anomalies"] == []
