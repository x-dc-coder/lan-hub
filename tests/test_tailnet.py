"""tailnet 模块单元测试：双层白名单脱敏、路径分类、版本基线对照与故障降级。"""

from __future__ import annotations

import json
import subprocess

from lan_hub.tailnet import TailnetClient, assert_no_sensitive_keys, classify_connection_path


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
    assert by_host["desktop-jwd"]["path_type"] == "peer_relay"
    assert by_host["gpu220"]["path_type"] == "derp"

    # 严格断言：序列化全文中绝不含任何敏感 key 字段或前缀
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
