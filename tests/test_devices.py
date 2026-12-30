"""devices 模块单元测试：inventory.json + devices.yaml + dnsmasq.leases 只读合并与遥测字段。"""

from __future__ import annotations

import json
from pathlib import Path

from lan_hub.devices import load_devices, parse_devices_yaml, parse_dnsmasq_leases


def test_parse_dnsmasq_leases_valid_and_missing(tmp_path: Path) -> None:
    missing = parse_dnsmasq_leases(tmp_path / "missing.leases", clock=lambda: 1000.0)
    assert missing is None

    lease_file = tmp_path / "dnsmasq.leases"
    lease_file.write_text(
        "\n".join(
            [
                "1500 AA:BB:CC:DD:EE:01 192.168.220.10 desktop-dc 01:aa:bb:cc:dd:ee:01",
                "500 11:22:33:44:55:66 192.168.220.99 old-phone *",
                "0 00:11:22:33:44:55 192.168.220.20 static-node *",
                "malformed-line",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    leases = parse_dnsmasq_leases(lease_file, clock=lambda: 1000.0)
    assert leases is not None
    assert len(leases) == 3
    assert leases[0]["mac"] == "aa:bb:cc:dd:ee:01"
    assert leases[0]["lease_state"] == "active"
    assert leases[1]["lease_state"] == "expired"
    assert leases[2]["lease_state"] == "active"


def test_parse_devices_yaml_subset_with_telemetry_fields() -> None:
    yaml_text = """
# 局域网设备档案示例
devices:
  - device_id: dc-pi
    name: "Raspberry Pi"
    role: router
    ip: 192.168.220.1
    telemetry_mode: local
    capabilities: [monitor, tailnet]
  - device_id: gpu220
    name: GPU 220
    role: gpu
    ip: 192.168.220.22
    mac: AA-BB-CC-DD-EE-22
    telemetry_mode: http_json
    telemetry_url: "http://192.168.220.22:18025/api/status"
    capabilities:
      - wol
      - monitor
"""
    parsed = parse_devices_yaml(yaml_text)
    assert len(parsed) == 2
    assert parsed[0]["telemetry_mode"] == "local"
    assert parsed[1]["telemetry_mode"] == "http_json"
    assert parsed[1]["telemetry_url"] == "http://192.168.220.22:18025/api/status"
    assert parsed[1]["capabilities"] == ["wol", "monitor"]

    json_parsed = parse_devices_yaml(
        json.dumps(
            {
                "devices": {
                    "desktop-dc": {
                        "name": "Desktop DC",
                        "telemetry_mode": "ssh_readonly",
                        "ssh_target": "lanhub@192.168.220.10",
                    }
                }
            }
        )
    )
    assert json_parsed[0]["device_id"] == "desktop-dc"
    assert json_parsed[0]["ssh_target"] == "lanhub@192.168.220.10"


def test_load_devices_merges_sources_and_telemetry_metadata(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "servers": {
                    "dc-pi": {
                        "name": "Router Pi",
                        "role": "router",
                        "ip": "192.168.220.1",
                        "tailnet_ip": "100.64.0.1",
                    },
                    "gpu220": {
                        "name": "GPU 220",
                        "role": "gpu",
                        "ip": "192.168.220.22",
                        "mac": "AA:BB:CC:DD:EE:22",
                        "capabilities": ["inference"],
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
  - device_id: gpu220
    upsnap_id: "gpu220-id"
    telemetry_mode: http_json
    telemetry_url: http://192.168.220.22:18025/api/status
    capabilities: [inference, wol]
  - device_id: desktop-dc
    name: Desktop DC
    role: workstation
    mac: aa:bb:cc:dd:ee:01
    telemetry_mode: ssh_readonly
    ssh_target: lanhub@100.64.0.10
  - device_id: bad-node
    name: Bad Mode Node
    telemetry_mode: unsupported_mode
""",
        encoding="utf-8",
    )
    leases = tmp_path / "dnsmasq.leases"
    leases.write_text(
        "2000 aa:bb:cc:dd:ee:01 192.168.220.10 desktop-dc *\n"
        "2000 cc:dd:ee:ff:00:11 192.168.220.55 printer *\n",
        encoding="utf-8",
    )

    result = load_devices(inv, dev_yaml, leases, clock=lambda: 1000.0)
    assert result["lease_file_available"] is True
    by_id = {d["device_id"]: d for d in result["devices"]}
    assert by_id["dc-pi"]["source"] == "inventory+devices.yaml"
    assert by_id["dc-pi"]["telemetry_mode"] == "local"
    assert by_id["dc-pi"]["lease_state"] == "absent"
    assert by_id["gpu220"]["upsnap_id"] == "gpu220-id"
    assert by_id["gpu220"]["telemetry_mode"] == "http_json"
    assert by_id["gpu220"]["telemetry_url"] == "http://192.168.220.22:18025/api/status"
    assert set(by_id["gpu220"]["capabilities"]) == {"inference", "wol"}
    assert by_id["desktop-dc"]["ip"] == "192.168.220.10"
    assert by_id["desktop-dc"]["lease_state"] == "active"
    assert by_id["desktop-dc"]["telemetry_mode"] == "ssh_readonly"
    assert by_id["desktop-dc"]["ssh_target"] == "lanhub@100.64.0.10"
    assert by_id["bad-node"]["telemetry_mode"] == "none"
    assert by_id["lease-ccddeeff0011"]["source"] == "dnsmasq"
    assert by_id["lease-ccddeeff0011"]["telemetry_mode"] == "none"
    assert "tailremote_url" not in by_id["desktop-dc"]


def test_load_devices_handles_nodes_list_and_missing_leases(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "nodes": [
                    {"id": "gpu220", "name": "GPU Server", "role": "gpu", "ip": "192.168.220.22"}
                ]
            }
        ),
        encoding="utf-8",
    )
    result = load_devices(
        inv,
        tmp_path / "absent.yaml",
        tmp_path / "absent.leases",
        clock=lambda: 1000.0,
    )
    assert result["lease_file_available"] is False
    assert len(result["devices"]) == 1
    assert result["devices"][0]["device_id"] == "gpu220"
    assert result["devices"][0]["lease_state"] == "unknown"
    assert result["devices"][0]["telemetry_mode"] == "none"
