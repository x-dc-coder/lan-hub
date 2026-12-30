"""actions 模块单元测试：WOL 魔术包、UpSnap 回环强校验、UDP 兜底与 TailRemote 探测。"""

from __future__ import annotations

import pytest

from lan_hub.actions import (
    ActionError,
    UpSnapClient,
    build_wol_magic_packet,
    normalize_mac,
    probe_desktop_status,
    send_wol_udp,
)
from lan_hub.config import ConfigError
from lan_hub.devices import DeviceRecord


def test_wol_magic_packet_102_bytes() -> None:
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    pkt = build_wol_magic_packet("AA:BB:CC:DD:EE:FF")
    assert len(pkt) == 102
    assert pkt[:6] == b"\xff" * 6
    assert pkt[6:] == bytes.fromhex("aabbccddeeff") * 16

    with pytest.raises(ActionError):
        build_wol_magic_packet("invalid-mac")


def test_send_wol_udp_uses_injected_socket() -> None:
    sent: list[tuple[bytes, tuple[str, int]]] = []

    class FakeSocket:
        def __init__(self) -> None:
            self.opts: list[tuple[int, int, int]] = []
            self.closed = False

        def setsockopt(self, level: int, optname: int, value: int) -> None:
            self.opts.append((level, optname, value))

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
        socket_factory=lambda: sock,
    )
    assert res["ok"] is True
    assert res["packet_bytes"] == 102
    assert sock.closed is True
    assert len(sent) == 1
    assert sent[0][1] == ("192.168.220.255", 9)
    assert len(sent[0][0]) == 102


def test_upsnap_client_rejects_non_loopback_and_calls_template() -> None:
    with pytest.raises(ConfigError):
        UpSnapClient("http://192.168.220.1:8090")

    calls: list[tuple[str, str, float]] = []

    def fake_transport(method: str, url: str, timeout: float) -> tuple[int, str]:
        calls.append((method, url, timeout))
        return 200, '{"ok":true}'

    client = UpSnapClient(
        "http://127.0.0.1:8090",
        wake_path_template="/api/upsnap/wake/{upsnap_id}",
        timeout_sec=2.5,
        transport=fake_transport,
    )
    dev_upsnap = DeviceRecord(
        device_id="desktop-dc",
        name="Desktop DC",
        role="workstation",
        ip="192.168.220.10",
        mac="aa:bb:cc:dd:ee:01",
        tailnet_ip="100.64.0.10",
        source="devices.yaml",
        lease_state="active",
        capabilities=("wol",),
        tailremote_url="https://desktop-dc.lan.dc-sy.cn:7444",
        desktop_port=7444,
        upsnap_id="id with/slash",
    )
    res = client.wake_device(dev_upsnap)
    assert res["ok"] is True
    assert res["method"] == "upsnap"
    assert calls == [("POST", "http://127.0.0.1:8090/api/upsnap/wake/id%20with%2Fslash", 2.5)]


def test_upsnap_client_fallback_to_udp_wol_and_error_when_neither() -> None:
    wol_calls: list[tuple[str, str]] = []
    client = UpSnapClient(
        "http://127.0.0.1:8090",
        transport=lambda m, u, t: (200, ""),
        wol_sender=lambda mac, bcast, port: wol_calls.append((mac, bcast)) or {"ok": True, "packet_bytes": 102},
    )
    dev_mac_only = DeviceRecord(
        device_id="gpu220",
        name="GPU 220",
        role="gpu",
        ip="192.168.220.22",
        mac="aa:bb:cc:dd:ee:22",
        tailnet_ip=None,
        source="devices.yaml",
        lease_state="unknown",
        capabilities=("wol",),
        tailremote_url=None,
        desktop_port=7444,
        upsnap_id=None,
    )
    res = client.wake_device(dev_mac_only, broadcast_ip="192.168.220.255")
    assert res["ok"] is True
    assert res["method"] == "udp_wol"
    assert wol_calls == [("aa:bb:cc:dd:ee:22", "192.168.220.255")]

    dev_empty = DeviceRecord(
        device_id="dc-pi",
        name="Pi",
        role="router",
        ip="192.168.220.1",
        mac=None,
        tailnet_ip=None,
        source="inventory",
        lease_state="absent",
        capabilities=(),
        tailremote_url=None,
        desktop_port=7444,
        upsnap_id=None,
    )
    with pytest.raises(ActionError):
        client.wake_device(dev_empty)


def test_probe_desktop_status_reachable_and_unreachable() -> None:
    class FakeConn:
        def __enter__(self) -> FakeConn:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    ticks = iter([10.0, 10.0125])
    ok = probe_desktop_status(
        "192.168.220.10",
        7444,
        timeout=1.5,
        connector=lambda host, port, timeout: FakeConn(),
        clock=lambda: next(ticks),
    )
    assert ok["reachable"] is True
    assert ok["port"] == 7444
    assert ok["latency_ms"] == 12.5
    assert ok["error"] is None

    def fail_connect(host: str, port: int, timeout: float) -> object:
        raise ConnectionRefusedError("refused")

    bad = probe_desktop_status(
        "192.168.220.10",
        7444,
        timeout=1.5,
        connector=fail_connect,
    )
    assert bad["reachable"] is False
    assert bad["latency_ms"] is None
    assert bad["error"] is not None
