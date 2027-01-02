"""只读 SSH known_hosts 配置、命令注入防护与服务透传测试。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import lan_hub.server as server_mod
from lan_hub.actions import UpSnapClient, shutdown_device
from lan_hub.config import ConfigError, HubConfig
from lan_hub.devices import DeviceRecord
from lan_hub.telemetry import TelemetryCollector


def _valid_env(**overrides: str) -> dict[str, str]:
    env = {
        "LAN_HUB_HOST": "127.0.0.1",
        "LAN_HUB_PORT": "8443",
        "LAN_HUB_TLS_ENABLED": "false",
        "LAN_HUB_AUTH_MODE": "none",
        "LAN_HUB_UPSNAP_URL": "http://127.0.0.1:8090",
    }
    env.update(overrides)
    return env


def _ssh_device() -> DeviceRecord:
    return DeviceRecord(
        device_id="desktop-dc",
        name="Desktop DC",
        role="workstation",
        ip="192.168.220.10",
        mac=None,
        tailnet_ip="100.64.0.10",
        source="devices.yaml",
        lease_state="unknown",
        capabilities=("shutdown",),
        shutdown_mode="ssh_windows",
        telemetry_mode="ssh_readonly",
        ssh_target="lanhub@100.64.0.10",
        ssh_identity="/etc/lan-hub/keys/ro_desktop_dc_ed25519",
    )


def test_ssh_known_hosts_env_parsing_and_optional_default() -> None:
    assert HubConfig.from_env(_valid_env()).ssh_known_hosts is None
    assert HubConfig.from_env(_valid_env(LAN_HUB_SSH_KNOWN_HOSTS="  ")).ssh_known_hosts is None
    cfg = HubConfig.from_env(
        _valid_env(LAN_HUB_SSH_KNOWN_HOSTS=" /etc/lan-hub/known_hosts ")
    )
    assert cfg.ssh_known_hosts == Path("/etc/lan-hub/known_hosts")
    cfg.validate()


@pytest.mark.parametrize(
    "path",
    ["-oProxyCommand=id", "/etc/lan-hub/known_hosts\n", "/etc/lan-hub/known_hosts\r", "/etc/\x00bad", "/etc/\x7fbad"],
)
def test_ssh_known_hosts_rejects_option_injection_and_controls(path: str) -> None:
    cfg = HubConfig(ssh_known_hosts=Path(path))
    with pytest.raises(ConfigError, match="LAN_HUB_SSH_KNOWN_HOSTS"):
        cfg.validate()


def _known_hosts_args(cmd: list[str], path: str) -> None:
    expected = ["-o", f"GlobalKnownHostsFile={path}", "-o", "UserKnownHostsFile=/dev/null"]
    assert any(cmd[index : index + len(expected)] == expected for index in range(len(cmd)))
    target_index = cmd.index("lanhub@100.64.0.10")
    assert cmd.index(f"GlobalKnownHostsFile={path}") < target_index


def test_telemetry_injects_known_hosts_before_target() -> None:
    commands: list[list[str]] = []

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        commands.append(cmd)
        return 0, '{"cpu_pct": 10}', ""

    path = "/etc/lan-hub/known_hosts"
    collector = TelemetryCollector(ssh_runner=fake_ssh, ssh_known_hosts=path)
    snapshot = collector.collect_device(_ssh_device())
    assert snapshot["status"] == "ok"
    _known_hosts_args(commands[0], path)


def test_shutdown_and_upsnap_client_forward_known_hosts() -> None:
    commands: list[list[str]] = []
    path = "/etc/lan-hub/known_hosts"

    def fake_ssh(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        commands.append(cmd)
        return 0, "", ""

    result = shutdown_device(_ssh_device(), ssh_runner=fake_ssh, ssh_known_hosts=path)
    assert result["ok"] is True
    _known_hosts_args(commands[0], path)

    client = UpSnapClient("http://127.0.0.1:8090", ssh_known_hosts=path)
    assert client.shutdown_device(_ssh_device(), ssh_runner=fake_ssh)["ok"] is True
    _known_hosts_args(commands[1], path)


@pytest.mark.parametrize("path", ["-bad", "/etc/bad\n"])
def test_runtime_constructors_reject_unsafe_known_hosts(path: str) -> None:
    with pytest.raises(ValueError):
        TelemetryCollector(ssh_known_hosts=path)
    with pytest.raises(ValueError):
        UpSnapClient("http://127.0.0.1:8090", ssh_known_hosts=path)
    with pytest.raises(Exception, match="LAN_HUB_SSH_KNOWN_HOSTS"):
        shutdown_device(_ssh_device(), ssh_known_hosts=path)


def test_server_passes_known_hosts_to_default_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    telemetry_kwargs: dict[str, Any] = {}
    upsnap_kwargs: dict[str, Any] = {}
    real_telemetry = server_mod.TelemetryCollector
    real_upsnap = server_mod.UpSnapClient

    def capture_telemetry(**kwargs: Any) -> TelemetryCollector:
        telemetry_kwargs.update(kwargs)
        return real_telemetry(**kwargs)

    def capture_upsnap(*args: Any, **kwargs: Any) -> UpSnapClient:
        upsnap_kwargs.update(kwargs)
        return real_upsnap(*args, **kwargs)

    monkeypatch.setattr(server_mod, "TelemetryCollector", capture_telemetry)
    monkeypatch.setattr(server_mod, "UpSnapClient", capture_upsnap)
    config = HubConfig(
        host="127.0.0.1",
        port=8443,
        inventory_path=tmp_path / "inventory.json",
        devices_path=tmp_path / "devices.yaml",
        dnsmasq_leases_path=tmp_path / "missing.leases",
        ssh_known_hosts=Path("/etc/lan-hub/known_hosts"),
    )
    state = server_mod.LanHubState(config)
    expected_path = str(config.ssh_known_hosts)
    assert telemetry_kwargs["ssh_known_hosts"] == expected_path
    assert upsnap_kwargs["ssh_known_hosts"] == expected_path
    assert state.config.ssh_known_hosts == Path("/etc/lan-hub/known_hosts")


def test_server_fallback_shutdown_passes_known_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    device = _ssh_device()

    def fake_shutdown(*args: Any, **kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {"ok": True, "method": "ssh_windows"}

    monkeypatch.setattr(server_mod, "shutdown_device", fake_shutdown)
    config = HubConfig(host="127.0.0.1", port=8443, ssh_known_hosts=Path("/etc/known_hosts"))
    state = SimpleNamespace(
        config=config,
        upsnap_client=object(),
        find_device=lambda device_id: device,
        audit=lambda *args, **kwargs: None,
    )
    handler = object.__new__(server_mod.LanHubHandler)
    handler.server = SimpleNamespace(state=state)  # type: ignore[assignment]
    handler.client_address = ("127.0.0.1", 12345)
    handler._read_json_body = lambda: {"confirm": True}  # type: ignore[method-assign]
    responses: list[tuple[int, dict[str, Any]]] = []
    handler._send_json = lambda status, payload: responses.append((status, payload))  # type: ignore[method-assign]

    handler._handle_shutdown("desktop-dc")
    assert captured["ssh_known_hosts"] == str(config.ssh_known_hosts)
    assert responses == [(200, {"ok": True, "method": "ssh_windows"})]
