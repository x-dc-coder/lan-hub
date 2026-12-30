"""主动控制动作：局域网 WOL 魔术包与可选本机回环 UpSnap 适配。"""

from __future__ import annotations

from collections.abc import Callable
import ipaddress
import socket
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from lan_hub.config import (
    DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE,
    DEFAULT_WOL_BROADCAST_IP,
    validate_loopback_url,
    validate_wake_path_template,
)
from lan_hub.devices import DeviceRecord, normalize_mac_optional

HttpTransport = Callable[[str, str, float], tuple[int, str]]
WolSender = Callable[[str, str, int], dict[str, Any]]


class ActionError(RuntimeError):
    """控制动作参数非法或执行失败时抛出。"""


def normalize_mac(mac: str) -> str:
    """校验并归一化 MAC 地址，非法时抛出 ActionError。"""
    normalized = normalize_mac_optional(mac)
    if normalized is None:
        raise ActionError(f"非法 MAC 地址：{mac!r}")
    return normalized


def build_wol_magic_packet(mac: str) -> bytes:
    """构造标准 102 字节 Wake-on-LAN 魔术包（6x0xFF + 16xMAC）。"""
    normalized = normalize_mac(mac)
    raw_mac = bytes.fromhex(normalized.replace(":", ""))
    return (b"\xff" * 6) + (raw_mac * 16)


def send_wol_udp(
    mac: str,
    broadcast_ip: str = DEFAULT_WOL_BROADCAST_IP,
    port: int = 9,
    *,
    socket_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """通过标准库 UDP 广播发送 102 字节 WOL 魔术包（零外部依赖）。"""
    normalized = normalize_mac(mac)
    try:
        ipaddress.IPv4Address(broadcast_ip.strip())
    except ValueError as exc:
        raise ActionError(f"非法广播 IPv4 地址：{broadcast_ip!r}") from exc
    if not (1 <= int(port) <= 65535):
        raise ActionError(f"非法 WOL UDP 端口：{port}")

    packet = build_wol_magic_packet(normalized)
    sock = (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if socket_factory is None
        else socket_factory()
    )
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast_ip.strip(), int(port)))
    except OSError as exc:
        raise ActionError(f"UDP WOL 发送失败：{exc}") from exc
    finally:
        sock.close()

    return {
        "ok": True,
        "method": "udp_wol",
        "mac": normalized,
        "broadcast_ip": broadcast_ip.strip(),
        "port": int(port),
        "packet_bytes": len(packet),
    }


def _default_http_transport(method: str, url: str, timeout_sec: float) -> tuple[int, str]:
    # 强制绕过宿主机 HTTP_PROXY，确保回环请求直连 127.0.0.1
    opener = build_opener(ProxyHandler({}))
    req = Request(url, method=method, headers={"Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            return int(resp.status), body
    except HTTPError as exc:
        body = exc.read(1024).decode("utf-8", errors="replace")
        return int(exc.code), body
    except URLError as exc:
        raise ActionError(f"UpSnap 回环请求失败：{exc.reason}") from exc
    except OSError as exc:
        raise ActionError(f"UpSnap 回环请求异常：{exc}") from exc


class UpSnapClient:
    """WOL 唤醒调度器：已配 upsnap_id 时走回环 UpSnap，否则直接发原生 102B UDP 魔术包。"""

    def __init__(
        self,
        base_url: str,
        *,
        wake_path_template: str = DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE,
        timeout_sec: float = 3.0,
        transport: HttpTransport | None = None,
        wol_sender: WolSender | None = None,
    ) -> None:
        self._base_url = validate_loopback_url(base_url, "LAN_HUB_UPSNAP_URL")
        self._wake_path_template = validate_wake_path_template(wake_path_template)
        self._timeout_sec = float(timeout_sec)
        self._transport = _default_http_transport if transport is None else transport
        self._wol_sender = send_wol_udp if wol_sender is None else wol_sender

    @property
    def base_url(self) -> str:
        return self._base_url

    def wake_device(
        self,
        device: DeviceRecord,
        *,
        broadcast_ip: str = DEFAULT_WOL_BROADCAST_IP,
        wol_port: int = 9,
    ) -> dict[str, Any]:
        if device.upsnap_id:
            safe_id = quote(device.upsnap_id, safe="")
            path = self._wake_path_template.format(upsnap_id=safe_id)
            url = f"{self._base_url}{path}"
            status_code, _ = self._transport("POST", url, self._timeout_sec)
            if not (200 <= status_code < 300):
                raise ActionError(f"UpSnap 唤醒返回非 2xx 状态码：{status_code}")
            return {
                "ok": True,
                "method": "upsnap",
                "device_id": device.device_id,
                "status_code": status_code,
                "target": device.upsnap_id,
            }

        if device.mac:
            result = self._wol_sender(device.mac, broadcast_ip, wol_port)
            return {
                "ok": bool(result.get("ok", True)),
                "method": "udp_wol",
                "device_id": device.device_id,
                "mac": normalize_mac(device.mac),
                "broadcast_ip": broadcast_ip,
                "port": wol_port,
                "packet_bytes": int(result.get("packet_bytes", 102)),
            }

        raise ActionError(f"设备 {device.device_id} 未配置 upsnap_id 或 mac，无法执行唤醒")
