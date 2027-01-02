"""主动控制动作：局域网 WOL 魔术包与可选本机回环 UpSnap 适配。"""

from __future__ import annotations

from collections.abc import Callable
import inspect
import ipaddress
import socket
import subprocess
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from lan_hub.config import (
    DEFAULT_UPSNAP_URL,
    DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE,
    DEFAULT_WOL_BROADCAST_IP,
    DEFAULT_WOL_REPEAT,
    ConfigError,
    validate_loopback_url,
    validate_ssh_known_hosts,
    validate_wake_path_template,
)
from lan_hub.devices import DeviceRecord, normalize_mac_optional, normalize_shutdown_mode
from lan_hub.telemetry import validate_ssh_target

HttpTransport = Callable[[str, str, float], tuple[int, str]]
WolSender = Callable[..., dict[str, Any]]
SshRunner = Callable[[list[str], float], tuple[int, str, str]]

_SHUTDOWN_COMMANDS: dict[str, str] = {
    # 使用短横线参数 (-s -t 5) 而非斜杠 (/s /t 5)，避免 Windows OpenSSH DefaultShell 为 Git Bash 时触发 MSYS POSIX 路径改写
    "ssh_windows": "shutdown.exe -s -t 5",
    "ssh_linux": "sudo -n systemctl poweroff",
}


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


def _validate_repeat(repeat: int) -> int:
    try:
        count = int(repeat)
    except (TypeError, ValueError) as exc:
        raise ActionError(f"非法 WOL 重复帧数：{repeat!r}") from exc
    if not (1 <= count <= 5):
        raise ActionError(f"WOL 重复帧数必须在 1..5 之间，当前值：{count}")
    return count


def send_wol_udp(
    mac: str,
    broadcast_ip: str = DEFAULT_WOL_BROADCAST_IP,
    port: int = 9,
    *,
    repeat: int = 1,
    socket_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """通过标准库 UDP 广播发送多帧 102 字节 WOL 魔术包（零外部依赖）。"""
    normalized = normalize_mac(mac)
    try:
        ipaddress.IPv4Address(broadcast_ip.strip())
    except ValueError as exc:
        raise ActionError(f"非法广播 IPv4 地址：{broadcast_ip!r}") from exc
    if not (1 <= int(port) <= 65535):
        raise ActionError(f"非法 WOL UDP 端口：{port}")
    frames = _validate_repeat(repeat)

    packet = build_wol_magic_packet(normalized)
    target = (broadcast_ip.strip(), int(port))
    sock = (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if socket_factory is None
        else socket_factory()
    )
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(frames):
            sock.sendto(packet, target)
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
        "frames_sent": frames,
    }


def _default_ssh_runner(cmd: list[str], timeout_sec: float) -> tuple[int, str, str]:
    completed = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )
    return completed.returncode, completed.stdout, completed.stderr


def _sender_accepts_repeat(sender: Callable[..., Any]) -> bool:
    try:
        params = inspect.signature(sender).parameters.values()
    except (TypeError, ValueError):
        return False
    for param in params:
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "repeat":
            return True
    return False


def shutdown_device(
    device: DeviceRecord,
    *,
    upsnap_base_url: str = DEFAULT_UPSNAP_URL,
    timeout_sec: float = 3.0,
    transport: HttpTransport | None = None,
    ssh_runner: SshRunner | None = None,
    ssh_known_hosts: str | None = None,
) -> dict[str, Any]:
    """受控远程关机：仅允许已声明 shutdown 能力且模式受控的设备，禁止 shell 拼接。"""
    if "shutdown" not in device.capabilities:
        raise ActionError(f"设备 {device.device_id} 未声明 shutdown 能力，拒绝关机")

    mode = normalize_shutdown_mode(device.shutdown_mode)
    if mode == "none":
        raise ActionError(f"设备 {device.device_id} 未配置受控 shutdown_mode，拒绝关机")

    if mode in _SHUTDOWN_COMMANDS:
        try:
            known_hosts = validate_ssh_known_hosts(ssh_known_hosts)
        except ConfigError as exc:
            raise ActionError(str(exc)) from exc
        if not device.ssh_target:
            raise ActionError(f"设备 {device.device_id} 缺少 ssh_target，无法执行 SSH 关机")
        try:
            target = validate_ssh_target(device.ssh_target)
        except ValueError as exc:
            raise ActionError(str(exc)) from exc

        remote_cmd = _SHUTDOWN_COMMANDS[mode]
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=3",
        ]
        if device.ssh_identity:
            ident = device.ssh_identity.strip()
            if not ident or ident.startswith("-") or any(c in ident for c in ("\x00", "\r", "\n")):
                raise ActionError(f"ssh_identity 非法：{device.ssh_identity!r}")
            cmd.extend(["-i", ident, "-o", "IdentitiesOnly=yes"])
        if known_hosts is not None:
            cmd.extend(
                [
                    "-o",
                    f"GlobalKnownHostsFile={known_hosts}",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                ]
            )
        cmd.extend([target, remote_cmd])
        runner = _default_ssh_runner if ssh_runner is None else ssh_runner
        try:
            code, stdout, stderr = runner(cmd, float(timeout_sec))
        except FileNotFoundError as exc:
            raise ActionError("未找到 ssh 可执行文件") from exc
        except subprocess.TimeoutExpired as exc:
            raise ActionError(f"SSH 关机命令执行超时（>{timeout_sec}s）") from exc
        except OSError as exc:
            raise ActionError(f"SSH 关机执行失败：{exc}") from exc

        if code != 0:
            detail = (stderr or stdout).strip()[:160] or f"退出码 {code}"
            raise ActionError(f"SSH 关机返回异常：{detail}")
        return {
            "ok": True,
            "method": mode,
            "device_id": device.device_id,
            "target": target,
            "command": remote_cmd,
        }

    if mode == "upsnap":
        if not device.upsnap_id:
            raise ActionError(f"设备 {device.device_id} 缺少 upsnap_id，无法经 UpSnap 关机")
        base_url = validate_loopback_url(upsnap_base_url, "LAN_HUB_UPSNAP_URL")
        safe_id = quote(device.upsnap_id, safe="")
        url = f"{base_url}/api/upsnap/shutdown/{safe_id}"
        http_fn = _default_http_transport if transport is None else transport
        status_code, _ = http_fn("POST", url, float(timeout_sec))
        if not (200 <= status_code < 300):
            raise ActionError(f"UpSnap 关机返回非 2xx 状态码：{status_code}")
        return {
            "ok": True,
            "method": "upsnap",
            "device_id": device.device_id,
            "status_code": status_code,
            "target": device.upsnap_id,
        }

    raise ActionError(f"不支持的关机模式：{mode}")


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
        ssh_known_hosts: str | None = None,
    ) -> None:
        self._base_url = validate_loopback_url(base_url, "LAN_HUB_UPSNAP_URL")
        self._wake_path_template = validate_wake_path_template(wake_path_template)
        self._timeout_sec = float(timeout_sec)
        self._transport = _default_http_transport if transport is None else transport
        self._wol_sender = send_wol_udp if wol_sender is None else wol_sender
        try:
            self._ssh_known_hosts = validate_ssh_known_hosts(ssh_known_hosts)
        except ConfigError as exc:
            raise ValueError(str(exc)) from exc

    @property
    def base_url(self) -> str:
        return self._base_url

    def wake_device(
        self,
        device: DeviceRecord,
        *,
        broadcast_ip: str = DEFAULT_WOL_BROADCAST_IP,
        wol_port: int = 9,
        repeat: int = DEFAULT_WOL_REPEAT,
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
            safe_repeat = _validate_repeat(repeat)
            if _sender_accepts_repeat(self._wol_sender):
                result = self._wol_sender(device.mac, broadcast_ip, wol_port, repeat=safe_repeat)
            else:
                result = self._wol_sender(device.mac, broadcast_ip, wol_port)
            return {
                "ok": bool(result.get("ok", True)),
                "method": "udp_wol",
                "device_id": device.device_id,
                "mac": normalize_mac(device.mac),
                "broadcast_ip": broadcast_ip,
                "port": wol_port,
                "packet_bytes": int(result.get("packet_bytes", 102)),
                "frames_sent": int(result.get("frames_sent", 1)),
            }

        raise ActionError(f"设备 {device.device_id} 未配置 upsnap_id 或 mac，无法执行唤醒")

    def shutdown_device(
        self,
        device: DeviceRecord,
        *,
        ssh_runner: SshRunner | None = None,
    ) -> dict[str, Any]:
        """委托受控关机逻辑，自动复用本客户端回环地址、超时与 HTTP 传输。"""
        return shutdown_device(
            device,
            upsnap_base_url=self._base_url,
            timeout_sec=self._timeout_sec,
            transport=self._transport,
            ssh_runner=ssh_runner,
            ssh_known_hosts=self._ssh_known_hosts,
        )
