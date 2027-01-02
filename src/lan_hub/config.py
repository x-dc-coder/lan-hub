"""最小配置与安全边界（纯标准库，默认纯内网免登录 HTTP 模式）。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8443
DEFAULT_AUTH_MODE = "none"

# 避开云端 monitor-panel 历史自动扫描网段 10000-19999
RESERVED_SCAN_PORT_START = 10000
RESERVED_SCAN_PORT_END = 19999

DEFAULT_INVENTORY_PATH = Path("/etc/lan-hub/inventory.json")
DEFAULT_DEVICES_PATH = Path("/etc/lan-hub/devices.yaml")
DEFAULT_DNSMASQ_LEASES_PATH = Path("/run/dnsmasq.leases")
DEFAULT_UPSNAP_URL = "http://127.0.0.1:8090"
DEFAULT_UPSNAP_PUBLIC_URL = "http://192.168.220.1:8090"
DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE = "/api/upsnap/wake/{upsnap_id}"
DEFAULT_SUBNET_CIDR = "192.168.220.0/24"
DEFAULT_WOL_BROADCAST_IP = "255.255.255.255"
DEFAULT_WOL_REPEAT = 3
DEFAULT_TAILSCALE_EXPECTED_VERSION = "1.106.6"

_TAILNET_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_HOSTNAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-")

# SD 卡零写放大约束：监控指标仅驻留内存 Ring Buffer
DEFAULT_METRICS_RETENTION_SEC = 3600
DEFAULT_METRICS_INTERVAL_SEC = 10
DEFAULT_PROCESS_TOP_N = 15
DEFAULT_TELEMETRY_TIMEOUT_SEC = 3.0
DEFAULT_PING_TIMEOUT_SEC = 5.0

# 云端 monitor-panel 双向联动默认全部关闭（未配置时保持纯内网离线零外网请求）
DEFAULT_NODE_ID = "dc-pi"
DEFAULT_CLOUD_PANEL_URL = ""
DEFAULT_CLOUD_HEALTHZ_URL = ""
DEFAULT_CLOUD_CHECK_INTERVAL_SEC = 60
DEFAULT_CLOUD_FAIL_THRESHOLD = 3
DEFAULT_CLOUD_ALERT_WEBHOOK_URL = ""
DEFAULT_CLOUD_INGEST_URL = ""
DEFAULT_CLOUD_INGEST_TOKEN = ""
DEFAULT_CLOUD_SYNC_INTERVAL_SEC = 300
DEFAULT_CLOUD_TIMEOUT_SEC = 5.0
DEFAULT_GPU_TEMP_WARN_C = 85.0
DEFAULT_DISK_WARN_PCT = 90.0


class ConfigError(ValueError):
    """配置缺失、越界或触发安全拒启条件时抛出。"""


def _parse_bool(raw: str, name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} 必须是布尔值（true/false），当前值：{raw!r}")


def _parse_int(raw: str, name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是整数，当前值：{raw!r}") from exc


def _parse_float(raw: str, name: str) -> float:
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是数值，当前值：{raw!r}") from exc


def validate_auth_mode(mode: str) -> str:
    """第一期仅支持纯内网免登录（none），为后续 Casdoor OIDC 接入保留边界。"""
    normalized = mode.strip().lower()
    if normalized == "none":
        return normalized
    if normalized == "casdoor":
        raise ConfigError(
            "Casdoor OIDC 鉴权尚未启用，第一期纯内网模式请保持 LAN_HUB_AUTH_MODE=none"
        )
    raise ConfigError(
        f"LAN_HUB_AUTH_MODE 第一期仅支持 'none'（后续规划对接 'casdoor'），当前值：{mode!r}"
    )


def validate_bind_port(port: int) -> int:
    """校验监听端口合法性，并拒绝落入 10000-19999 自动扫描端口段。"""
    if not (1 <= port <= 65535):
        raise ConfigError(f"LAN_HUB_PORT 必须在 1..65535 之间，当前值：{port}")
    if RESERVED_SCAN_PORT_START <= port <= RESERVED_SCAN_PORT_END:
        raise ConfigError(
            f"LAN_HUB_PORT={port} 落入保留扫描段 "
            f"{RESERVED_SCAN_PORT_START}-{RESERVED_SCAN_PORT_END}，请改用 8443 等独立端口"
        )
    return port


def validate_loopback_url(url: str, name: str = "LAN_HUB_UPSNAP_URL") -> str:
    """强制上游本地控制接口（如 UpSnap）仅允许绑定回环地址。"""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{name} 必须是合法的 http/https URL，当前值：{url!r}")
    host = parsed.hostname.strip().lower()
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ConfigError(f"{name} 仅允许回环地址，当前主机：{host!r}") from exc
        if not addr.is_loopback:
            raise ConfigError(f"{name} 仅允许回环地址，当前地址：{host!r}")
    return url.strip().rstrip("/")


def validate_wake_path_template(
    template: str,
    name: str = "LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE",
) -> str:
    """校验 UpSnap 唤醒路径模板：必须是站内相对路径且包含 {upsnap_id} 占位符。"""
    cleaned = template.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        raise ConfigError(f"{name} 必须是以单个 / 开头的相对路径，当前值：{template!r}")
    if "{upsnap_id}" not in cleaned:
        raise ConfigError(f"{name} 必须包含 {{upsnap_id}} 占位符，当前值：{template!r}")
    return cleaned


def validate_ipv4_address(value: str, name: str) -> str:
    """校验 IPv4 地址格式（如 WOL 广播地址）。"""
    cleaned = value.strip()
    try:
        ipaddress.IPv4Address(cleaned)
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是合法的 IPv4 地址，当前值：{value!r}") from exc
    return cleaned


def validate_internal_http_url(url: str, name: str = "LAN_HUB_UPSNAP_PUBLIC_URL") -> str:
    """校验供浏览器跳转的内网/Tailnet/回环 http(s) URL（允许非回环内网地址，拒绝公网 IP）。"""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{name} 必须是合法的 http/https URL，当前值：{url!r}")
    host = parsed.hostname.strip().lower()
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            if not host or host[0] in ".-" or not all(ch in _HOSTNAME_CHARS for ch in host):
                raise ConfigError(f"{name} 主机名非法：{host!r}")
        else:
            is_tailnet = isinstance(addr, ipaddress.IPv4Address) and addr in _TAILNET_IPV4_NET
            if not (addr.is_loopback or addr.is_private or addr.is_link_local or is_tailnet):
                raise ConfigError(f"{name} 仅允许内网/Tailnet/回环地址，当前地址：{host!r}")
    return cleaned.rstrip("/")


def validate_subnet_cidr(cidr: str, name: str = "LAN_HUB_SUBNET_CIDR") -> str:
    """校验合法 IPv4/IPv6 网段 CIDR。"""
    cleaned = cidr.strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是合法的 CIDR 网段，当前值：{cidr!r}") from exc
    return str(net)


def validate_wol_repeat(repeat: int, name: str = "LAN_HUB_WOL_REPEAT") -> int:
    """校验 WOL 魔术包重复发送帧数（1..5）。"""
    if not (1 <= repeat <= 5):
        raise ConfigError(f"{name} 必须在 1..5 之间，当前值：{repeat}")
    return repeat


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_ssh_known_hosts(path: str | Path | None) -> str | None:
    """校验只读 known_hosts 路径，防止 SSH 选项注入与控制字符。"""
    if path is None:
        return None
    cleaned = str(path).strip()
    if not cleaned:
        return None
    if _has_control_chars(str(path)):
        raise ConfigError("LAN_HUB_SSH_KNOWN_HOSTS 不能包含控制字符或换行")
    if cleaned.startswith("-"):
        raise ConfigError("LAN_HUB_SSH_KNOWN_HOSTS 不能以 '-' 开头")
    return cleaned


def validate_node_id(node_id: str, name: str = "LAN_HUB_NODE_ID") -> str:
    """校验节点标识：非空、长度 <=80、不含控制字符或换行。"""
    if _has_control_chars(node_id):
        raise ConfigError(f"{name} 不能包含控制字符或换行")
    cleaned = node_id.strip()
    if not cleaned:
        raise ConfigError(f"{name} 不能为空")
    if len(cleaned) > 80:
        raise ConfigError(f"{name} 长度不能超过 80，当前长度：{len(cleaned)}")
    return cleaned


def validate_optional_http_url(url: str, name: str) -> str:
    """校验可选的 http/https URL（空字符串视为未启用，非空须为合法 http/https 且无控制字符）。"""
    if _has_control_chars(url):
        raise ConfigError(f"{name} 不能包含控制字符或换行")
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{name} 必须是合法的 http/https URL")
    return cleaned.rstrip("/")


@dataclass(frozen=True, slots=True)
class HubConfig:
    """lan-hub 运行配置（第一期纯内网 HTTP 免登录，零自研账号/口令）。"""

    host: str = DEFAULT_BIND_HOST
    port: int = DEFAULT_BIND_PORT
    tls_enabled: bool = False
    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None
    auth_mode: str = DEFAULT_AUTH_MODE
    inventory_path: Path = DEFAULT_INVENTORY_PATH
    devices_path: Path = DEFAULT_DEVICES_PATH
    dnsmasq_leases_path: Path = DEFAULT_DNSMASQ_LEASES_PATH
    ssh_known_hosts: Path | None = None
    upsnap_url: str = DEFAULT_UPSNAP_URL
    upsnap_public_url: str = DEFAULT_UPSNAP_PUBLIC_URL
    upsnap_wake_path_template: str = DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE
    subnet_cidr: str = DEFAULT_SUBNET_CIDR
    wol_broadcast_ip: str = DEFAULT_WOL_BROADCAST_IP
    wol_repeat: int = DEFAULT_WOL_REPEAT
    tailscale_expected_version: str = DEFAULT_TAILSCALE_EXPECTED_VERSION
    metrics_retention_sec: int = DEFAULT_METRICS_RETENTION_SEC
    metrics_interval_sec: int = DEFAULT_METRICS_INTERVAL_SEC
    process_top_n: int = DEFAULT_PROCESS_TOP_N
    telemetry_timeout_sec: float = DEFAULT_TELEMETRY_TIMEOUT_SEC
    ping_timeout_sec: float = DEFAULT_PING_TIMEOUT_SEC
    node_id: str = DEFAULT_NODE_ID
    cloud_panel_url: str = DEFAULT_CLOUD_PANEL_URL
    cloud_healthz_url: str = DEFAULT_CLOUD_HEALTHZ_URL
    cloud_check_interval_sec: int = DEFAULT_CLOUD_CHECK_INTERVAL_SEC
    cloud_fail_threshold: int = DEFAULT_CLOUD_FAIL_THRESHOLD
    cloud_alert_webhook_url: str = field(default=DEFAULT_CLOUD_ALERT_WEBHOOK_URL, repr=False)
    cloud_ingest_url: str = DEFAULT_CLOUD_INGEST_URL
    cloud_ingest_token: str = field(default=DEFAULT_CLOUD_INGEST_TOKEN, repr=False)
    cloud_sync_interval_sec: int = DEFAULT_CLOUD_SYNC_INTERVAL_SEC
    cloud_timeout_sec: float = DEFAULT_CLOUD_TIMEOUT_SEC
    gpu_temp_warn_c: float = DEFAULT_GPU_TEMP_WARN_C
    disk_warn_pct: float = DEFAULT_DISK_WARN_PCT

    @property
    def cloud_bridge_enabled(self) -> bool:
        """是否启用云端探活或低频上报（仅配置外部跳转链接不算主动外发）。"""
        return bool(self.cloud_healthz_url or self.cloud_ingest_url)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> HubConfig:
        """从环境变量构造配置对象（调用方须再执行 validate() 校验安全边界）。"""
        env = os.environ if environ is None else environ
        cert_raw = env.get("LAN_HUB_TLS_CERT", "").strip()
        key_raw = env.get("LAN_HUB_TLS_KEY", "").strip()
        auth_raw = env["LAN_HUB_AUTH_MODE"] if "LAN_HUB_AUTH_MODE" in env else DEFAULT_AUTH_MODE
        public_url_raw = env.get("LAN_HUB_UPSNAP_PUBLIC_URL", DEFAULT_UPSNAP_PUBLIC_URL).strip()
        node_id_raw = env["LAN_HUB_NODE_ID"] if "LAN_HUB_NODE_ID" in env else DEFAULT_NODE_ID
        cloud_panel_raw = env.get("LAN_HUB_CLOUD_PANEL_URL", DEFAULT_CLOUD_PANEL_URL).strip()
        cloud_healthz_raw = env.get("LAN_HUB_CLOUD_HEALTHZ_URL", DEFAULT_CLOUD_HEALTHZ_URL).strip()
        cloud_webhook_raw = env.get(
            "LAN_HUB_CLOUD_ALERT_WEBHOOK_URL", DEFAULT_CLOUD_ALERT_WEBHOOK_URL
        ).strip()
        cloud_ingest_raw = env.get("LAN_HUB_CLOUD_INGEST_URL", DEFAULT_CLOUD_INGEST_URL).strip()
        cloud_token_raw = env.get("LAN_HUB_CLOUD_INGEST_TOKEN", DEFAULT_CLOUD_INGEST_TOKEN)
        return cls(
            host=env.get("LAN_HUB_HOST", DEFAULT_BIND_HOST).strip() or DEFAULT_BIND_HOST,
            port=_parse_int(env.get("LAN_HUB_PORT", str(DEFAULT_BIND_PORT)), "LAN_HUB_PORT"),
            tls_enabled=_parse_bool(env.get("LAN_HUB_TLS_ENABLED", "false"), "LAN_HUB_TLS_ENABLED"),
            tls_cert_path=Path(cert_raw) if cert_raw else None,
            tls_key_path=Path(key_raw) if key_raw else None,
            auth_mode=auth_raw,
            inventory_path=Path(
                env.get("LAN_HUB_INVENTORY_PATH", str(DEFAULT_INVENTORY_PATH)).strip()
            ),
            devices_path=Path(
                env.get("LAN_HUB_DEVICES_PATH", str(DEFAULT_DEVICES_PATH)).strip()
            ),
            dnsmasq_leases_path=Path(
                env.get("LAN_HUB_DNSMASQ_LEASES_PATH", str(DEFAULT_DNSMASQ_LEASES_PATH)).strip()
            ),
            ssh_known_hosts=(
                Path(known_hosts)
                if (known_hosts := validate_ssh_known_hosts(env.get("LAN_HUB_SSH_KNOWN_HOSTS")))
                else None
            ),
            upsnap_url=env.get("LAN_HUB_UPSNAP_URL", DEFAULT_UPSNAP_URL).strip(),
            upsnap_public_url=public_url_raw.rstrip("/"),
            upsnap_wake_path_template=(
                env.get(
                    "LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE",
                    DEFAULT_UPSNAP_WAKE_PATH_TEMPLATE,
                ).strip()
            ),
            subnet_cidr=env.get("LAN_HUB_SUBNET_CIDR", DEFAULT_SUBNET_CIDR).strip(),
            wol_broadcast_ip=(
                env.get("LAN_HUB_WOL_BROADCAST_IP", DEFAULT_WOL_BROADCAST_IP).strip()
            ),
            wol_repeat=_parse_int(
                env.get("LAN_HUB_WOL_REPEAT", str(DEFAULT_WOL_REPEAT)),
                "LAN_HUB_WOL_REPEAT",
            ),
            tailscale_expected_version=(
                env.get(
                    "LAN_HUB_TAILSCALE_EXPECTED_VERSION",
                    DEFAULT_TAILSCALE_EXPECTED_VERSION,
                ).strip()
            ),
            metrics_retention_sec=_parse_int(
                env.get("LAN_HUB_METRICS_RETENTION_SEC", str(DEFAULT_METRICS_RETENTION_SEC)),
                "LAN_HUB_METRICS_RETENTION_SEC",
            ),
            metrics_interval_sec=_parse_int(
                env.get("LAN_HUB_METRICS_INTERVAL_SEC", str(DEFAULT_METRICS_INTERVAL_SEC)),
                "LAN_HUB_METRICS_INTERVAL_SEC",
            ),
            process_top_n=_parse_int(
                env.get("LAN_HUB_PROCESS_TOP_N", str(DEFAULT_PROCESS_TOP_N)),
                "LAN_HUB_PROCESS_TOP_N",
            ),
            telemetry_timeout_sec=_parse_float(
                env.get("LAN_HUB_TELEMETRY_TIMEOUT_SEC", str(DEFAULT_TELEMETRY_TIMEOUT_SEC)),
                "LAN_HUB_TELEMETRY_TIMEOUT_SEC",
            ),
            ping_timeout_sec=_parse_float(
                env.get("LAN_HUB_PING_TIMEOUT_SEC", str(DEFAULT_PING_TIMEOUT_SEC)),
                "LAN_HUB_PING_TIMEOUT_SEC",
            ),
            node_id=node_id_raw,
            cloud_panel_url=cloud_panel_raw.rstrip("/"),
            cloud_healthz_url=cloud_healthz_raw,
            cloud_check_interval_sec=_parse_int(
                env.get("LAN_HUB_CLOUD_CHECK_INTERVAL_SEC", str(DEFAULT_CLOUD_CHECK_INTERVAL_SEC)),
                "LAN_HUB_CLOUD_CHECK_INTERVAL_SEC",
            ),
            cloud_fail_threshold=_parse_int(
                env.get("LAN_HUB_CLOUD_FAIL_THRESHOLD", str(DEFAULT_CLOUD_FAIL_THRESHOLD)),
                "LAN_HUB_CLOUD_FAIL_THRESHOLD",
            ),
            cloud_alert_webhook_url=cloud_webhook_raw,
            cloud_ingest_url=cloud_ingest_raw,
            cloud_ingest_token=cloud_token_raw,
            cloud_sync_interval_sec=_parse_int(
                env.get("LAN_HUB_CLOUD_SYNC_INTERVAL_SEC", str(DEFAULT_CLOUD_SYNC_INTERVAL_SEC)),
                "LAN_HUB_CLOUD_SYNC_INTERVAL_SEC",
            ),
            cloud_timeout_sec=_parse_float(
                env.get("LAN_HUB_CLOUD_TIMEOUT_SEC", str(DEFAULT_CLOUD_TIMEOUT_SEC)),
                "LAN_HUB_CLOUD_TIMEOUT_SEC",
            ),
            gpu_temp_warn_c=_parse_float(
                env.get("LAN_HUB_GPU_TEMP_WARN_C", str(DEFAULT_GPU_TEMP_WARN_C)),
                "LAN_HUB_GPU_TEMP_WARN_C",
            ),
            disk_warn_pct=_parse_float(
                env.get("LAN_HUB_DISK_WARN_PCT", str(DEFAULT_DISK_WARN_PCT)),
                "LAN_HUB_DISK_WARN_PCT",
            ),
        )

    def validate(self) -> None:
        """校验端口、鉴权模式、回环上游、TLS、采样/探测超时及云端桥接边界。"""
        validate_bind_port(self.port)
        validate_auth_mode(self.auth_mode)
        validate_loopback_url(self.upsnap_url)
        validate_ssh_known_hosts(self.ssh_known_hosts)
        validate_internal_http_url(self.upsnap_public_url)
        validate_wake_path_template(self.upsnap_wake_path_template)
        validate_subnet_cidr(self.subnet_cidr)
        validate_ipv4_address(self.wol_broadcast_ip, "LAN_HUB_WOL_BROADCAST_IP")
        validate_wol_repeat(self.wol_repeat)
        if self.metrics_interval_sec <= 0:
            raise ConfigError("LAN_HUB_METRICS_INTERVAL_SEC 必须大于 0")
        if self.metrics_retention_sec < self.metrics_interval_sec:
            raise ConfigError(
                "LAN_HUB_METRICS_RETENTION_SEC 不能小于 LAN_HUB_METRICS_INTERVAL_SEC"
            )
        if not (1 <= self.process_top_n <= 100):
            raise ConfigError(
                f"LAN_HUB_PROCESS_TOP_N 必须在 1..100 之间，当前值：{self.process_top_n}"
            )
        if not (0.0 < self.telemetry_timeout_sec <= 30.0):
            raise ConfigError(
                "LAN_HUB_TELEMETRY_TIMEOUT_SEC 必须在 (0, 30] 秒之间"
            )
        if not (0.0 < self.ping_timeout_sec <= 30.0):
            raise ConfigError(
                "LAN_HUB_PING_TIMEOUT_SEC 必须在 (0, 30] 秒之间"
            )
        if self.tls_enabled and (self.tls_cert_path is None or self.tls_key_path is None):
            raise ConfigError(
                "启用 TLS 时必须同时配置 LAN_HUB_TLS_CERT 与 LAN_HUB_TLS_KEY"
            )
        validate_node_id(self.node_id)
        validate_optional_http_url(self.cloud_panel_url, "LAN_HUB_CLOUD_PANEL_URL")
        validate_optional_http_url(self.cloud_healthz_url, "LAN_HUB_CLOUD_HEALTHZ_URL")
        validate_optional_http_url(self.cloud_alert_webhook_url, "LAN_HUB_CLOUD_ALERT_WEBHOOK_URL")
        ingest_url = validate_optional_http_url(self.cloud_ingest_url, "LAN_HUB_CLOUD_INGEST_URL")
        if _has_control_chars(self.cloud_ingest_token):
            raise ConfigError("LAN_HUB_CLOUD_INGEST_TOKEN 不能包含控制字符或换行")
        if ingest_url and not self.cloud_ingest_token.strip():
            raise ConfigError("配置 LAN_HUB_CLOUD_INGEST_URL 时必须同时提供非空 LAN_HUB_CLOUD_INGEST_TOKEN")
        if not (10 <= self.cloud_check_interval_sec <= 3600):
            raise ConfigError(
                f"LAN_HUB_CLOUD_CHECK_INTERVAL_SEC 必须在 10..3600 之间，当前值：{self.cloud_check_interval_sec}"
            )
        if not (1 <= self.cloud_fail_threshold <= 20):
            raise ConfigError(
                f"LAN_HUB_CLOUD_FAIL_THRESHOLD 必须在 1..20 之间，当前值：{self.cloud_fail_threshold}"
            )
        if not (30 <= self.cloud_sync_interval_sec <= 3600):
            raise ConfigError(
                f"LAN_HUB_CLOUD_SYNC_INTERVAL_SEC 必须在 30..3600 之间，当前值：{self.cloud_sync_interval_sec}"
            )
        if not (0.0 < self.cloud_timeout_sec <= 30.0):
            raise ConfigError("LAN_HUB_CLOUD_TIMEOUT_SEC 必须在 (0, 30] 秒之间")
        if not (0.0 < self.gpu_temp_warn_c <= 150.0):
            raise ConfigError("LAN_HUB_GPU_TEMP_WARN_C 必须在 (0, 150] 之间")
        if not (0.0 < self.disk_warn_pct <= 100.0):
            raise ConfigError("LAN_HUB_DISK_WARN_PCT 必须在 (0, 100] 之间")
