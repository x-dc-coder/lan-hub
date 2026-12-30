"""多主机资源与进程只读采集聚合器（纯标准库、纯内存 TTL 缓存、零落盘）。"""

from __future__ import annotations

from collections.abc import Callable
import ipaddress
import json
import re
import subprocess
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import ProxyHandler, Request, build_opener

from lan_hub.config import DEFAULT_PROCESS_TOP_N, DEFAULT_TELEMETRY_TIMEOUT_SEC
from lan_hub.devices import DeviceRecord
from lan_hub.metrics import HostMetricsCollector, collect_top_processes

HttpGetTransport = Callable[[str, float], tuple[int, str]]
SshRunner = Callable[[list[str], float], tuple[int, str, str]]
HostMetricsFn = Callable[[], dict[str, Any]]
ProcessListFn = Callable[[int], list[dict[str, Any]]]

_TAILNET_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")

# 远端固定只读采集脚本（绝不拼接任何用户输入）
_SSH_READONLY_PROBE_CMD = (
    "python3 -c \"import json,shutil;"
    "l=open('/proc/loadavg').read().split();"
    "m={k.strip():int(v.split()[0]) for k,v in (x.split(':',1) for x in open('/proc/meminfo') if ':' in x)};"
    "tot=m.get('MemTotal',0);avail=m.get('MemAvailable',m.get('MemFree',0));"
    "d=shutil.disk_usage('/');"
    "print(json.dumps({'load_1m':float(l[0]),'load_5m':float(l[1]),'load_15m':float(l[2]),"
    "'mem_total_mb':round(tot/1024,1),'mem_used_mb':round(max(0,tot-avail)/1024,1),"
    "'mem_used_pct':round(max(0,tot-avail)/tot*100,1) if tot else None,"
    "'disk_used_pct':round(d.used/d.total*100,1) if d.total else None,"
    "'disk_free_gb':round(d.free/1073741824,2),'processes':[]}))\""
)


def _is_internal_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _TAILNET_IPV4_NET:
        return True
    return False


def validate_telemetry_url(url: str) -> str:
    """校验只读遥测 URL：仅允许内网/Tailnet/回环地址，严禁访问 :18020/v1/* 推理接口。"""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("telemetry_url 不能为空")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"telemetry_url 必须是合法的 http/https URL：{cleaned!r}")
    if parsed.port == 18020 and parsed.path.startswith("/v1"):
        raise ValueError("严禁采集推理接口 :18020/v1/*，请改用轻量只读状态端点（如 :18025/api/status）")

    host = parsed.hostname.strip().lower()
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            if not _HOSTNAME_RE.match(host):
                raise ValueError(f"telemetry_url 主机名非法：{host!r}")
        else:
            if not _is_internal_ip(addr):
                raise ValueError(f"telemetry_url 仅允许内网/Tailnet/回环 IP：{host!r}")
    return cleaned


def validate_ssh_target(target: str) -> str:
    """校验 SSH 目标（user@host 或 host），拒绝以 - 开头或含 shell 元字符。"""
    cleaned = target.strip()
    if not cleaned or not _SSH_TARGET_RE.match(cleaned):
        raise ValueError(f"ssh_target 格式非法或存在注入风险：{target!r}")
    return cleaned


def _default_http_get(url: str, timeout_sec: float) -> tuple[int, str]:
    # 绕过宿主机代理，确保直连内网/Tailnet 地址
    opener = build_opener(ProxyHandler({}))
    req = Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            return int(resp.status), body
    except HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")
        return int(exc.code), body
    except URLError as exc:
        raise OSError(f"HTTP 连接失败：{exc.reason}") from exc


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


def _normalize_metrics_dict(payload: dict[str, Any]) -> dict[str, Any]:
    source = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else payload
    keys = (
        "cpu_pct",
        "load_1m",
        "load_5m",
        "load_15m",
        "uptime_sec",
        "mem_total_mb",
        "mem_used_mb",
        "mem_available_mb",
        "mem_used_pct",
        "disk_used_pct",
        "disk_free_gb",
    )
    out: dict[str, Any] = {}
    for key in keys:
        if key in source:
            out[key] = source[key]
    return out


def _normalize_processes_list(payload: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    raw_list = payload.get("processes")
    if not isinstance(raw_list, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("pid", 0))
        except (TypeError, ValueError):
            pid = 0
        try:
            rss_mb = round(float(item.get("rss_mb", 0.0)), 1)
        except (TypeError, ValueError):
            rss_mb = 0.0
        try:
            threads = int(item.get("threads", 1))
        except (TypeError, ValueError):
            threads = 1
        out.append(
            {
                "pid": pid,
                "name": str(item.get("name") or f"pid-{pid}"),
                "state": str(item.get("state") or "?")[:1],
                "rss_mb": rss_mb,
                "threads": max(0, threads),
            }
        )
    out.sort(key=lambda p: (-p["rss_mb"], p["pid"]))
    return out[: max(1, limit)]


class TelemetryCollector:
    """支持 local / http_json / ssh_readonly / none 的纯内存多主机采集聚合器。"""

    def __init__(
        self,
        *,
        host_metrics_collector: HostMetricsFn | None = None,
        process_collector: ProcessListFn | None = None,
        http_transport: HttpGetTransport | None = None,
        ssh_runner: SshRunner | None = None,
        process_top_n: int = DEFAULT_PROCESS_TOP_N,
        timeout_sec: float = DEFAULT_TELEMETRY_TIMEOUT_SEC,
        cache_ttl_sec: float = 5.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._host_metrics = (
            HostMetricsCollector() if host_metrics_collector is None else host_metrics_collector
        )
        self._process_collector = (
            (lambda limit: collect_top_processes(limit=limit))
            if process_collector is None
            else process_collector
        )
        self._http_transport = _default_http_get if http_transport is None else http_transport
        self._ssh_runner = _default_ssh_runner if ssh_runner is None else ssh_runner
        self._process_top_n = max(1, int(process_top_n))
        self._timeout_sec = float(timeout_sec)
        self._cache_ttl_sec = max(0.0, float(cache_ttl_sec))
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def _local_virtual_device(self) -> DeviceRecord:
        return DeviceRecord(
            device_id="local",
            name="本机 (dc-pi)",
            role="router",
            ip=None,
            mac=None,
            tailnet_ip=None,
            source="local",
            lease_state="unknown",
            capabilities=("monitor",),
            telemetry_mode="local",
        )

    def _collect_uncached(self, device: DeviceRecord) -> dict[str, Any]:
        mode = device.telemetry_mode or "none"
        now = round(self._clock(), 3)
        base: dict[str, Any] = {
            "device_id": device.device_id,
            "name": device.name,
            "role": device.role,
            "ip": device.ip,
            "tailnet_ip": device.tailnet_ip,
            "mode": mode,
            "collected_at": now,
            "status": "unconfigured",
            "error": None,
            "metrics": None,
            "processes": [],
        }

        if mode == "none":
            return base

        if mode == "local":
            try:
                metrics = self._host_metrics()
                processes = self._process_collector(self._process_top_n)
            except Exception as exc:  # noqa: BLE001
                base["status"] = "unreachable"
                base["error"] = f"本机采集失败：{exc}"
                return base
            base["status"] = "ok"
            base["metrics"] = metrics
            base["processes"] = processes
            return base

        if mode == "http_json":
            if not device.telemetry_url:
                base["status"] = "unconfigured"
                base["error"] = "缺少 telemetry_url"
                return base
            try:
                url = validate_telemetry_url(device.telemetry_url)
                status_code, body = self._http_transport(url, self._timeout_sec)
            except ValueError as exc:
                base["status"] = "unreachable"
                base["error"] = str(exc)
                return base
            except OSError as exc:
                base["status"] = "unreachable"
                base["error"] = f"HTTP 采集失败：{exc}"
                return base
            if not (200 <= status_code < 300):
                base["status"] = "unreachable"
                base["error"] = f"HTTP 采集返回非 2xx：{status_code}"
                return base
            try:
                payload = json.loads(body)
            except ValueError:
                base["status"] = "unreachable"
                base["error"] = "遥测端点返回的不是合法 JSON"
                return base
            if not isinstance(payload, dict):
                base["status"] = "unreachable"
                base["error"] = "遥测端点 JSON 根结构必须是对象"
                return base
            base["status"] = "ok"
            base["metrics"] = _normalize_metrics_dict(payload)
            base["processes"] = _normalize_processes_list(payload, self._process_top_n)
            return base

        if mode == "ssh_readonly":
            if not device.ssh_target:
                base["status"] = "unconfigured"
                base["error"] = "缺少 ssh_target"
                return base
            try:
                target = validate_ssh_target(device.ssh_target)
            except ValueError as exc:
                base["status"] = "unreachable"
                base["error"] = str(exc)
                return base

            connect_timeout = max(1, int(self._timeout_sec))
            cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                f"ConnectTimeout={connect_timeout}",
                target,
                _SSH_READONLY_PROBE_CMD,
            ]
            try:
                code, stdout, stderr = self._ssh_runner(cmd, self._timeout_sec)
            except FileNotFoundError:
                base["status"] = "unreachable"
                base["error"] = "未找到 ssh 可执行文件"
                return base
            except subprocess.TimeoutExpired:
                base["status"] = "unreachable"
                base["error"] = f"SSH 只读采集超时（>{self._timeout_sec}s）"
                return base
            except OSError as exc:
                base["status"] = "unreachable"
                base["error"] = f"SSH 采集失败：{exc}"
                return base

            if code != 0:
                detail = (stderr or stdout).strip()[:160] or f"退出码 {code}"
                base["status"] = "unreachable"
                base["error"] = f"SSH 返回异常：{detail}"
                return base
            try:
                payload = json.loads(stdout)
            except ValueError:
                base["status"] = "unreachable"
                base["error"] = "SSH 只读输出不是合法 JSON"
                return base
            if not isinstance(payload, dict):
                base["status"] = "unreachable"
                base["error"] = "SSH 只读输出根结构非法"
                return base
            base["status"] = "ok"
            base["metrics"] = _normalize_metrics_dict(payload)
            base["processes"] = _normalize_processes_list(payload, self._process_top_n)
            return base

        base["status"] = "unconfigured"
        return base

    def collect_device(self, device: DeviceRecord) -> dict[str, Any]:
        """采集单个设备快照（支持短 TTL 纯内存缓存）。"""
        now = self._clock()
        if self._cache_ttl_sec > 0:
            with self._cache_lock:
                cached = self._cache.get(device.device_id)
                if cached is not None and (now - cached[0]) < self._cache_ttl_sec:
                    return dict(cached[1])
        result = self._collect_uncached(device)
        if self._cache_ttl_sec > 0:
            with self._cache_lock:
                self._cache[device.device_id] = (now, result)
        return dict(result)

    def collect_all(self, devices: list[DeviceRecord]) -> list[dict[str, Any]]:
        """聚合全部受管主机快照；若未显式配置 local 节点，自动注入本机 local。"""
        has_local = any(dev.telemetry_mode == "local" for dev in devices)
        targets = devices if has_local else [self._local_virtual_device(), *devices]
        return [self.collect_device(dev) for dev in targets]

    def collect_by_id(self, device_id: str, devices: list[DeviceRecord]) -> dict[str, Any] | None:
        """按 device_id 采集单个主机快照；支持虚拟 ID 'local'。"""
        for dev in devices:
            if dev.device_id == device_id:
                return self.collect_device(dev)
        if device_id == "local":
            return self.collect_device(self._local_virtual_device())
        return None
