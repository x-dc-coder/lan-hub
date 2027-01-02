"""云端 monitor-panel 双向看门狗与低频摘要桥接（纯标准库、纯内存防抖、断外网静默降级）。"""

from __future__ import annotations

from collections.abc import Callable
import json
import logging
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from lan_hub.config import HubConfig
from lan_hub.devices import DeviceRecord

CloudHttpTransport = Callable[
    [str, str, dict[str, str], bytes | None, float],
    tuple[int, str],
]

_EVENT_TTL_SEC = 900
_GPU_CRIT_TEMP_C = 90.0
_DISK_CRIT_PCT = 95.0
_HEALTHY_CLOUD_MODES = frozenset({"live", "snapshot"})


def _default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_sec: float,
) -> tuple[int, str]:
    """纯标准库直连 HTTP 传输：绕过宿主机代理，限制读取上限。"""
    opener = build_opener(ProxyHandler({}))
    req = Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(64 * 1024).decode("utf-8", errors="replace")
            return int(resp.status), raw
    except HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", errors="replace")
        return int(exc.code), raw
    except URLError as exc:
        raise OSError(f"HTTP 请求失败：{exc.reason}") from exc


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num


def _has_collector_error(data: dict[str, Any]) -> str | None:
    """检查云端 /api/healthz 响应中的采集器降级信号（与 monitor-panel Scheduler.stats 契约对齐）。"""
    if data.get("collector_ok") is False or data.get("degraded") is True:
        return "云端采集器处于降级态"
    collectors = data.get("collectors")
    if isinstance(collectors, dict):
        bad_names: list[str] = []
        for name, item in collectors.items():
            if not isinstance(item, dict):
                continue
            if item.get("ok") is False:
                bad_names.append(str(name))
                continue
            consec_err = item.get("consecutive_errors")
            if isinstance(consec_err, (int, float)) and not isinstance(consec_err, bool) and consec_err >= 3:
                bad_names.append(str(name))
                continue
            last_err = item.get("last_error")
            if isinstance(last_err, str) and last_err.strip():
                bad_names.append(str(name))
                continue
            status = str(item.get("status") or "").strip().lower()
            if status in {"error", "failed", "degraded"}:
                bad_names.append(str(name))
        if bad_names:
            return f"云端采集器异常：{','.join(sorted(bad_names)[:4])}"
    return None


class CloudBridge:
    """云端外部看门狗 + 低频集群摘要与硬件越界事件上云桥接器。

    - 未配置 cloud_healthz_url 与 cloud_ingest_url 时彻底静默，零外网请求；
    - 全部状态与防抖标志纯内存维护，零 SQLite、零 SD 卡写放大；
    - 严禁在 snapshot() 或错误文案中暴露 cloud_ingest_token 或 cloud_alert_webhook_url。
    """

    def __init__(
        self,
        config: HubConfig,
        *,
        http_transport: CloudHttpTransport | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        logger: logging.Logger | None = None,
    ) -> None:
        self._config = config
        self._transport = _default_http_transport if http_transport is None else http_transport
        self._clock = clock
        self._monotonic = monotonic
        self._logger = logger

        self._lock = threading.Lock()
        self._status: str = "unconfigured"
        self._latency_ms: float | None = None
        self._cloud_mode: str | None = None
        self._cloud_version: str | None = None
        self._consecutive_failures: int = 0
        self._last_checked_at: float | None = None
        self._error: str | None = None

        self._last_ingest_at: float | None = None
        self._last_ingest_ok: bool | None = None
        self._last_ingest_error: str | None = None

        # 纯内存防抖与事件状态
        self._cloud_alert_firing: bool = False
        self._active_events: dict[str, dict[str, Any]] = {}

        # 独立节流时钟（首次 tick 立即执行）
        self._last_health_mono: float | None = None
        self._last_sync_mono: float | None = None

    @property
    def enabled(self) -> bool:
        return bool(self._config.cloud_healthz_url or self.ingest_enabled)

    @property
    def ingest_enabled(self) -> bool:
        return bool(self._config.cloud_ingest_url and self._config.cloud_ingest_token.strip())

    def snapshot(self) -> dict[str, Any]:
        """返回脱敏后的云端联动状态快照。"""
        with self._lock:
            return {
                "enabled": self.enabled,
                "status": self._status,
                "latency_ms": self._latency_ms,
                "cloud_mode": self._cloud_mode,
                "cloud_version": self._cloud_version,
                "consecutive_failures": self._consecutive_failures,
                "last_checked_at": self._last_checked_at,
                "error": self._error,
                "panel_url": self._config.cloud_panel_url,
                "ingest_enabled": self.ingest_enabled,
                "last_ingest_at": self._last_ingest_at,
                "last_ingest_ok": self._last_ingest_ok,
                "last_ingest_error": self._last_ingest_error,
            }

    def _send_alert_webhook(self, *, state: str, consecutive_failures: int, detail: str) -> None:
        webhook_url = self._config.cloud_alert_webhook_url.strip()
        if not webhook_url:
            return
        now = round(self._clock(), 3)
        if state == "firing":
            title = "云端 monitor-panel 失联告警"
            level = "crit"
            content = (
                f"[lan-hub 看门狗] 云端面板连续 {consecutive_failures} 次探活失败"
                f"（节点 {self._config.node_id}）：{detail}"
            )
        else:
            title = "云端 monitor-panel 已恢复"
            level = "info"
            content = (
                f"[lan-hub 看门狗] 云端面板探活已恢复正常"
                f"（节点 {self._config.node_id}）：{detail}"
            )
        payload = {
            "msgtype": "text",
            "text": {"content": content},
            "title": title,
            "body": content,
            "level": level,
            "state": state,
            "source": "lan_hub_watchdog",
            "node_id": self._config.node_id,
            "consecutive_failures": consecutive_failures,
            "ts": now,
        }
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            code, _ = self._transport(
                "POST",
                webhook_url,
                {"Content-Type": "application/json", "Accept": "application/json"},
                raw,
                float(self._config.cloud_timeout_sec),
            )
            if not (200 <= code < 300) and self._logger is not None:
                self._logger.warning("cloud_watchdog_webhook_failed: status=%s", code)
        except Exception as exc:  # noqa: BLE001
            # 断外网时静默降级，仅记录异常类名，严禁泄露 webhook URL
            if self._logger is not None:
                self._logger.warning(
                    "cloud_watchdog_webhook_error: %s",
                    type(exc).__name__,
                )
            return

    def check_cloud_health(self) -> dict[str, Any]:
        """(A) 外部自监控看门狗：探活云端 /api/healthz 并执行状态翻转防抖 Webhook。"""
        healthz_url = self._config.cloud_healthz_url.strip()
        if not healthz_url:
            return self.snapshot()

        started = self._monotonic()
        now = round(self._clock(), 3)
        status = "unreachable"
        cloud_mode: str | None = None
        cloud_version: str | None = None
        error_msg: str | None = None
        latency_ms: float | None = None

        try:
            code, body = self._transport(
                "GET",
                healthz_url,
                {"Accept": "application/json"},
                None,
                float(self._config.cloud_timeout_sec),
            )
            latency_ms = round(max(0.0, (self._monotonic() - started) * 1000.0), 1)
            if code != 200:
                error_msg = f"云端健康检查返回 HTTP {code}"
            else:
                try:
                    data = json.loads(body)
                except ValueError:
                    error_msg = "云端健康检查响应不是合法 JSON"
                else:
                    if not isinstance(data, dict) or data.get("ok") is not True:
                        error_msg = "云端健康检查 ok!=true"
                    else:
                        raw_mode = data.get("mode")
                        cloud_mode = str(raw_mode).strip() if raw_mode is not None else None
                        raw_ver = data.get("version")
                        cloud_version = str(raw_ver).strip() if raw_ver is not None else None
                        collector_err = _has_collector_error(data)
                        if cloud_mode not in _HEALTHY_CLOUD_MODES:
                            status = "degraded"
                            error_msg = f"云端运行模式异常：{cloud_mode or 'unknown'}"
                        elif collector_err is not None:
                            status = "degraded"
                            error_msg = collector_err
                        else:
                            status = "ok"
                            error_msg = None
        except Exception as exc:  # noqa: BLE001
            latency_ms = round(max(0.0, (self._monotonic() - started) * 1000.0), 1)
            error_msg = f"云端探活不可达：{type(exc).__name__}"

        webhook_action: tuple[str, int, str] | None = None
        with self._lock:
            self._last_checked_at = now
            self._latency_ms = latency_ms
            self._status = status
            if cloud_mode is not None:
                self._cloud_mode = cloud_mode
            if cloud_version is not None:
                self._cloud_version = cloud_version
            self._error = error_msg

            if status == "unreachable":
                self._consecutive_failures += 1
                if (
                    self._consecutive_failures >= self._config.cloud_fail_threshold
                    and not self._cloud_alert_firing
                ):
                    self._cloud_alert_firing = True
                    webhook_action = (
                        "firing",
                        self._consecutive_failures,
                        error_msg or "云端不可达",
                    )
            elif status == "ok":
                self._consecutive_failures = 0
                if self._cloud_alert_firing:
                    self._cloud_alert_firing = False
                    webhook_action = (
                        "ok",
                        0,
                        f"mode={cloud_mode or 'live'}, latency={latency_ms}ms",
                    )
            else:
                # degraded: 云端已恢复可达但处于降级态，重置失联计数并关闭先前的失联告警态
                self._consecutive_failures = 0
                if self._cloud_alert_firing:
                    self._cloud_alert_firing = False
                    webhook_action = (
                        "ok",
                        0,
                        f"已恢复可达（当前降级：{error_msg or 'degraded'}）",
                    )

        if webhook_action is not None:
            self._send_alert_webhook(
                state=webhook_action[0],
                consecutive_failures=webhook_action[1],
                detail=webhook_action[2],
            )
        return self.snapshot()

    def _build_lan_summary(
        self,
        devices: list[DeviceRecord],
        telemetry_nodes: list[dict[str, Any]],
        now: float,
    ) -> dict[str, Any]:
        devices_total = len(devices) if devices else len(telemetry_nodes)
        leases_active = sum(1 for d in devices if d.lease_state == "active")

        online_ids: set[str] = {d.device_id for d in devices if d.lease_state == "active"}
        gpu_nodes_online = 0
        max_gpu_temp: float | None = None
        max_vram_pct: float | None = None

        for node in telemetry_nodes:
            if not isinstance(node, dict) or node.get("status") != "ok":
                continue
            dev_id = str(node.get("device_id") or "")
            if dev_id:
                online_ids.add(dev_id)
            metrics = node.get("metrics")
            if not isinstance(metrics, dict):
                continue
            gpu = metrics.get("gpu")
            if isinstance(gpu, dict):
                gpu_nodes_online += 1
                temp_c = _to_float(gpu.get("temp_c"))
                if temp_c is not None and (max_gpu_temp is None or temp_c > max_gpu_temp):
                    max_gpu_temp = temp_c
                vram_pct = _to_float(gpu.get("vram_pct"))
                if vram_pct is None:
                    used = _to_float(gpu.get("vram_used_mb"))
                    total = _to_float(gpu.get("vram_total_mb"))
                    if used is not None and total is not None and total > 0:
                        vram_pct = (used / total) * 100.0
                if vram_pct is not None and (max_vram_pct is None or vram_pct > max_vram_pct):
                    max_vram_pct = vram_pct

        devices_online = len(online_ids)
        rounded_temp = round(max_gpu_temp, 1) if max_gpu_temp is not None else None
        rounded_vram = round(max_vram_pct, 1) if max_vram_pct is not None else None

        metrics_list: list[dict[str, Any]] = [
            {"name": "devices_total", "value": float(devices_total), "ts": now},
            {"name": "devices_online", "value": float(devices_online), "ts": now},
            {"name": "leases_active", "value": float(leases_active), "ts": now},
            {"name": "gpu_nodes_online", "value": float(gpu_nodes_online), "ts": now},
            {"name": "wan_ok", "value": 1.0, "ts": now},
        ]
        if rounded_temp is not None:
            metrics_list.append({"name": "max_gpu_temp_c", "value": rounded_temp, "ts": now})
        if rounded_vram is not None:
            metrics_list.append({"name": "max_vram_percent", "value": rounded_vram, "ts": now})

        payload = {
            "devices_total": devices_total,
            "devices_online": devices_online,
            "leases_active": leases_active,
            "gpu_nodes_online": gpu_nodes_online,
            "max_gpu_temp_c": rounded_temp,
            "max_vram_percent": rounded_vram,
            "wan_ok": 1,
            "updated_at": now,
        }
        return {
            "results": [
                {
                    "node_id": self._config.node_id,
                    "group": "lan_summary",
                    "metrics": metrics_list,
                    "payload": payload,
                }
            ]
        }

    def _build_hardware_events(
        self,
        telemetry_nodes: list[dict[str, Any]],
        now: float,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        """构建统一事件契约 v1 的硬件越界 firing/ok 事件，并返回待提交的新活跃事件表。"""
        with self._lock:
            previous_active = dict(self._active_events)

        next_active = dict(previous_active)
        events: list[dict[str, Any]] = []
        ts_int = int(now)

        for node in telemetry_nodes:
            if not isinstance(node, dict) or node.get("status") != "ok":
                continue
            dev_id = str(node.get("device_id") or "").strip()
            if not dev_id:
                continue
            name = str(node.get("name") or dev_id).strip()
            metrics = node.get("metrics")
            if not isinstance(metrics, dict):
                continue

            # 1. GPU 温度越界事件
            gpu = metrics.get("gpu")
            if isinstance(gpu, dict):
                temp_c = _to_float(gpu.get("temp_c"))
                if temp_c is not None:
                    rule_id = f"gpu-overtemp-{dev_id}"
                    if temp_c >= self._config.gpu_temp_warn_c:
                        severity = "crit" if temp_c >= _GPU_CRIT_TEMP_C else "warn"
                        ev = {
                            "schema_version": 1,
                            "event_id": f"{rule_id}:{ts_int}",
                            "source": "lan_hub",
                            "node_id": self._config.node_id,
                            "rule_id": rule_id,
                            "observed_at": now,
                            "severity": severity,
                            "state": "firing",
                            "summary": f"{name} GPU 温度 {temp_c:.1f}°C 超过阈值 {self._config.gpu_temp_warn_c:.1f}°C",
                            "ttl_sec": _EVENT_TTL_SEC,
                            "labels": {"device_id": dev_id, "metric": "gpu_temp_c"},
                            "evidence": f"temp_c={temp_c:.1f}, threshold={self._config.gpu_temp_warn_c:.1f}",
                        }
                        events.append(ev)
                        next_active[rule_id] = ev
                    elif rule_id in previous_active:
                        ev = {
                            "schema_version": 1,
                            "event_id": f"{rule_id}:ok:{ts_int}",
                            "source": "lan_hub",
                            "node_id": self._config.node_id,
                            "rule_id": rule_id,
                            "observed_at": now,
                            "severity": "info",
                            "state": "ok",
                            "summary": f"{name} GPU 温度已回落至 {temp_c:.1f}°C",
                            "ttl_sec": _EVENT_TTL_SEC,
                            "labels": {"device_id": dev_id, "metric": "gpu_temp_c"},
                            "evidence": f"temp_c={temp_c:.1f}",
                        }
                        events.append(ev)
                        next_active.pop(rule_id, None)

            # 2. 磁盘高占用事件
            disk_pct = _to_float(metrics.get("disk_used_pct"))
            if disk_pct is not None:
                rule_id = f"disk-high-{dev_id}"
                if disk_pct >= self._config.disk_warn_pct:
                    severity = "crit" if disk_pct >= _DISK_CRIT_PCT else "warn"
                    ev = {
                        "schema_version": 1,
                        "event_id": f"{rule_id}:{ts_int}",
                        "source": "lan_hub",
                        "node_id": self._config.node_id,
                        "rule_id": rule_id,
                        "observed_at": now,
                        "severity": severity,
                        "state": "firing",
                        "summary": f"{name} 磁盘占用 {disk_pct:.1f}% 超过阈值 {self._config.disk_warn_pct:.1f}%",
                        "ttl_sec": _EVENT_TTL_SEC,
                        "labels": {"device_id": dev_id, "metric": "disk_used_pct"},
                        "evidence": f"disk_used_pct={disk_pct:.1f}, threshold={self._config.disk_warn_pct:.1f}",
                    }
                    events.append(ev)
                    next_active[rule_id] = ev
                elif rule_id in previous_active:
                    ev = {
                        "schema_version": 1,
                        "event_id": f"{rule_id}:ok:{ts_int}",
                        "source": "lan_hub",
                        "node_id": self._config.node_id,
                        "rule_id": rule_id,
                        "observed_at": now,
                        "severity": "info",
                        "state": "ok",
                        "summary": f"{name} 磁盘占用已回落至 {disk_pct:.1f}%",
                        "ttl_sec": _EVENT_TTL_SEC,
                        "labels": {"device_id": dev_id, "metric": "disk_used_pct"},
                        "evidence": f"disk_used_pct={disk_pct:.1f}",
                    }
                    events.append(ev)
                    next_active.pop(rule_id, None)

        return events, next_active

    def sync_to_cloud(
        self,
        devices: list[DeviceRecord],
        telemetry_nodes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """(B) 低频向云端 /api/ingest 推送 lan_summary 摘要与硬件越界统一事件 v1。"""
        if not self.ingest_enabled:
            return self.snapshot()

        now = round(self._clock(), 3)
        ingest_url = self._config.cloud_ingest_url.strip()
        headers = {
            "Authorization": f"Bearer {self._config.cloud_ingest_token.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        summary_body = self._build_lan_summary(devices, telemetry_nodes, now)
        events, next_active = self._build_hardware_events(telemetry_nodes, now)

        ok = False
        error_msg: str | None = None
        try:
            raw_summary = json.dumps(
                summary_body, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            code, _ = self._transport(
                "POST",
                ingest_url,
                headers,
                raw_summary,
                float(self._config.cloud_timeout_sec),
            )
            if not (200 <= code < 300):
                error_msg = f"云端摘要上报返回 HTTP {code}"
            elif events:
                raw_events = json.dumps(
                    {"schema_version": 1, "events": events},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                ev_code, _ = self._transport(
                    "POST",
                    ingest_url,
                    headers,
                    raw_events,
                    float(self._config.cloud_timeout_sec),
                )
                if not (200 <= ev_code < 300):
                    error_msg = f"云端事件上报返回 HTTP {ev_code}"
                else:
                    ok = True
            else:
                ok = True
        except Exception as exc:  # noqa: BLE001
            error_msg = f"云端上报网络失败：{type(exc).__name__}"

        with self._lock:
            self._last_ingest_at = now
            self._last_ingest_ok = ok
            self._last_ingest_error = error_msg
            if ok:
                self._active_events = next_active

        return self.snapshot()

    def tick(
        self,
        devices_provider: Callable[[], list[DeviceRecord]],
        telemetry_provider: Callable[[], list[dict[str, Any]]],
    ) -> dict[str, Any]:
        """按配置节拍非阻塞推进探活（60s）与摘要上报（300s）。"""
        if not self.enabled:
            return self.snapshot()

        now_mono = self._monotonic()
        if self._config.cloud_healthz_url.strip():
            due_health = (
                self._last_health_mono is None
                or (now_mono - self._last_health_mono) >= float(self._config.cloud_check_interval_sec)
            )
            if due_health:
                self._last_health_mono = now_mono
                self.check_cloud_health()

        if self.ingest_enabled:
            now_mono = self._monotonic()
            due_sync = (
                self._last_sync_mono is None
                or (now_mono - self._last_sync_mono) >= float(self._config.cloud_sync_interval_sec)
            )
            if due_sync:
                self._last_sync_mono = now_mono
                devices = devices_provider()
                nodes = telemetry_provider()
                self.sync_to_cloud(devices, nodes)

        return self.snapshot()
