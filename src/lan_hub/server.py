"""纯标准库 HTTP/SSE 服务端：第一期纯内网免登录三大核心能力与离线控制台。"""

from __future__ import annotations

from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import logging
from pathlib import Path
import signal
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from lan_hub.actions import ActionError, UpSnapClient, shutdown_device
from lan_hub.cloud_bridge import CloudBridge
from lan_hub.config import HubConfig
from lan_hub.devices import DeviceRecord, load_device_records, normalize_shutdown_mode
from lan_hub.metrics import HostMetricsCollector, RingBuffer, format_sse_event
from lan_hub.tailnet import TailnetClient, diagnose_lan_tailnet
from lan_hub.telemetry import TelemetryCollector

APP_VERSION = "0.1.0"
_MAX_JSON_BODY_BYTES = 64 * 1024
_STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"

MetricsCollector = Callable[[], dict[str, Any]]


def _build_default_logger() -> logging.Logger:
    logger = logging.getLogger("lan_hub")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


class LanHubState:
    """运行期共享状态容器（纯内存缓冲、无 SQLite、无自研账号状态）。"""

    def __init__(
        self,
        config: HubConfig,
        *,
        upsnap_client: UpSnapClient | None = None,
        tailnet_client: TailnetClient | None = None,
        metrics_collector: MetricsCollector | None = None,
        telemetry_collector: TelemetryCollector | None = None,
        cloud_bridge: CloudBridge | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        logger: logging.Logger | None = None,
    ) -> None:
        config.validate()

        self.config = config
        self.clock = clock
        self.monotonic = monotonic
        self.started_at = monotonic()
        self.logger = _build_default_logger() if logger is None else logger
        self.metrics_buffer: RingBuffer[dict[str, Any]] = RingBuffer.from_retention(
            config.metrics_retention_sec,
            config.metrics_interval_sec,
        )
        self.upsnap_client = (
            UpSnapClient(
                config.upsnap_url,
                wake_path_template=config.upsnap_wake_path_template,
                ssh_known_hosts=(
                    str(config.ssh_known_hosts) if config.ssh_known_hosts is not None else None
                ),
            )
            if upsnap_client is None
            else upsnap_client
        )
        self.tailnet_client = (
            TailnetClient(
                expected_version=config.tailscale_expected_version,
                ping_timeout_sec=config.ping_timeout_sec,
                cache_ttl_sec=5.0,
                clock=clock,
            )
            if tailnet_client is None
            else tailnet_client
        )
        self.metrics_collector = (
            HostMetricsCollector(clock=clock)
            if metrics_collector is None
            else metrics_collector
        )
        telemetry_cache_ttl = max(20.0, float(config.metrics_interval_sec) * 2.5)
        self.telemetry_collector = (
            TelemetryCollector(
                host_metrics_collector=self._latest_or_record_metrics,
                process_top_n=config.process_top_n,
                timeout_sec=config.telemetry_timeout_sec,
                cache_ttl_sec=telemetry_cache_ttl,
                ssh_known_hosts=(
                    str(config.ssh_known_hosts) if config.ssh_known_hosts is not None else None
                ),
                clock=clock,
            )
            if telemetry_collector is None
            else telemetry_collector
        )
        self.cloud_bridge = (
            CloudBridge(
                config,
                clock=clock,
                monotonic=monotonic,
                logger=self.logger,
            )
            if cloud_bridge is None
            else cloud_bridge
        )
        self.stop_event = threading.Event()
        self.sample_cond = threading.Condition()
        self._sample_seq = 0
        self._index_html = _STATIC_INDEX_PATH.read_bytes()

    @property
    def index_html(self) -> bytes:
        return self._index_html

    def audit(self, event: str, **fields: Any) -> None:
        """低频结构化审计日志（仅记录控制动作与启停事件）。"""
        payload = {"audit": event, **fields}
        self.logger.info(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))

    def load_devices(self) -> tuple[list[DeviceRecord], bool, list[str]]:
        return load_device_records(
            self.config.inventory_path,
            self.config.devices_path,
            self.config.dnsmasq_leases_path,
            clock=self.clock,
        )

    def find_device(self, device_id: str) -> DeviceRecord | None:
        records, _, _ = self.load_devices()
        for record in records:
            if record.device_id == device_id:
                return record
        return None

    def _latest_or_record_metrics(self) -> dict[str, Any]:
        """优先复用 metrics_buffer 最新采样，避免与 _sampler_loop 双采 /proc/stat 导致 CPU% 锯齿。"""
        latest = self.metrics_buffer.latest()
        if latest is not None:
            return dict(latest)
        return self.record_sample()

    def record_sample(self) -> dict[str, Any]:
        sample = self.metrics_collector()
        self.metrics_buffer.append(sample)
        with self.sample_cond:
            self._sample_seq += 1
            self.sample_cond.notify_all()
        return sample

    @property
    def sample_seq(self) -> int:
        with self.sample_cond:
            return self._sample_seq

    def wait_for_next_sample(
        self,
        last_seq: int,
        timeout_sec: float,
    ) -> tuple[int, dict[str, Any] | None]:
        with self.sample_cond:
            if self._sample_seq <= last_seq and not self.stop_event.is_set():
                self.sample_cond.wait(timeout=timeout_sec)
            seq = self._sample_seq
            if seq > last_seq:
                return seq, self.metrics_buffer.latest()
            return seq, None


class LanHubHTTPServer(ThreadingHTTPServer):
    """多线程 HTTP/HTTPS 服务端（关闭时立即释放端口与工作线程）。"""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        state: LanHubState,
    ) -> None:
        self.state = state
        super().__init__(server_address, handler_class)


class LanHubHandler(BaseHTTPRequestHandler):
    """第一期 REST / SSE 请求处理器，免登录直开、禁用逐请求 access log。"""

    server: LanHubHTTPServer
    protocol_version = "HTTP/1.1"
    wbufsize = -1

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, ValueError):
            pass

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # SD 卡零写放大约束：禁用常规 HTTP 访问日志
        return

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        self.server.state.logger.error("http_error: " + (format % args))

    def _security_headers(self) -> list[tuple[str, str]]:
        return [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store"),
            ("X-Lan-Hub-Auth-Mode", self.server.state.config.auth_mode),
        ]

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in self._security_headers():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(
            status,
            raw,
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len == "0":
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length < 0 or length > _MAX_JSON_BODY_BYTES:
            return None
        data = self.rfile.read(length)
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        state = self.server.state

        if path == "/" or path == "/index.html":
            self._send_bytes(
                HTTPStatus.OK,
                state.index_html,
                "text/html; charset=utf-8",
            )
            return

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            for k, v in self._security_headers():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.flush()
            return

        if path == "/healthz":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version": APP_VERSION,
                    "mode": "lan-only",
                    "auth_mode": state.config.auth_mode,
                    "uptime_sec": round(max(0.0, state.monotonic() - state.started_at), 2),
                    "metrics_points": len(state.metrics_buffer),
                    "metrics_capacity": state.metrics_buffer.capacity,
                    "tls_enabled": state.config.tls_enabled,
                },
            )
            return

        if path == "/api/v1/ui-config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "version": APP_VERSION,
                    "subnet_cidr": state.config.subnet_cidr,
                    "upsnap_public_url": state.config.upsnap_public_url,
                    "wol_broadcast_ip": state.config.wol_broadcast_ip,
                    "wol_repeat": state.config.wol_repeat,
                    "auth_mode": state.config.auth_mode,
                    "metrics_interval_sec": state.config.metrics_interval_sec,
                    "cloud_panel_url": state.config.cloud_panel_url,
                    "cloud_bridge_enabled": state.cloud_bridge.enabled,
                },
            )
            return

        if path == "/api/v1/cloud/status":
            self._send_json(HTTPStatus.OK, state.cloud_bridge.snapshot())
            return

        if path == "/api/v1/devices":
            records, lease_ok, warnings = state.load_devices()
            self._send_json(
                HTTPStatus.OK,
                {
                    "devices": [r.to_dict() for r in records],
                    "lease_file_available": lease_ok,
                    "warnings": warnings,
                },
            )
            return

        if path == "/api/v1/nodes/telemetry":
            records, _, warnings = state.load_devices()
            nodes = state.telemetry_collector.collect_all(records)
            self._send_json(
                HTTPStatus.OK,
                {
                    "nodes": nodes,
                    "warnings": warnings,
                },
            )
            return

        if path.startswith("/api/v1/nodes/") and path.endswith("/telemetry"):
            raw_id = path[len("/api/v1/nodes/") : -len("/telemetry")].strip("/")
            node_id = unquote(raw_id)
            if not node_id:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
                return
            records, _, _ = state.load_devices()
            snapshot = state.telemetry_collector.collect_by_id(node_id, records)
            if snapshot is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"未找到节点：{node_id}"})
                return
            self._send_json(HTTPStatus.OK, snapshot)
            return

        if path == "/api/v1/tailnet/status":
            ts_status = dict(state.tailnet_client.get_status())
            records, _, _ = state.load_devices()
            nodes = state.telemetry_collector.collect_all(records)
            ts_status["diagnostics"] = diagnose_lan_tailnet(records, nodes, ts_status)
            self._send_json(HTTPStatus.OK, ts_status)
            return

        if path == "/api/v1/metrics/recent":
            self._send_json(
                HTTPStatus.OK,
                {
                    "interval_sec": state.config.metrics_interval_sec,
                    "capacity": state.metrics_buffer.capacity,
                    "points": state.metrics_buffer.snapshot(),
                },
            )
            return

        if path == "/api/v1/metrics/stream":
            self._handle_metrics_stream(query)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/v1/devices/") and path.endswith("/wake"):
            raw_id = path[len("/api/v1/devices/") : -len("/wake")].strip("/")
            device_id = unquote(raw_id)
            self._handle_wake(device_id)
            return

        if path.startswith("/api/v1/devices/") and path.endswith("/shutdown"):
            raw_id = path[len("/api/v1/devices/") : -len("/shutdown")].strip("/")
            device_id = unquote(raw_id)
            self._handle_shutdown(device_id)
            return

        if path == "/api/v1/tailnet/ping":
            self._handle_tailnet_ping()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})

    def _handle_wake(self, device_id: str) -> None:
        state = self.server.state
        client_ip = self.client_address[0] if self.client_address else "unknown"
        device = state.find_device(device_id)
        if device is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"未找到设备：{device_id}"})
            return
        try:
            wake_fn = state.upsnap_client.wake_device
            try:
                params = inspect.signature(wake_fn).parameters.values()
                supports_repeat = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "repeat" for p in params
                )
            except (TypeError, ValueError):
                supports_repeat = False
            if supports_repeat:
                result = wake_fn(
                    device,
                    broadcast_ip=state.config.wol_broadcast_ip,
                    repeat=state.config.wol_repeat,
                )
            else:
                result = wake_fn(
                    device,
                    broadcast_ip=state.config.wol_broadcast_ip,
                )
        except ActionError as exc:
            state.audit(
                "wake_failed",
                device_id=device_id,
                client_ip=client_ip,
                error=str(exc),
            )
            self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        state.audit(
            "wake_succeeded",
            device_id=device_id,
            client_ip=client_ip,
            method=result.get("method"),
        )
        self._send_json(HTTPStatus.OK, result)

    def _handle_shutdown(self, device_id: str) -> None:
        state = self.server.state
        client_ip = self.client_address[0] if self.client_address else "unknown"
        body = self._read_json_body()
        if body is None or body.get("confirm") is not True:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "关机操作必须提交 JSON {\"confirm\": true}"},
            )
            return
        device = state.find_device(device_id)
        if device is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"未找到设备：{device_id}"})
            return
        mode = normalize_shutdown_mode(device.shutdown_mode)
        if "shutdown" not in device.capabilities or mode == "none":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": f"设备 {device_id} 未启用受控关机能力"},
            )
            return
        try:
            shutdown_fn = getattr(state.upsnap_client, "shutdown_device", None)
            if callable(shutdown_fn):
                result = shutdown_fn(device)
            else:
                result = shutdown_device(
                    device,
                    upsnap_base_url=state.config.upsnap_url,
                    ssh_known_hosts=(
                        str(state.config.ssh_known_hosts)
                        if state.config.ssh_known_hosts is not None
                        else None
                    ),
                )
        except ActionError as exc:
            state.audit(
                "shutdown_failed",
                device_id=device_id,
                client_ip=client_ip,
                error=str(exc),
            )
            self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        state.audit(
            "shutdown_succeeded",
            device_id=device_id,
            client_ip=client_ip,
            method=result.get("method"),
        )
        self._send_json(HTTPStatus.OK, result)

    def _handle_tailnet_ping(self) -> None:
        state = self.server.state
        body = self._read_json_body()
        if body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "请求体必须是合法 JSON"})
            return
        target = body.get("target")
        count = body.get("count", 3)
        if not isinstance(target, str):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target 必须是合法 IP 或主机名"})
            return
        try:
            result = state.tailnet_client.ping_peer(target, count=count)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_metrics_stream(self, query: dict[str, list[str]]) -> None:
        state = self.server.state
        max_events: int | None = None
        raw_max = query.get("max_events", [None])[0]
        if raw_max is not None:
            try:
                parsed_max = int(raw_max)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "max_events 必须是正整数"})
                return
            if parsed_max <= 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "max_events 必须大于 0"})
                return
            max_events = parsed_max

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        for k, v in self._security_headers():
            if k != "Cache-Control":
                self.send_header(k, v)
        self.end_headers()

        sent = 0
        last_seq = state.sample_seq
        try:
            snapshot_payload = {
                "interval_sec": state.config.metrics_interval_sec,
                "points": state.metrics_buffer.snapshot(),
            }
            self.wfile.write(
                format_sse_event("snapshot", snapshot_payload, event_id=last_seq).encode("utf-8")
            )
            self.wfile.flush()
            sent += 1

            while not state.stop_event.is_set() and (max_events is None or sent < max_events):
                new_seq, latest = state.wait_for_next_sample(
                    last_seq,
                    timeout_sec=max(1.0, float(state.config.metrics_interval_sec)),
                )
                if state.stop_event.is_set():
                    break
                if latest is not None and new_seq > last_seq:
                    last_seq = new_seq
                    frame = format_sse_event("metric", latest, event_id=last_seq)
                else:
                    frame = ": heartbeat\n\n"
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
                if latest is not None:
                    sent += 1
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


class LanHubService:
    """封装服务端生命周期、可选 TLS 与后台采样线程。"""

    def __init__(
        self,
        config: HubConfig,
        *,
        upsnap_client: UpSnapClient | None = None,
        tailnet_client: TailnetClient | None = None,
        metrics_collector: MetricsCollector | None = None,
        telemetry_collector: TelemetryCollector | None = None,
        cloud_bridge: CloudBridge | None = None,
        logger: logging.Logger | None = None,
        start_sampler: bool = True,
    ) -> None:
        self.state = LanHubState(
            config,
            upsnap_client=upsnap_client,
            tailnet_client=tailnet_client,
            metrics_collector=metrics_collector,
            telemetry_collector=telemetry_collector,
            cloud_bridge=cloud_bridge,
            logger=logger,
        )
        self.httpd = LanHubHTTPServer((config.host, config.port), LanHubHandler, self.state)
        if config.tls_enabled:
            assert config.tls_cert_path is not None and config.tls_key_path is not None
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(
                certfile=str(config.tls_cert_path),
                keyfile=str(config.tls_key_path),
            )
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)

        self._start_sampler = start_sampler
        self._server_thread: threading.Thread | None = None
        self._sampler_thread: threading.Thread | None = None
        self._cloud_thread: threading.Thread | None = None
        self._stopped = False

    @property
    def server_address(self) -> tuple[str, int]:
        host, port = self.httpd.server_address[:2]
        return str(host), int(port)

    def sample_once(self) -> dict[str, Any]:
        return self.state.record_sample()

    def _sampler_loop(self) -> None:
        interval = max(1.0, float(self.state.config.metrics_interval_sec))
        while not self.state.stop_event.is_set():
            try:
                self.state.record_sample()
            except Exception as exc:  # noqa: BLE001
                self.state.logger.error(f"metrics_sampler_error: {exc}")
            try:
                if not self.state.stop_event.is_set():
                    records, _, _ = self.state.load_devices()
                    collect_all_fn = self.state.telemetry_collector.collect_all
                    try:
                        params = inspect.signature(collect_all_fn).parameters.values()
                        supports_force = any(
                            p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "force_refresh"
                            for p in params
                        )
                    except (TypeError, ValueError):
                        supports_force = False
                    if supports_force:
                        collect_all_fn(records, force_refresh=True)
                    else:
                        collect_all_fn(records)
            except Exception as exc:  # noqa: BLE001
                self.state.logger.error(f"telemetry_sampler_error: {exc}")
            try:
                if not self.state.stop_event.is_set():
                    get_status_fn = self.state.tailnet_client.get_status
                    try:
                        ts_params = inspect.signature(get_status_fn).parameters.values()
                        ts_supports_force = any(
                            p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "force_refresh"
                            for p in ts_params
                        )
                    except (TypeError, ValueError):
                        ts_supports_force = False
                    if ts_supports_force:
                        get_status_fn(force_refresh=True)
                    else:
                        get_status_fn()
            except Exception as exc:  # noqa: BLE001
                self.state.logger.error(f"tailnet_sampler_error: {exc}")
            self.state.stop_event.wait(timeout=interval)

    def _cloud_bridge_loop(self) -> None:
        """独立云端桥接线程：按配置节拍探活与低频上云，绝不阻塞本地 10s 采样。"""
        while not self.state.stop_event.is_set():
            try:
                def _load_devices_only() -> list[DeviceRecord]:
                    records, _, _ = self.state.load_devices()
                    return records

                def _load_telemetry() -> list[dict[str, Any]]:
                    records, _, _ = self.state.load_devices()
                    return self.state.telemetry_collector.collect_all(records)

                self.state.cloud_bridge.tick(
                    _load_devices_only,
                    _load_telemetry,
                )
            except Exception as exc:  # noqa: BLE001
                self.state.logger.error(f"cloud_bridge_error: {type(exc).__name__}")
            self.state.stop_event.wait(timeout=2.0)

    def _start_cloud_thread_if_enabled(self) -> None:
        if (
            self._start_sampler
            and self.state.cloud_bridge.enabled
            and self._cloud_thread is None
        ):
            self._cloud_thread = threading.Thread(
                target=self._cloud_bridge_loop,
                name="lan-hub-cloud-bridge",
                daemon=True,
            )
            self._cloud_thread.start()

    def start(self) -> None:
        if self._start_sampler and self._sampler_thread is None:
            self._sampler_thread = threading.Thread(
                target=self._sampler_loop,
                name="lan-hub-sampler",
                daemon=True,
            )
            self._sampler_thread.start()
        self._start_cloud_thread_if_enabled()
        if self._server_thread is None:
            self._server_thread = threading.Thread(
                target=self.httpd.serve_forever,
                kwargs={"poll_interval": 0.2},
                name="lan-hub-http",
                daemon=True,
            )
            self._server_thread.start()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self.state.stop_event.set()
        with self.state.sample_cond:
            self.state.sample_cond.notify_all()
        if self._server_thread is not None:
            self.httpd.shutdown()
            self._server_thread.join(timeout=3.0)
        self.httpd.server_close()
        if self._sampler_thread is not None:
            self._sampler_thread.join(timeout=2.0)
        if self._cloud_thread is not None:
            self._cloud_thread.join(timeout=2.0)

    def run_forever(self) -> None:
        def _handle_signal(_signum: int, _frame: Any) -> None:
            self.state.stop_event.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

        if self._start_sampler:
            self._sampler_thread = threading.Thread(
                target=self._sampler_loop,
                name="lan-hub-sampler",
                daemon=True,
            )
            self._sampler_thread.start()
        self._start_cloud_thread_if_enabled()

        host, port = self.server_address
        scheme = "https" if self.state.config.tls_enabled else "http"
        self.state.audit(
            "server_started",
            url=f"{scheme}://{host}:{port}",
            auth_mode=self.state.config.auth_mode,
        )
        self._server_thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="lan-hub-http",
            daemon=True,
        )
        self._server_thread.start()
        try:
            while not self.state.stop_event.is_set():
                self.state.stop_event.wait(timeout=0.5)
        finally:
            self.stop()
