"""纯标准库 HTTP/SSE 服务端：阶段 1 局域网中控面板 API 与离线控制台直出。"""

from __future__ import annotations

from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import signal
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from lan_hub.actions import ActionError, UpSnapClient, probe_desktop_status
from lan_hub.auth import SessionManager, verify_password
from lan_hub.config import HubConfig
from lan_hub.devices import DeviceRecord, load_device_records
from lan_hub.metrics import RingBuffer, collect_host_metrics, format_sse_event
from lan_hub.tailnet import TailnetClient

APP_VERSION = "0.1.0"
_MAX_JSON_BODY_BYTES = 64 * 1024
_STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"

DesktopProber = Callable[[str, int, float], dict[str, Any]]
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


def _extract_probe_host(device: DeviceRecord) -> str | None:
    if device.ip:
        return device.ip
    if device.tailnet_ip:
        return device.tailnet_ip
    if device.tailremote_url:
        parsed = urlparse(device.tailremote_url)
        if parsed.hostname:
            return parsed.hostname
    return None


class LanHubState:
    """运行期共享状态容器（纯内存缓冲、无 SQLite）。"""

    def __init__(
        self,
        config: HubConfig,
        *,
        upsnap_client: UpSnapClient | None = None,
        tailnet_client: TailnetClient | None = None,
        desktop_prober: DesktopProber | None = None,
        metrics_collector: MetricsCollector | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        logger: logging.Logger | None = None,
    ) -> None:
        config.validate(require_secrets=True)
        assert config.admin_password is not None
        assert config.session_secret is not None

        self.config = config
        self.clock = clock
        self.monotonic = monotonic
        self.started_at = monotonic()
        self.logger = _build_default_logger() if logger is None else logger
        self.admin_password = config.admin_password
        self.sessions = SessionManager(
            config.session_secret,
            ttl_sec=config.session_ttl_sec,
            clock=clock,
        )
        self.metrics_buffer: RingBuffer[dict[str, Any]] = RingBuffer.from_retention(
            config.metrics_retention_sec,
            config.metrics_interval_sec,
        )
        self.upsnap_client = (
            UpSnapClient(
                config.upsnap_url,
                wake_path_template=config.upsnap_wake_path_template,
            )
            if upsnap_client is None
            else upsnap_client
        )
        self.tailnet_client = (
            TailnetClient(expected_version=config.tailscale_expected_version)
            if tailnet_client is None
            else tailnet_client
        )
        self.desktop_prober = (
            probe_desktop_status if desktop_prober is None else desktop_prober
        )
        self.metrics_collector = (
            collect_host_metrics if metrics_collector is None else metrics_collector
        )
        self.stop_event = threading.Event()
        self.sample_cond = threading.Condition()
        self._sample_seq = 0
        self._index_html = _load_index_html()

    @property
    def index_html(self) -> bytes:
        return self._index_html

    def audit(self, event: str, **fields: Any) -> None:
        """低频结构化审计日志（严禁写入密码或会话密钥）。"""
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

    def wait_for_next_sample(self, last_seq: int, timeout_sec: float) -> tuple[int, dict[str, Any] | None]:
        with self.sample_cond:
            if self._sample_seq <= last_seq and not self.stop_event.is_set():
                self.sample_cond.wait(timeout=timeout_sec)
            seq = self._sample_seq
            if seq > last_seq:
                return seq, self.metrics_buffer.latest()
            return seq, None


def _load_index_html() -> bytes:
    return _STATIC_INDEX_PATH.read_bytes()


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
    """阶段 1 REST / SSE 请求处理器，禁用逐请求 HTTP access log。"""

    server: LanHubHTTPServer
    protocol_version = "HTTP/1.1"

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

    def _require_auth(self) -> dict[str, Any] | None:
        token = self.server.state.sessions.extract_token(self.headers.get("Cookie"))
        payload = self.server.state.sessions.verify_token(token)
        if payload is None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "未认证或会话已过期"})
            return None
        return payload

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self._send_bytes(
                HTTPStatus.OK,
                self.server.state.index_html,
                "text/html; charset=utf-8",
            )
            return

        if path == "/healthz":
            state = self.server.state
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version": APP_VERSION,
                    "uptime_sec": round(max(0.0, state.monotonic() - state.started_at), 2),
                    "metrics_points": len(state.metrics_buffer),
                    "metrics_capacity": state.metrics_buffer.capacity,
                    "tls_enabled": state.config.tls_enabled,
                },
            )
            return

        if not path.startswith("/api/v1/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return

        session = self._require_auth()
        if session is None:
            return

        if path == "/api/v1/auth/me":
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "username": session.get("sub", "admin"),
                    "expires_at": session.get("exp"),
                },
            )
            return

        if path == "/api/v1/devices":
            records, lease_ok, warnings = self.server.state.load_devices()
            self._send_json(
                HTTPStatus.OK,
                {
                    "devices": [r.to_dict() for r in records],
                    "lease_file_available": lease_ok,
                    "warnings": warnings,
                },
            )
            return

        if path.startswith("/api/v1/devices/") and path.endswith("/desktop-status"):
            raw_id = path[len("/api/v1/devices/") : -len("/desktop-status")].strip("/")
            device_id = unquote(raw_id)
            device = self.server.state.find_device(device_id)
            if device is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"未找到设备：{device_id}"})
                return
            host = _extract_probe_host(device)
            if not host:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "device_id": device.device_id,
                        "reachable": False,
                        "host": None,
                        "port": device.desktop_port,
                        "latency_ms": None,
                        "error": "设备缺少可用于探测的 IP 或 URL",
                        "tailremote_url": device.tailremote_url,
                    },
                )
                return
            probe = self.server.state.desktop_prober(host, device.desktop_port, 1.5)
            probe["device_id"] = device.device_id
            probe["tailremote_url"] = device.tailremote_url
            self._send_json(HTTPStatus.OK, probe)
            return

        if path == "/api/v1/tailnet/status":
            self._send_json(HTTPStatus.OK, self.server.state.tailnet_client.get_status())
            return

        if path == "/api/v1/metrics/recent":
            state = self.server.state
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

        if path == "/api/v1/auth/login":
            self._handle_login()
            return

        if not path.startswith("/api/v1/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return

        session = self._require_auth()
        if session is None:
            return

        if path == "/api/v1/auth/logout":
            cookie = self.server.state.sessions.build_clear_cookie(
                secure=self.server.state.config.tls_enabled
            )
            self.server.state.audit("logout", username=session.get("sub", "admin"))
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                extra_headers=[("Set-Cookie", cookie)],
            )
            return

        if path.startswith("/api/v1/devices/") and path.endswith("/wake"):
            raw_id = path[len("/api/v1/devices/") : -len("/wake")].strip("/")
            device_id = unquote(raw_id)
            self._handle_wake(device_id, str(session.get("sub", "admin")))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})

    def _handle_login(self) -> None:
        state = self.server.state
        body = self._read_json_body()
        if body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "请求体必须是合法 JSON"})
            return
        password = body.get("password")
        username = str(body.get("username") or "admin").strip()[:32] or "admin"
        client_ip = self.client_address[0] if self.client_address else "unknown"

        if not isinstance(password, str) or not verify_password(password, state.admin_password):
            state.audit("login_failure", client_ip=client_ip, username=username)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "口令错误"})
            return

        token, exp = state.sessions.create_token(username)
        cookie = state.sessions.build_set_cookie(token, secure=state.config.tls_enabled)
        state.audit("login_success", client_ip=client_ip, username=username)
        self._send_json(
            HTTPStatus.OK,
            {"ok": True, "username": username, "expires_at": exp},
            extra_headers=[("Set-Cookie", cookie)],
        )

    def _handle_wake(self, device_id: str, username: str) -> None:
        state = self.server.state
        device = state.find_device(device_id)
        if device is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"未找到设备：{device_id}"})
            return
        try:
            result = state.upsnap_client.wake_device(
                device,
                broadcast_ip=state.config.wol_broadcast_ip,
            )
        except ActionError as exc:
            state.audit("wake_failed", device_id=device_id, username=username, error=str(exc))
            self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        state.audit(
            "wake_succeeded",
            device_id=device_id,
            username=username,
            method=result.get("method"),
        )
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
            self.wfile.write(format_sse_event("snapshot", snapshot_payload, event_id=last_seq).encode("utf-8"))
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
        desktop_prober: DesktopProber | None = None,
        metrics_collector: MetricsCollector | None = None,
        logger: logging.Logger | None = None,
        start_sampler: bool = True,
    ) -> None:
        self.state = LanHubState(
            config,
            upsnap_client=upsnap_client,
            tailnet_client=tailnet_client,
            desktop_prober=desktop_prober,
            metrics_collector=metrics_collector,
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
            self.state.stop_event.wait(timeout=interval)

    def start(self) -> None:
        if self._start_sampler and self._sampler_thread is None:
            self._sampler_thread = threading.Thread(
                target=self._sampler_loop,
                name="lan-hub-sampler",
                daemon=True,
            )
            self._sampler_thread.start()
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

        host, port = self.server_address
        scheme = "https" if self.state.config.tls_enabled else "http"
        self.state.audit("server_started", url=f"{scheme}://{host}:{port}")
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
