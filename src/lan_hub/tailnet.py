"""本机 tailscale status --json 双层白名单脱敏观测与按需 tailscale ping 探测。"""

from __future__ import annotations

from collections.abc import Callable
import copy
import ipaddress
import json
import re
import subprocess
import threading
import time
from typing import Any

from lan_hub.config import DEFAULT_PING_TIMEOUT_SEC, DEFAULT_TAILSCALE_EXPECTED_VERSION

_FORBIDDEN_VALUE_MARKERS = ("nodekey:", "mkey:", "privkey:")
_ALLOWED_PEER_PATHS = ("direct", "peer_relay", "derp", "idle", "none")
_PING_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_PONG_LINE_RE = re.compile(
    r"pong\s+from\s+.+?\s+via\s+(?P<via>.+?)\s+in\s+(?P<val>\d+(?:\.\d+)?)\s*(?P<unit>ms|µs|us|s)\b",
    re.IGNORECASE,
)

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]


def _default_runner(cmd: list[str], timeout_sec: float) -> tuple[int, str, str]:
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


def classify_connection_path(node: dict[str, Any]) -> str:
    """判定节点连接路径类型：direct / peer_relay / derp / idle / none。"""
    if "Online" in node and not bool(node.get("Online")):
        return "none"
    cur_addr = str(node.get("CurAddr") or "").strip()
    if cur_addr:
        return "direct"
    peer_relay = str(node.get("PeerRelay") or "").strip()
    if peer_relay:
        return "peer_relay"
    relay = str(node.get("Relay") or "").strip()
    if relay:
        # 节点虽在控制面在线但尚无活跃隧道（Active=False），属于待机空闲而非正在走 DERP 中继
        if "Active" in node and not bool(node.get("Active")):
            return "idle"
        return "derp"
    return "none"


def _derive_display_name(hostname: str, dns_name: str) -> str:
    """优先采用 Headscale/Tailscale 分配的规范短名（DNSName 首段），避免 iOS 等端上报 localhost。"""
    clean_dns = dns_name.strip().rstrip(".")
    if clean_dns:
        short = clean_dns.split(".", 1)[0].strip()
        if short:
            return short
    return hostname.strip()


def scrub_sensitive_fields(obj: Any) -> Any:
    """第二层防御：递归剥离键名含 key 或值含 nodekey:/mkey:/privkey: 的残余字段。"""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            key_str = str(key)
            if "key" in key_str.lower():
                continue
            cleaned_val = scrub_sensitive_fields(value)
            if isinstance(cleaned_val, str) and any(
                marker in cleaned_val.lower() for marker in _FORBIDDEN_VALUE_MARKERS
            ):
                continue
            cleaned[key_str] = cleaned_val
        return cleaned
    if isinstance(obj, list):
        out: list[Any] = []
        for item in obj:
            cleaned_item = scrub_sensitive_fields(item)
            if isinstance(cleaned_item, str) and any(
                marker in cleaned_item.lower() for marker in _FORBIDDEN_VALUE_MARKERS
            ):
                continue
            out.append(cleaned_item)
        return out
    return obj


def assert_no_sensitive_keys(obj: Any, *, path: str = "$") -> None:
    """递归断言数据结构中不存在任何含 key 的键名或密钥前缀值。"""
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            if "key" in key_str.lower():
                raise ValueError(f"检测到未脱敏键名：{path}.{key_str}")
            assert_no_sensitive_keys(value, path=f"{path}.{key_str}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_no_sensitive_keys(item, path=f"{path}[{idx}]")
    elif isinstance(obj, str):
        lowered = obj.lower()
        for marker in _FORBIDDEN_VALUE_MARKERS:
            if marker in lowered:
                raise ValueError(f"检测到未脱敏密钥前缀（{marker}）：{path}")


def validate_ping_target(target: str) -> str:
    """严格白名单校验 tailscale ping 目标（合法 IPv4/IPv6 或 Tailnet 主机名）。"""
    if not isinstance(target, str):
        raise ValueError("ping 目标必须是字符串")
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("ping 目标不能为空")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if not _PING_HOST_RE.match(cleaned):
        raise ValueError(f"ping 目标格式非法或存在参数注入风险：{target!r}")
    return cleaned


def _classify_via(via: str) -> str:
    lowered = via.strip().lower()
    if lowered.startswith("peer-relay"):
        return "peer_relay"
    if lowered.startswith("derp"):
        return "derp"
    if lowered:
        return "direct"
    return "none"


def _to_ms(value: float, unit: str) -> float:
    u = unit.lower()
    if u in {"µs", "us"}:
        return value / 1000.0
    if u == "s":
        return value * 1000.0
    return value


def parse_tailscale_ping_output(output: str) -> dict[str, Any]:
    """解析 tailscale ping 文本输出，提取延迟统计（min/avg/max）与路径类型。"""
    samples_ms: list[float] = []
    best_path = "none"
    best_via: str | None = None
    path_rank = {"none": 0, "derp": 1, "peer_relay": 2, "direct": 3}

    for line in output.splitlines():
        match = _PONG_LINE_RE.search(line)
        if not match:
            continue
        via = match.group("via").strip()
        latency_ms = round(_to_ms(float(match.group("val")), match.group("unit")), 2)
        samples_ms.append(latency_ms)
        path_type = _classify_via(via)
        if path_rank[path_type] >= path_rank[best_path]:
            best_path = path_type
            best_via = via

    if not samples_ms:
        return {
            "path_type": "none",
            "via": None,
            "samples_ms": [],
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
        }

    return {
        "path_type": best_path,
        "via": best_via,
        "samples_ms": samples_ms,
        "min_ms": round(min(samples_ms), 2),
        "avg_ms": round(sum(samples_ms) / len(samples_ms), 2),
        "max_ms": round(max(samples_ms), 2),
    }


def ping_tailnet_peer(
    target: str,
    *,
    count: int = 3,
    timeout_sec: float = DEFAULT_PING_TIMEOUT_SEC,
    runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """按需单点执行 tailscale ping --c N <target> 并返回结构化延迟与路径类型。"""
    safe_target = validate_ping_target(target)
    try:
        safe_count = int(count)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"count 必须是整数：{count!r}") from exc
    if not (1 <= safe_count <= 10):
        raise ValueError(f"count 必须在 1..10 之间，当前值：{safe_count}")

    exec_runner = _default_runner if runner is None else runner
    cmd = ["tailscale", "ping", "--c", str(safe_count), safe_target]
    try:
        code, stdout, stderr = exec_runner(cmd, float(timeout_sec))
    except FileNotFoundError:
        return {
            "reachable": False,
            "target": safe_target,
            "count": safe_count,
            "path_type": "none",
            "via": None,
            "samples_ms": [],
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "error": "未找到 tailscale 可执行文件",
        }
    except subprocess.TimeoutExpired:
        return {
            "reachable": False,
            "target": safe_target,
            "count": safe_count,
            "path_type": "none",
            "via": None,
            "samples_ms": [],
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "error": f"tailscale ping 执行超时（>{timeout_sec}s）",
        }
    except OSError as exc:
        return {
            "reachable": False,
            "target": safe_target,
            "count": safe_count,
            "path_type": "none",
            "via": None,
            "samples_ms": [],
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "error": f"tailscale ping 调用失败：{exc}",
        }

    parsed = parse_tailscale_ping_output(stdout)
    if code != 0 and not parsed["samples_ms"]:
        detail = (stderr or stdout).strip()[:160] or f"退出码 {code}"
        return {
            "reachable": False,
            "target": safe_target,
            "count": safe_count,
            **parsed,
            "error": f"tailscale ping 失败：{detail}",
        }

    result: dict[str, Any] = {
        "reachable": bool(parsed["samples_ms"]),
        "target": safe_target,
        "count": safe_count,
        **parsed,
        "error": None if parsed["samples_ms"] else "未收到 pong 响应",
    }
    scrubbed = scrub_sensitive_fields(result)
    assert_no_sensitive_keys(scrubbed)
    return scrubbed


def _extract_safe_ips(raw_ips: Any) -> list[str]:
    if not isinstance(raw_ips, list):
        return []
    return [str(ip).strip() for ip in raw_ips if isinstance(ip, str) and ip.strip()]


def _extract_node_view(node: dict[str, Any], *, is_self: bool = False) -> dict[str, Any]:
    """第一层白名单：仅抽取明确允许的非敏感展示字段。"""
    hostname = str(node.get("HostName") or "").strip()
    dns_name = str(node.get("DNSName") or "").strip().rstrip(".")
    view: dict[str, Any] = {
        "hostname": hostname,
        "display_name": _derive_display_name(hostname, dns_name),
        "dns_name": dns_name,
        "os": str(node.get("OS") or "").strip(),
        "tailscale_ips": _extract_safe_ips(node.get("TailscaleIPs")),
        "online": bool(node.get("Online", False)),
        "exit_node": bool(node.get("ExitNode", False)),
    }
    if not is_self:
        path_type = classify_connection_path(node)
        view["active"] = bool(node.get("Active", False))
        view["path_type"] = path_type if path_type in _ALLOWED_PEER_PATHS else "none"
        view["cur_addr"] = str(node.get("CurAddr") or "").strip()
        view["peer_relay"] = str(node.get("PeerRelay") or "").strip()
        view["relay"] = str(node.get("Relay") or "").strip()
        view["rx_bytes"] = int(node.get("RxBytes") or 0)
        view["tx_bytes"] = int(node.get("TxBytes") or 0)
        view["last_seen"] = str(node.get("LastSeen") or "").strip() or None
        view["last_handshake"] = str(node.get("LastHandshake") or "").strip() or None
    return view


def _compare_version(actual: str | None, expected: str) -> bool | None:
    if not actual or not expected:
        return None
    actual_base = actual.strip().split("-", 1)[0]
    expected_base = expected.strip().split("-", 1)[0]
    return actual_base == expected_base


class TailnetClient:
    """只读 Tailnet 状态与按需 ping 客户端（支持注入 runner 便于离线单元测试）。"""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        expected_version: str = DEFAULT_TAILSCALE_EXPECTED_VERSION,
        timeout_sec: float = 3.0,
        ping_timeout_sec: float = DEFAULT_PING_TIMEOUT_SEC,
        cache_ttl_sec: float = 0.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._runner = _default_runner if runner is None else runner
        self._expected_version = expected_version.strip()
        self._timeout_sec = float(timeout_sec)
        self._ping_timeout_sec = float(ping_timeout_sec)
        self._cache_ttl_sec = max(0.0, float(cache_ttl_sec))
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._cache: tuple[float, dict[str, Any]] | None = None
        self._inflight: threading.Event | None = None

    def _unavailable(self, error: str) -> dict[str, Any]:
        return {
            "available": False,
            "error": error,
            "backend_state": None,
            "actual_version": None,
            "expected_version": self._expected_version,
            "version_match": None,
            "self": None,
            "peers": [],
            "summary": {
                "peer_count": 0,
                "online_peers": 0,
                "direct_peers": 0,
                "peer_relay_peers": 0,
                "derp_peers": 0,
                "idle_peers": 0,
            },
        }

    def ping_peer(self, target: str, *, count: int = 3) -> dict[str, Any]:
        return ping_tailnet_peer(
            target,
            count=count,
            timeout_sec=self._ping_timeout_sec,
            runner=self._runner,
        )

    def _fetch_status(self) -> dict[str, Any]:
        try:
            code, stdout, stderr = self._runner(
                ["tailscale", "status", "--json"],
                self._timeout_sec,
            )
        except FileNotFoundError:
            return self._unavailable("未找到 tailscale 可执行文件")
        except subprocess.TimeoutExpired:
            return self._unavailable(f"tailscale status 执行超时（>{self._timeout_sec}s）")
        except OSError as exc:
            return self._unavailable(f"tailscale status 调用失败：{exc}")

        if code != 0:
            detail = (stderr or stdout).strip()[:160] or f"退出码 {code}"
            return self._unavailable(f"tailscale status 返回异常：{detail}")

        try:
            raw = json.loads(stdout)
        except ValueError:
            return self._unavailable("tailscale status 输出不是合法 JSON")
        if not isinstance(raw, dict):
            return self._unavailable("tailscale status 输出根结构非法")

        self_raw = raw.get("Self")
        self_view = _extract_node_view(self_raw, is_self=True) if isinstance(self_raw, dict) else None

        peers_raw = raw.get("Peer")
        peers: list[dict[str, Any]] = []
        if isinstance(peers_raw, dict):
            for peer_obj in peers_raw.values():
                if isinstance(peer_obj, dict):
                    peers.append(_extract_node_view(peer_obj, is_self=False))
        peers.sort(
            key=lambda item: (
                not item["online"],
                (item.get("display_name") or item["hostname"]).lower(),
            )
        )

        actual_version = str(raw.get("Version") or "").strip() or None
        if actual_version is None and isinstance(self_raw, dict):
            actual_version = str(self_raw.get("Version") or "").strip() or None

        result: dict[str, Any] = {
            "available": True,
            "error": None,
            "backend_state": str(raw.get("BackendState") or "").strip() or None,
            "actual_version": actual_version,
            "expected_version": self._expected_version,
            "version_match": _compare_version(actual_version, self._expected_version),
            "self": self_view,
            "peers": peers,
            "summary": {
                "peer_count": len(peers),
                "online_peers": sum(1 for p in peers if p["online"]),
                "direct_peers": sum(1 for p in peers if p["online"] and p["path_type"] == "direct"),
                "peer_relay_peers": sum(
                    1 for p in peers if p["online"] and p["path_type"] == "peer_relay"
                ),
                "derp_peers": sum(1 for p in peers if p["online"] and p["path_type"] == "derp"),
                "idle_peers": sum(1 for p in peers if p["online"] and p["path_type"] == "idle"),
            },
        }
        scrubbed = scrub_sensitive_fields(result)
        assert_no_sensitive_keys(scrubbed)
        return scrubbed

    def _refresh_and_store(self, event: threading.Event) -> dict[str, Any]:
        try:
            result = self._fetch_status()
            if self._cache_ttl_sec > 0:
                finished_at = self._clock()
                with self._cache_lock:
                    self._cache = (finished_at, result)
            return copy.deepcopy(result)
        finally:
            with self._cache_lock:
                if self._inflight is event:
                    self._inflight = None
            event.set()

    def get_status(
        self,
        *,
        force_refresh: bool = False,
        allow_stale: bool = True,
    ) -> dict[str, Any]:
        if self._cache_ttl_sec <= 0:
            return self._fetch_status()

        now = self._clock()
        stale_snapshot: dict[str, Any] | None = None
        bg_event: threading.Event | None = None
        wait_event: threading.Event | None = None
        own_event: threading.Event | None = None

        with self._cache_lock:
            cached = self._cache
            if cached is not None and not force_refresh and (now - cached[0]) < self._cache_ttl_sec:
                return copy.deepcopy(cached[1])
            if cached is not None and allow_stale and not force_refresh:
                stale_snapshot = copy.deepcopy(cached[1])
                if self._inflight is None:
                    bg_event = threading.Event()
                    self._inflight = bg_event
            elif self._inflight is not None:
                wait_event = self._inflight
            else:
                own_event = threading.Event()
                self._inflight = own_event

        if stale_snapshot is not None:
            if bg_event is not None:
                threading.Thread(
                    target=self._refresh_and_store,
                    args=(bg_event,),
                    name="lan-hub-tailnet-refresh",
                    daemon=True,
                ).start()
            return stale_snapshot

        if wait_event is not None:
            wait_event.wait(timeout=max(1.0, self._timeout_sec + 2.0))
            with self._cache_lock:
                if self._cache is not None:
                    return copy.deepcopy(self._cache[1])
            result = self._fetch_status()
            finished_at = self._clock()
            with self._cache_lock:
                self._cache = (finished_at, result)
            return copy.deepcopy(result)

        assert own_event is not None
        return self._refresh_and_store(own_event)
