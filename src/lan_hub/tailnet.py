"""本机 tailscale status --json 只读观测与双层白名单脱敏。"""

from __future__ import annotations

from collections.abc import Callable
import json
import subprocess
from typing import Any

from lan_hub.config import DEFAULT_TAILSCALE_EXPECTED_VERSION

_FORBIDDEN_VALUE_MARKERS = ("nodekey:", "mkey:", "privkey:")
_ALLOWED_PEER_PATHS = ("direct", "peer_relay", "derp", "none")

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
    """判定节点连接路径类型：direct / peer_relay / derp / none。"""
    cur_addr = str(node.get("CurAddr") or "").strip()
    if cur_addr:
        return "direct"
    peer_relay = str(node.get("PeerRelay") or "").strip()
    if peer_relay:
        return "peer_relay"
    relay = str(node.get("Relay") or "").strip()
    if relay:
        return "derp"
    return "none"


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


def _extract_safe_ips(raw_ips: Any) -> list[str]:
    if not isinstance(raw_ips, list):
        return []
    return [str(ip).strip() for ip in raw_ips if isinstance(ip, str) and ip.strip()]


def _extract_node_view(node: dict[str, Any], *, is_self: bool = False) -> dict[str, Any]:
    """第一层白名单：仅抽取明确允许的非敏感展示字段。"""
    view: dict[str, Any] = {
        "hostname": str(node.get("HostName") or "").strip(),
        "dns_name": str(node.get("DNSName") or "").strip().rstrip("."),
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
    """只读 Tailnet 状态客户端（支持注入 runner 便于离线单元测试）。"""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        expected_version: str = DEFAULT_TAILSCALE_EXPECTED_VERSION,
        timeout_sec: float = 3.0,
    ) -> None:
        self._runner = _default_runner if runner is None else runner
        self._expected_version = expected_version.strip()
        self._timeout_sec = float(timeout_sec)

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
            },
        }

    def get_status(self) -> dict[str, Any]:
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
        peers.sort(key=lambda item: (not item["online"], item["hostname"].lower()))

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
            },
        }
        scrubbed = scrub_sensitive_fields(result)
        assert_no_sensitive_keys(scrubbed)
        return scrubbed
