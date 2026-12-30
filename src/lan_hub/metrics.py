"""线程安全内存 RingBuffer、Linux /proc 只读采样与 SSE 帧格式化。"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
import json
from pathlib import Path
import sys
import threading
import time
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class RingBuffer(Generic[T]):
    """定长线程安全内存环形缓冲，避免 SD 卡持久化写放大。"""

    def __init__(self, capacity: int) -> None:
        self._capacity = max(1, int(capacity))
        self._items: deque[T] = deque(maxlen=self._capacity)
        self._lock = threading.Lock()

    @classmethod
    def from_retention(cls, retention_sec: int, interval_sec: int) -> RingBuffer[T]:
        if interval_sec <= 0:
            raise ValueError("interval_sec 必须大于 0")
        return cls(max(1, int(retention_sec) // int(interval_sec)))

    @property
    def capacity(self) -> int:
        return self._capacity

    def append(self, item: T) -> None:
        with self._lock:
            self._items.append(item)

    def snapshot(self) -> list[T]:
        with self._lock:
            return list(self._items)

    def latest(self) -> T | None:
        with self._lock:
            if not self._items:
                return None
            return self._items[-1]

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def _read_loadavg(proc_root: Path) -> tuple[float | None, float | None, float | None]:
    try:
        tokens = (proc_root / "loadavg").read_text(encoding="utf-8").split()
        if len(tokens) < 3:
            return None, None, None
        return round(float(tokens[0]), 2), round(float(tokens[1]), 2), round(float(tokens[2]), 2)
    except (OSError, ValueError):
        return None, None, None


def _read_uptime(proc_root: Path) -> float | None:
    try:
        tokens = (proc_root / "uptime").read_text(encoding="utf-8").split()
        if not tokens:
            return None
        return round(float(tokens[0]), 2)
    except (OSError, ValueError):
        return None


def _read_meminfo(
    proc_root: Path,
) -> tuple[float | None, float | None, float | None, float | None]:
    try:
        text = (proc_root / "meminfo").read_text(encoding="utf-8")
    except OSError:
        return None, None, None, None

    values_kb: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts:
            continue
        try:
            values_kb[key.strip()] = int(parts[0])
        except ValueError:
            continue

    total_kb = values_kb.get("MemTotal")
    if not total_kb or total_kb <= 0:
        return None, None, None, None

    avail_kb = values_kb.get("MemAvailable")
    if avail_kb is None:
        avail_kb = (
            values_kb.get("MemFree", 0)
            + values_kb.get("Buffers", 0)
            + values_kb.get("Cached", 0)
        )
    used_kb = max(0, total_kb - avail_kb)
    total_mb = round(total_kb / 1024.0, 1)
    avail_mb = round(avail_kb / 1024.0, 1)
    used_mb = round(used_kb / 1024.0, 1)
    used_pct = round((used_kb / total_kb) * 100.0, 1)
    return total_mb, used_mb, avail_mb, used_pct


def collect_host_metrics(
    proc_root: Path = Path("/proc"),
    *,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """只读采集主机负载、内存与运行时长；非 Linux 或 /proc 缺失时返回降级快照。"""
    load_1m, load_5m, load_15m = _read_loadavg(proc_root)
    uptime_sec = _read_uptime(proc_root)
    mem_total_mb, mem_used_mb, mem_available_mb, mem_used_pct = _read_meminfo(proc_root)

    degraded = any(value is None for value in (load_1m, uptime_sec, mem_total_mb))
    return {
        "timestamp": round(clock(), 3),
        "platform": sys.platform,
        "degraded": degraded,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "uptime_sec": uptime_sec,
        "mem_total_mb": mem_total_mb,
        "mem_used_mb": mem_used_mb,
        "mem_available_mb": mem_available_mb,
        "mem_used_pct": mem_used_pct,
    }


def format_sse_event(
    event_name: str,
    payload: Any,
    *,
    event_id: str | int | None = None,
) -> str:
    """将事件与 JSON 负载编码为标准 SSE 文本帧。"""
    safe_event = event_name.replace("\r", "").replace("\n", "").strip() or "message"
    lines: list[str] = []
    if event_id is not None:
        safe_id = str(event_id).replace("\r", "").replace("\n", "")
        lines.append(f"id: {safe_id}")
    lines.append(f"event: {safe_event}")
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    lines.append(f"data: {encoded}")
    return "\n".join(lines) + "\n\n"
