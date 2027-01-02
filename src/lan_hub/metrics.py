"""线程安全内存 RingBuffer、Linux /proc 只读资源与进程采集及 SSE 帧格式化。"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time
from typing import Any, Generic, TypeVar

T = TypeVar("T")
DiskUsageFn = Callable[[Path], Any]
DEFAULT_THERMAL_PATH = Path("/sys/class/thermal/thermal_zone0/temp")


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


def read_cpu_times(proc_root: Path = Path("/proc")) -> tuple[int, int] | None:
    """读取 /proc/stat 第一行汇总 CPU (total, idle) ticks；非 Linux 或缺失返回 None。"""
    try:
        text = (proc_root / "stat").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if not line.startswith("cpu "):
            continue
        parts = line.split()[1:]
        if len(parts) < 4:
            return None
        try:
            values = [int(p) for p in parts]
        except ValueError:
            return None
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)
        return total, idle
    return None


def compute_cpu_pct(
    prev: tuple[int, int] | None,
    curr: tuple[int, int] | None,
) -> float | None:
    """根据两次 CPU (total, idle) 采样增量计算 CPU 使用率百分比。"""
    if prev is None or curr is None:
        return None
    delta_total = curr[0] - prev[0]
    delta_idle = curr[1] - prev[1]
    if delta_total <= 0 or delta_idle < 0:
        return None
    busy = max(0, delta_total - delta_idle)
    return round(min(100.0, (busy / delta_total) * 100.0), 1)


def _read_disk_usage(
    disk_path: Path,
    disk_usage_fn: DiskUsageFn,
) -> tuple[float | None, float | None]:
    try:
        usage = disk_usage_fn(disk_path)
    except OSError:
        return None, None
    total = float(getattr(usage, "total", 0) or 0)
    used = float(getattr(usage, "used", 0) or 0)
    free = float(getattr(usage, "free", 0) or 0)
    if total <= 0:
        return None, None
    used_pct = round(min(100.0, max(0.0, (used / total) * 100.0)), 1)
    free_gb = round(max(0.0, free) / (1024.0 ** 3), 2)
    return used_pct, free_gb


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


def _read_cpu_cores(proc_root: Path) -> int | None:
    try:
        text = (proc_root / "cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        count = os.cpu_count()
        return count if count and count > 0 else None
    cores = sum(
        1
        for line in text.splitlines()
        if ":" in line and line.split(":", 1)[0].strip() == "processor"
    )
    if cores > 0:
        return cores
    count = os.cpu_count()
    return count if count and count > 0 else None


def _read_temp_c(thermal_path: Path) -> float | None:
    try:
        raw = thermal_path.read_text(encoding="utf-8").strip()
        milli_c = int(raw)
    except (OSError, ValueError):
        return None
    temp = round(milli_c / 1000.0, 1)
    if not (-40.0 <= temp <= 150.0):
        return None
    return temp


def collect_host_metrics(
    proc_root: Path = Path("/proc"),
    *,
    disk_path: Path = Path("/"),
    thermal_path: Path = DEFAULT_THERMAL_PATH,
    prev_cpu_times: tuple[int, int] | None = None,
    disk_usage_fn: DiskUsageFn = shutil.disk_usage,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """只读采集主机 CPU/负载/内存/磁盘/温度与运行时长；非 Linux 或 /proc 缺失时优雅降级。"""
    load_1m, load_5m, load_15m = _read_loadavg(proc_root)
    uptime_sec = _read_uptime(proc_root)
    mem_total_mb, mem_used_mb, mem_available_mb, mem_used_pct = _read_meminfo(proc_root)
    curr_cpu_times = read_cpu_times(proc_root)
    cpu_pct = compute_cpu_pct(prev_cpu_times, curr_cpu_times)
    cpu_cores = _read_cpu_cores(proc_root)
    temp_c = _read_temp_c(thermal_path)
    disk_used_pct, disk_free_gb = _read_disk_usage(disk_path, disk_usage_fn)

    degraded = any(value is None for value in (load_1m, uptime_sec, mem_total_mb))
    return {
        "timestamp": round(clock(), 3),
        "platform": sys.platform,
        "degraded": degraded,
        "cpu_pct": cpu_pct,
        "cpu_cores": cpu_cores,
        "temp_c": temp_c,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "uptime_sec": uptime_sec,
        "mem_total_mb": mem_total_mb,
        "mem_used_mb": mem_used_mb,
        "mem_available_mb": mem_available_mb,
        "mem_used_pct": mem_used_pct,
        "disk_used_pct": disk_used_pct,
        "disk_free_gb": disk_free_gb,
    }


class HostMetricsCollector:
    """带线程安全 CPU 增量基线的本机指标采集器。"""

    def __init__(
        self,
        proc_root: Path = Path("/proc"),
        *,
        disk_path: Path = Path("/"),
        thermal_path: Path = DEFAULT_THERMAL_PATH,
        disk_usage_fn: DiskUsageFn = shutil.disk_usage,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._proc_root = proc_root
        self._disk_path = disk_path
        self._thermal_path = thermal_path
        self._disk_usage_fn = disk_usage_fn
        self._clock = clock
        self._lock = threading.Lock()
        self._prev_cpu_times: tuple[int, int] | None = None

    def __call__(self) -> dict[str, Any]:
        curr_cpu = read_cpu_times(self._proc_root)
        with self._lock:
            prev_cpu = self._prev_cpu_times
            if curr_cpu is not None:
                self._prev_cpu_times = curr_cpu
        return collect_host_metrics(
            self._proc_root,
            disk_path=self._disk_path,
            thermal_path=self._thermal_path,
            prev_cpu_times=prev_cpu,
            disk_usage_fn=self._disk_usage_fn,
            clock=self._clock,
        )


def _read_proc_status(pid_dir: Path) -> dict[str, str]:
    fields: dict[str, str] = {}
    try:
        text = (pid_dir / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return fields
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        fields[key.strip()] = rest.strip()
    return fields


def _read_proc_comm(pid_dir: Path) -> str:
    try:
        return (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_proc_stat_info(pid_dir: Path) -> tuple[str, int | None]:
    """解析 /proc/<pid>/stat 返回 (state, utime+stime)；异常返回 ('', None)。"""
    try:
        text = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return "", None
    # /proc/<pid>/stat 格式为 "pid (comm) state ..."
    end_paren = text.rfind(")")
    if end_paren == -1:
        return "", None
    tail = text[end_paren + 1 :].strip().split()
    state = tail[0][:1] if tail else ""
    # tail[0] 为第 3 字段 state，第 14/15 字段 utime/stime 对应下标 11/12
    proc_ticks: int | None = None
    if len(tail) > 12:
        try:
            proc_ticks = max(0, int(tail[11]) + int(tail[12]))
        except ValueError:
            proc_ticks = None
    return state, proc_ticks


def _parse_int_leading(raw: str | None, default: int = 0) -> int:
    if not raw:
        return default
    first = raw.split()[0]
    try:
        return int(first)
    except ValueError:
        return default


def _process_sort_key(item: dict[str, Any]) -> tuple[float, float, int]:
    """确定排序键：rss_mb 降序 -> cpu_pct 降序（None 视作 -1.0）-> pid 升序。"""
    cpu_raw = item.get("cpu_pct")
    cpu_rank = float(cpu_raw) if cpu_raw is not None else -1.0
    return (-float(item.get("rss_mb") or 0.0), -cpu_rank, int(item.get("pid") or 0))


def _collect_processes_snapshot(
    proc_root: Path,
    limit: int,
    *,
    include_usage: bool,
    prev_proc_ticks: dict[int, int] | None = None,
    total_cpu_delta: int | None = None,
    preserve_both_tops: bool = False,
) -> tuple[list[dict[str, Any]], dict[int, int]]:
    max_items = max(1, int(limit))
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return [], {}

    mem_total_mb: float | None = None
    if include_usage:
        mem_total_mb, _, _, _ = _read_meminfo(proc_root)

    curr_ticks_map: dict[int, int] = {}
    processes: list[dict[str, Any]] = []
    self_pid = os.getpid()
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        status = _read_proc_status(entry)
        if include_usage and _parse_int_leading(status.get("PPid"), default=-1) == self_pid:
            # 过滤 lan-hub 自身派生的短命子进程（如探针 ssh / tailscale），避免噪音干扰
            continue
        name = status.get("Name") or _read_proc_comm(entry)
        stat_state, proc_ticks = _read_proc_stat_info(entry)
        state_raw = status.get("State", "")
        state = state_raw.split()[0][:1] if state_raw else stat_state

        # 进程在扫描过程中可能已退出或权限受限，跳过不报错
        if not name and not state:
            continue

        rss_kb = _parse_int_leading(status.get("VmRSS"), default=0)
        rss_mb = round(max(0, rss_kb) / 1024.0, 1)
        threads = _parse_int_leading(status.get("Threads"), default=1)
        item: dict[str, Any] = {
            "pid": pid,
            "name": name or f"pid-{pid}",
            "state": state or "?",
            "rss_mb": rss_mb,
            "threads": max(0, threads),
        }
        if include_usage:
            if mem_total_mb and mem_total_mb > 0:
                item["mem_pct"] = round(min(100.0, (rss_mb / mem_total_mb) * 100.0), 1)
            else:
                item["mem_pct"] = None
            cpu_pct = 0.0
            if proc_ticks is not None:
                curr_ticks_map[pid] = proc_ticks
                if (
                    prev_proc_ticks is not None
                    and total_cpu_delta is not None
                    and total_cpu_delta > 0
                    and pid in prev_proc_ticks
                ):
                    delta = proc_ticks - prev_proc_ticks[pid]
                    if delta >= 0:
                        cpu_pct = round(min(100.0, (delta / total_cpu_delta) * 100.0), 1)
            item["cpu_pct"] = cpu_pct
        processes.append(item)

    cpu_quota = min(8, max_items)
    result_cap = max_items + cpu_quota if (include_usage and preserve_both_tops) else max_items
    if include_usage and len(processes) > max_items:
        # 仅活跃 CPU（cpu_pct > 0）才占用 CPU 配额，避免全零进程挤掉内存大户
        active_cpu = [
            item
            for item in processes
            if item.get("cpu_pct") is not None and item["cpu_pct"] > 0
        ]
        top_cpu = sorted(
            active_cpu,
            key=lambda item: (-float(item["cpu_pct"]), -float(item["rss_mb"]), int(item["pid"])),
        )[:cpu_quota]
        top_mem = sorted(processes, key=_process_sort_key)[:max_items]
        seen_pids: set[int] = set()
        selected: list[dict[str, Any]] = []
        for proc in (*top_cpu, *top_mem):
            if proc["pid"] in seen_pids:
                continue
            seen_pids.add(proc["pid"])
            selected.append(proc)
            if len(selected) >= result_cap:
                break
        processes = selected

    processes.sort(key=_process_sort_key)
    return processes[:result_cap], curr_ticks_map


def collect_top_processes(
    proc_root: Path = Path("/proc"),
    limit: int = 15,
    *,
    include_usage: bool = False,
    preserve_both_tops: bool = False,
) -> list[dict[str, Any]]:
    """纯标准库只读解析 /proc/<pid>/{comm,stat,status}，按确定排序键返回前 N 条。"""
    processes, _ = _collect_processes_snapshot(
        proc_root,
        limit,
        include_usage=include_usage,
        preserve_both_tops=preserve_both_tops,
    )
    return processes


class HostProcessCollector:
    """带线程安全增量基线的本机 Top 进程采集器（输出 cpu_pct 与 mem_pct）。"""

    def __init__(self, proc_root: Path = Path("/proc")) -> None:
        self._proc_root = proc_root
        self._lock = threading.Lock()
        self._prev_total_ticks: int | None = None
        self._prev_proc_ticks: dict[int, int] = {}

    def __call__(
        self,
        limit: int = 15,
        *,
        preserve_both_tops: bool = False,
    ) -> list[dict[str, Any]]:
        cpu_times = read_cpu_times(self._proc_root)
        curr_total = cpu_times[0] if cpu_times is not None else None
        with self._lock:
            prev_total = self._prev_total_ticks
            prev_procs = dict(self._prev_proc_ticks)
        total_delta: int | None = None
        if curr_total is not None and prev_total is not None and curr_total > prev_total:
            total_delta = curr_total - prev_total

        processes, curr_procs = _collect_processes_snapshot(
            self._proc_root,
            limit,
            include_usage=True,
            prev_proc_ticks=prev_procs,
            total_cpu_delta=total_delta,
            preserve_both_tops=preserve_both_tops,
        )
        with self._lock:
            if curr_total is not None:
                self._prev_total_ticks = curr_total
            self._prev_proc_ticks = curr_procs
        return processes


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
