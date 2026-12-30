"""metrics 模块单元测试：RingBuffer、/proc 资源与 Top 进程采集、降级与 SSE 帧。"""

from __future__ import annotations

from collections import namedtuple
import json
from pathlib import Path
import threading

from lan_hub.metrics import (
    HostMetricsCollector,
    RingBuffer,
    collect_host_metrics,
    collect_top_processes,
    compute_cpu_pct,
    format_sse_event,
)

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


def test_ring_buffer_bounded_and_from_retention() -> None:
    buf: RingBuffer[int] = RingBuffer.from_retention(retention_sec=30, interval_sec=10)
    assert buf.capacity == 3
    assert len(buf) == 0
    assert buf.latest() is None

    for i in range(5):
        buf.append(i)

    assert len(buf) == 3
    assert buf.snapshot() == [2, 3, 4]
    assert buf.latest() == 4

    min_buf: RingBuffer[int] = RingBuffer.from_retention(retention_sec=1, interval_sec=10)
    assert min_buf.capacity == 1


def test_ring_buffer_thread_safety() -> None:
    buf: RingBuffer[int] = RingBuffer(capacity=50)

    def writer(offset: int) -> None:
        for i in range(100):
            buf.append(offset + i)

    threads = [threading.Thread(target=writer, args=(k * 1000,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(buf) == 50


def test_compute_cpu_pct_delta_and_edge_cases() -> None:
    assert compute_cpu_pct(None, (100, 50)) is None
    assert compute_cpu_pct((100, 50), None) is None
    assert compute_cpu_pct((100, 50), (100, 50)) is None
    assert compute_cpu_pct((200, 100), (100, 50)) is None
    assert compute_cpu_pct((1000, 600), (1200, 750)) == 25.0


def test_collect_host_metrics_cpu_disk_and_mem_from_fake_proc(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "loadavg").write_text("0.42 0.31 0.25 1/180 1234\n", encoding="utf-8")
    (proc / "uptime").write_text("3661.50 14000.00\n", encoding="utf-8")
    (proc / "stat").write_text("cpu  1000 0 200 800 0 0 0 0 0 0\n", encoding="utf-8")
    (proc / "meminfo").write_text(
        "\n".join(
            [
                "MemTotal:        8192000 kB",
                "MemFree:         2048000 kB",
                "MemAvailable:    6144000 kB",
                "Buffers:          102400 kB",
                "Cached:           512000 kB",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    gb = 1024 ** 3
    fake_disk = lambda _p: _DiskUsage(total=64 * gb, used=16 * gb, free=48 * gb)

    sample = collect_host_metrics(
        proc_root=proc,
        disk_path=tmp_path,
        prev_cpu_times=(1000, 500),
        disk_usage_fn=fake_disk,
        clock=lambda: 1_700_000_000.0,
    )
    assert sample["timestamp"] == 1_700_000_000.0
    assert sample["degraded"] is False
    assert sample["load_1m"] == 0.42
    assert sample["load_5m"] == 0.31
    assert sample["load_15m"] == 0.25
    assert sample["uptime_sec"] == 3661.5
    assert sample["mem_total_mb"] == 8000.0
    assert sample["mem_available_mb"] == 6000.0
    assert sample["mem_used_mb"] == 2000.0
    assert sample["mem_used_pct"] == 25.0
    # total=2000, idle=800; delta_total=1000, delta_idle=300 => busy=70%
    assert sample["cpu_pct"] == 70.0
    assert sample["disk_used_pct"] == 25.0
    assert sample["disk_free_gb"] == 48.0


def test_host_metrics_collector_tracks_cpu_delta(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "loadavg").write_text("0.10 0.10 0.10 1/100 10\n", encoding="utf-8")
    (proc / "uptime").write_text("100.0 200.0\n", encoding="utf-8")
    (proc / "meminfo").write_text("MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\n", encoding="utf-8")
    (proc / "stat").write_text("cpu  100 0 0 300 0 0 0 0\n", encoding="utf-8")

    collector = HostMetricsCollector(
        proc_root=proc,
        disk_path=tmp_path,
        disk_usage_fn=lambda _p: _DiskUsage(total=100, used=40, free=60),
        clock=lambda: 100.0,
    )
    first = collector()
    assert first["cpu_pct"] is None

    (proc / "stat").write_text("cpu  160 0 20 320 0 0 0 0\n", encoding="utf-8")
    second = collector()
    # delta_total=100, delta_idle=20 => 80%
    assert second["cpu_pct"] == 80.0


def test_collect_host_metrics_degrades_gracefully_when_proc_missing(tmp_path: Path) -> None:
    def fail_disk(_p: Path) -> _DiskUsage:
        raise OSError("no disk")

    sample = collect_host_metrics(
        proc_root=tmp_path / "nonexistent",
        disk_path=tmp_path,
        disk_usage_fn=fail_disk,
        clock=lambda: 100.0,
    )
    assert sample["timestamp"] == 100.0
    assert sample["degraded"] is True
    assert sample["load_1m"] is None
    assert sample["mem_used_pct"] is None
    assert sample["uptime_sec"] is None
    assert sample["cpu_pct"] is None
    assert sample["disk_used_pct"] is None
    assert sample["disk_free_gb"] is None


def test_collect_top_processes_sorted_and_graceful(tmp_path: Path) -> None:
    assert collect_top_processes(proc_root=tmp_path / "absent", limit=10) == []

    proc = tmp_path / "proc"
    proc.mkdir()

    # 非 PID 目录必须忽略
    (proc / "self").mkdir()
    (proc / "net").mkdir()

    # 进程 101：python3，RSS 128 MB
    p101 = proc / "101"
    p101.mkdir()
    (p101 / "comm").write_text("python3\n", encoding="utf-8")
    (p101 / "status").write_text(
        "Name:\tpython3\nState:\tS (sleeping)\nVmRSS:\t  131072 kB\nThreads:\t4\n",
        encoding="utf-8",
    )

    # 进程 202：tailscaled，RSS 256 MB
    p202 = proc / "202"
    p202.mkdir()
    (p202 / "status").write_text(
        "Name:\ttailscaled\nState:\tR (running)\nVmRSS:\t  262144 kB\nThreads:\t12\n",
        encoding="utf-8",
    )

    # 进程 303：缺少 status 但有 comm 与 stat（优雅兜底）
    p303 = proc / "303"
    p303.mkdir()
    (p303 / "comm").write_text("kworker\n", encoding="utf-8")
    (p303 / "stat").write_text("303 (kworker) I 2 0 0 0 -1 0\n", encoding="utf-8")

    # 进程 404：目录存在但无可读文件（模拟已退出进程）
    (proc / "404").mkdir()

    top2 = collect_top_processes(proc_root=proc, limit=2)
    assert len(top2) == 2
    assert top2[0] == {
        "pid": 202,
        "name": "tailscaled",
        "state": "R",
        "rss_mb": 256.0,
        "threads": 12,
    }
    assert top2[1] == {
        "pid": 101,
        "name": "python3",
        "state": "S",
        "rss_mb": 128.0,
        "threads": 4,
    }

    all_procs = collect_top_processes(proc_root=proc, limit=10)
    assert [p["pid"] for p in all_procs] == [202, 101, 303]
    assert all_procs[2]["rss_mb"] == 0.0
    assert all_procs[2]["state"] == "I"


def test_format_sse_event() -> None:
    frame = format_sse_event("metric", {"load_1m": 0.5, "ok": True}, event_id=7)
    lines = frame.splitlines()
    assert lines[0] == "id: 7"
    assert lines[1] == "event: metric"
    assert lines[2].startswith("data: ")
    assert json.loads(lines[2][len("data: ") :]) == {"load_1m": 0.5, "ok": True}
    assert frame.endswith("\n\n")

    sanitized = format_sse_event("bad\nevent", {"x": 1})
    assert "event: badevent\n" in sanitized


def test_host_process_collector_preserves_high_cpu_and_filters_child_ssh(tmp_path: Path) -> None:
    import os
    from lan_hub.metrics import HostProcessCollector

    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").write_text(
        "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n", encoding="utf-8"
    )
    (proc / "stat").write_text("cpu  100 0 0 300 0 0 0 0\n", encoding="utf-8")

    # 18 个高内存低 CPU 进程
    for i in range(18):
        pid = 1000 + i
        pdir = proc / str(pid)
        pdir.mkdir()
        (pdir / "status").write_text(
            f"Name:\tmem-{i}\nPPid:\t1\nState:\tS (sleeping)\nVmRSS:\t  {(100 + i) * 1024} kB\nThreads:\t2\n",
            encoding="utf-8",
        )
        (pdir / "stat").write_text(
            f"{pid} (mem-{i}) S 1 1 1 0 -1 0 0 0 0 0 10 0 0 0 20 0 2 0 0 0 0\n",
            encoding="utf-8",
        )

    # 1 个低内存高 CPU 独立进程（应被保留）
    hot_dir = proc / "2000"
    hot_dir.mkdir()
    (hot_dir / "status").write_text(
        "Name:\thot-proc\nPPid:\t1\nState:\tR (running)\nVmRSS:\t  1024 kB\nThreads:\t1\n",
        encoding="utf-8",
    )
    (hot_dir / "stat").write_text(
        "2000 (hot-proc) R 1 1 1 0 -1 0 0 0 0 0 10 0 0 0 20 0 1 0 0 0 0\n",
        encoding="utf-8",
    )

    # 1 个由当前进程派生的 ssh 子进程（应被过滤）
    my_pid = os.getpid()
    ssh_child_dir = proc / "3000"
    ssh_child_dir.mkdir()
    (ssh_child_dir / "status").write_text(
        f"Name:\tssh\nPPid:\t{my_pid}\nState:\tR (running)\nVmRSS:\t  512000 kB\nThreads:\t1\n",
        encoding="utf-8",
    )
    (ssh_child_dir / "stat").write_text(
        f"3000 (ssh) R {my_pid} 1 1 0 -1 0 0 0 0 0 50 0 0 0 20 0 1 0 0 0 0\n",
        encoding="utf-8",
    )

    # 1 个独立 ssh 进程（ppid=1，不应被过滤）
    ssh_ind_dir = proc / "3001"
    ssh_ind_dir.mkdir()
    (ssh_ind_dir / "status").write_text(
        "Name:\tssh\nPPid:\t1\nState:\tS (sleeping)\nVmRSS:\t  300000 kB\nThreads:\t1\n",
        encoding="utf-8",
    )
    (ssh_ind_dir / "stat").write_text(
        "3001 (ssh) S 1 1 1 0 -1 0 0 0 0 0 10 0 0 0 20 0 1 0 0 0 0\n",
        encoding="utf-8",
    )

    collector = HostProcessCollector(proc_root=proc)
    collector(15)

    # 第二次采样：hot-proc 增加 40 ticks，总 CPU 增加 100 ticks => 40.0%
    (proc / "stat").write_text("cpu  160 0 0 340 0 0 0 0\n", encoding="utf-8")
    (hot_dir / "stat").write_text(
        "2000 (hot-proc) R 1 1 1 0 -1 0 0 0 0 0 50 0 0 0 20 0 1 0 0 0 0\n",
        encoding="utf-8",
    )
    second = collector(15)
    pids = [p["pid"] for p in second]
    assert len(second) == 15
    assert 3000 not in pids
    assert 3001 in pids
    assert 2000 in pids
    hot = next(p for p in second if p["pid"] == 2000)
    assert hot["cpu_pct"] == 40.0

    # 旧接口 include_usage=False 行为不变（按纯 rss_mb 截取，包含 pid 3000）
    legacy = collect_top_processes(proc_root=proc, limit=3, include_usage=False)
    assert legacy[0]["pid"] == 3000
