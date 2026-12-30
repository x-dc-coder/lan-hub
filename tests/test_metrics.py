"""metrics 模块单元测试：线程安全 RingBuffer、/proc 只读采样、非 Linux 降级与 SSE 格式化。"""

from __future__ import annotations

import json
from pathlib import Path
import threading

from lan_hub.metrics import RingBuffer, collect_host_metrics, format_sse_event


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


def test_collect_host_metrics_from_fake_proc(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "loadavg").write_text("0.42 0.31 0.25 1/180 1234\n", encoding="utf-8")
    (proc / "uptime").write_text("3661.50 14000.00\n", encoding="utf-8")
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

    sample = collect_host_metrics(proc_root=proc, clock=lambda: 1_700_000_000.0)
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


def test_collect_host_metrics_degrades_gracefully_when_proc_missing(tmp_path: Path) -> None:
    sample = collect_host_metrics(proc_root=tmp_path / "nonexistent", clock=lambda: 100.0)
    assert sample["timestamp"] == 100.0
    assert sample["degraded"] is True
    assert sample["load_1m"] is None
    assert sample["mem_used_pct"] is None
    assert sample["uptime_sec"] is None


def test_format_sse_event() -> None:
    frame = format_sse_event("metric", {"load_1m": 0.5, "ok": True}, event_id=7)
    lines = frame.splitlines()
    assert lines[0] == "id: 7"
    assert lines[1] == "event: metric"
    assert lines[2].startswith("data: ")
    assert json.loads(lines[2][len("data: "):]) == {"load_1m": 0.5, "ok": True}
    assert frame.endswith("\n\n")

    sanitized = format_sse_event("bad\nevent", {"x": 1})
    assert "event: badevent\n" in sanitized
