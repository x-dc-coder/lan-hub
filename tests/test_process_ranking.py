"""Issue #3 回归测试：进程采集双榜并集、稳定排序、Windows 探针长度与前端排序/占比条契约。"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from lan_hub.devices import DeviceRecord
from lan_hub.metrics import (
    HostProcessCollector,
    _collect_processes_snapshot,
    collect_top_processes,
)
from lan_hub.telemetry import (
    TelemetryCollector,
    _normalize_processes_list,
)

INDEX_HTML = Path(__file__).resolve().parents[1] / "src" / "lan_hub" / "static" / "index.html"


def _make_device(
    device_id: str,
    *,
    telemetry_mode: str = "none",
    telemetry_url: str | None = None,
) -> DeviceRecord:
    return DeviceRecord(
        device_id=device_id,
        name=device_id,
        role="node",
        ip="192.168.220.22",
        mac=None,
        tailnet_ip="100.64.0.22",
        source="devices.yaml",
        lease_state="unknown",
        capabilities=(),
        upsnap_id=None,
        telemetry_mode=telemetry_mode,
        telemetry_url=telemetry_url,
    )


def _write_proc_entry(
    proc_root: Path,
    pid: int,
    name: str,
    rss_mb: float,
    ticks: int = 10,
    *,
    ppid: int = 1,
) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "status").write_text(
        f"Name:\t{name}\nPPid:\t{ppid}\nState:\tS (sleeping)\n"
        f"VmRSS:\t  {int(round(rss_mb * 1024))} kB\nThreads:\t2\n",
        encoding="utf-8",
    )
    (pdir / "stat").write_text(
        f"{pid} ({name}) S {ppid} 1 1 0 -1 0 0 0 0 0 {ticks} 0 0 0 20 0 2 0 0 0 0\n",
        encoding="utf-8",
    )


def _setup_proc_root(tmp_path: Path) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").write_text(
        "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n", encoding="utf-8"
    )
    (proc / "stat").write_text("cpu  100 0 0 300 0 0 0 0\n", encoding="utf-8")
    return proc


def _make_raw_procs(
    *,
    hot_count: int = 8,
    mem_count: int = 20,
    hot_cpu: float = 80.0,
) -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    for i in range(hot_count):
        procs.append(
            {
                "pid": 9000 + i,
                "name": f"hot-{i}",
                "state": "R",
                "rss_mb": 1.0,
                "threads": 1,
                "cpu_pct": hot_cpu - i,
                "mem_pct": 0.1,
            }
        )
    for i in range(mem_count):
        procs.append(
            {
                "pid": 1000 + i,
                "name": f"mem-{i}",
                "state": "S",
                "rss_mb": float(100 + i),
                "threads": 2,
                "cpu_pct": 0.0,
                "mem_pct": 10.0,
            }
        )
    return procs


def test_zero_cpu_does_not_crowd_top_memory_processes(tmp_path: Path) -> None:
    proc = _setup_proc_root(tmp_path)
    for i in range(20):
        _write_proc_entry(proc, 1000 + i, f"mem-{i}", float(100 + i))

    # collect_top_processes：全零 CPU 时双榜保留模式仍应返回完整 Top 15 内存大户
    items = collect_top_processes(
        proc_root=proc, limit=15, include_usage=True, preserve_both_tops=True
    )
    assert len(items) == 15
    assert [p["pid"] for p in items] == [1019 - i for i in range(15)]

    raw_procs = _make_raw_procs(hot_count=0, mem_count=20)
    normalized = _normalize_processes_list(
        {"processes": raw_procs}, limit=15, preserve_both_tops=True
    )
    assert len(normalized) == 15
    assert [p["pid"] for p in normalized] == [1019 - i for i in range(15)]


def test_preserve_both_tops_keeps_mem_rank_8_to_15_alongside_high_cpu(tmp_path: Path) -> None:
    proc = _setup_proc_root(tmp_path)
    for i in range(20):
        _write_proc_entry(proc, 1000 + i, f"mem-{i}", float(100 + i))
    for i in range(8):
        _write_proc_entry(proc, 2000 + i, f"hot-{i}", 1.0)

    collector = HostProcessCollector(proc_root=proc)
    collector(15)

    # 第二次采样：总 CPU 增加 100 ticks，8 个热进程各增加 10 ticks => 各 10%
    (proc / "stat").write_text("cpu  180 0 0 320 0 0 0 0\n", encoding="utf-8")
    for i in range(8):
        _write_proc_entry(proc, 2000 + i, f"hot-{i}", 1.0, ticks=20)

    result = collector(15, preserve_both_tops=True)
    pids = {p["pid"] for p in result}
    assert len(result) == 23
    # 完整 Top 15 内存大户（rss 119..105 MB）与 8 个高 CPU 低内存进程同时保留
    assert {1005 + i for i in range(15)}.issubset(pids)
    assert {2000 + i for i in range(8)}.issubset(pids)
    assert all(p["cpu_pct"] == 10.0 for p in result if p["pid"] >= 2000)

    # 归一化路径同样保留 23 条并集，且不丢失第 8-15 位内存大户
    normalized = _normalize_processes_list(
        {"processes": _make_raw_procs()}, limit=15, preserve_both_tops=True
    )
    assert len(normalized) == 23
    norm_pids = {p["pid"] for p in normalized}
    assert {1005 + i for i in range(15)}.issubset(norm_pids)
    assert {9000 + i for i in range(8)}.issubset(norm_pids)

    # 默认兼容模式仍保持 len <= 15 且保留高 CPU 进程
    compat = _normalize_processes_list({"processes": _make_raw_procs()}, limit=15)
    assert len(compat) == 15
    assert {9000 + i for i in range(8)}.issubset({p["pid"] for p in compat})


def test_collect_processes_snapshot_preserve_both_tops_with_active_cpu(tmp_path: Path) -> None:
    proc = _setup_proc_root(tmp_path)
    for i in range(20):
        _write_proc_entry(proc, 1000 + i, f"mem-{i}", float(100 + i), ticks=10)
    for i in range(8):
        _write_proc_entry(proc, 2000 + i, f"hot-{i}", 1.0, ticks=10)

    prev_ticks = {1000 + i: 10 for i in range(20)}
    prev_ticks.update({2000 + i: 10 for i in range(8)})
    for i in range(8):
        _write_proc_entry(proc, 2000 + i, f"hot-{i}", 1.0, ticks=20)

    snapshot, _ = _collect_processes_snapshot(
        proc,
        15,
        include_usage=True,
        prev_proc_ticks=prev_ticks,
        total_cpu_delta=100,
        preserve_both_tops=True,
    )
    assert len(snapshot) == 23
    pids = {p["pid"] for p in snapshot}
    assert {1005 + i for i in range(15)}.issubset(pids)
    assert {2000 + i for i in range(8)}.issubset(pids)


def test_backend_secondary_sort_keys_are_deterministic(tmp_path: Path) -> None:
    raw_procs = [
        {"pid": 30, "name": "a", "rss_mb": 50.0, "cpu_pct": 5.0},
        {"pid": 20, "name": "b", "rss_mb": 50.0, "cpu_pct": 20.0},
        {"pid": 10, "name": "c", "rss_mb": 50.0, "cpu_pct": None},
        {"pid": 40, "name": "d", "rss_mb": 50.0, "cpu_pct": 5.0},
        {"pid": 50, "name": "e", "rss_mb": 60.0, "cpu_pct": 0.0},
    ]
    normalized = _normalize_processes_list({"processes": raw_procs}, limit=15)
    assert [p["pid"] for p in normalized] == [50, 20, 30, 40, 10]

    proc = _setup_proc_root(tmp_path)
    # 相同 rss_mb 下：cpu_pct 降序 -> pid 升序
    _write_proc_entry(proc, 200, "p200", 50.0, ticks=10)
    _write_proc_entry(proc, 100, "p100", 50.0, ticks=10)
    _write_proc_entry(proc, 150, "p150", 50.0, ticks=10)
    _write_proc_entry(proc, 50, "p50", 50.0, ticks=10)
    prev_ticks = {200: 10, 100: 10, 150: 10, 50: 10}
    _write_proc_entry(proc, 200, "p200", 50.0, ticks=40)  # +30 => 30%
    _write_proc_entry(proc, 100, "p100", 50.0, ticks=20)  # +10 => 10%
    _write_proc_entry(proc, 150, "p150", 50.0, ticks=20)  # +10 => 10%
    _write_proc_entry(proc, 50, "p50", 50.0, ticks=10)  # +0 => 0%

    items, _ = _collect_processes_snapshot(
        proc,
        15,
        include_usage=True,
        prev_proc_ticks=prev_ticks,
        total_cpu_delta=100,
    )
    assert [p["pid"] for p in items] == [200, 100, 150, 50]


def test_windows_probe_script_is_compact_and_filters_active_cpu() -> None:
    from lan_hub.telemetry import (
        _SSH_WINDOWS_PROBE_CMD,
        _WINDOWS_PROBE_B64,
        _WINDOWS_PROBE_SCRIPT,
    )

    assert len(_WINDOWS_PROBE_B64) < 6000
    assert len(_SSH_WINDOWS_PROBE_CMD) < 7500
    assert "cpu_pct -gt 0" in _WINDOWS_PROBE_SCRIPT
    # 既有静态契约保持兼容
    assert "[math]::Max(0.0,[double](" in _WINDOWS_PROBE_SCRIPT
    assert "[math]::Min(100.0,[double](" in _WINDOWS_PROBE_SCRIPT
    assert "[math]::Max(0," not in _WINDOWS_PROBE_SCRIPT
    assert "[math]::Min(100," not in _WINDOWS_PROBE_SCRIPT


def test_linux_probe_script_filters_active_cpu_for_top_cpu() -> None:
    from lan_hub.telemetry import _LINUX_PROBE_SCRIPT

    compile(_LINUX_PROBE_SCRIPT, "<linux_probe>", "exec")
    assert "top_cpu=" in _LINUX_PROBE_SCRIPT
    assert "top_mem=" in _LINUX_PROBE_SCRIPT
    assert "[:15]" in _LINUX_PROBE_SCRIPT
    assert re.search(r"cpu_pct'\]\s*>\s*0", _LINUX_PROBE_SCRIPT) is not None


def test_telemetry_http_and_default_local_use_preserve_both_tops(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"cpu_pct": 12.0, "processes": _make_raw_procs()}
    collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_collector=lambda limit: [],
        http_transport=lambda url, timeout: (200, json.dumps(payload)),
        cache_ttl_sec=0.0,
    )
    dev = _make_device(
        "gpu220",
        telemetry_mode="http_json",
        telemetry_url="http://192.168.220.22:18025/api/status",
    )
    snap = collector.collect_device(dev)
    assert snap["status"] == "ok"
    assert len(snap["processes"]) == 23
    pids = {p["pid"] for p in snap["processes"]}
    assert {1005 + i for i in range(15)}.issubset(pids)
    assert {9000 + i for i in range(8)}.issubset(pids)

    # 默认本机采集器包装后应以 preserve_both_tops=True 调用 HostProcessCollector
    calls: list[tuple[int, bool]] = []

    class FakeHostProcessCollector:
        def __call__(self, limit: int = 15, *, preserve_both_tops: bool = False) -> list[dict[str, Any]]:
            calls.append((limit, preserve_both_tops))
            return [
                {
                    "pid": 1,
                    "name": "init",
                    "state": "S",
                    "rss_mb": 1.0,
                    "threads": 1,
                    "cpu_pct": 0.0,
                    "mem_pct": 0.1,
                }
            ]

    monkeypatch.setattr("lan_hub.telemetry.HostProcessCollector", FakeHostProcessCollector)
    local_collector = TelemetryCollector(
        host_metrics_collector=lambda: {"timestamp": 1.0, "degraded": False},
        process_top_n=15,
        cache_ttl_sec=0.0,
    )
    local_snap = local_collector.collect_device(_make_device("dc-pi", telemetry_mode="local"))
    assert local_snap["status"] == "ok"
    assert calls == [(15, True)]


def _extract_js_function(html: str, name: str) -> str:
    marker = f"function {name}("
    start = html.find(marker)
    assert start != -1, f"index.html 缺少函数 {name}"
    brace_start = html.find("{", start)
    assert brace_start != -1
    depth = 0
    for idx in range(brace_start, len(html)):
        ch = html[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return html[start : idx + 1]
    raise AssertionError(f"函数 {name} 花括号未闭合")


def test_frontend_process_sort_and_bar_contract_static() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "p.cpu !== null && p.cpu > 0" in html
    assert "state.procSortTouched = false" not in html
    assert "procSortTouched = true" in html
    for name in ("procCpuRank", "sortProcessesForView", "procBarWidth", "procPeakFlag"):
        _extract_js_function(html, name)
    assert "sortProcessesForView(procs, sortKey)" in html
    assert "procBarWidth(val, sortKey, maxVal)" in html
    assert "procPeakFlag(rawMaxVal, sortKey, val, idx)" in html


def test_frontend_process_sort_bar_and_peak_behavior(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 不可用，跳过前端 JS 行为验证")

    html = INDEX_HTML.read_text(encoding="utf-8")
    funcs = "\n".join(
        _extract_js_function(html, name)
        for name in ("procCpuRank", "sortProcessesForView", "procBarWidth", "procPeakFlag")
    )
    any_match = re.search(r"const anyCpu = ([^;]+);", html)
    assert any_match is not None
    any_expr = any_match.group(1)

    script = f"""
const assert = require("assert");
{funcs}
const anyCpu = (procs) => {any_expr};
assert.strictEqual(anyCpu([{{cpu: null}}, {{cpu: 0}}]), false);
assert.strictEqual(anyCpu([{{cpu: null}}, {{cpu: 0.3}}]), true);

// CPU 视图：cpu 降序(null 视作 -1) -> rssMb 降序 -> pid 升序
const cpuSorted = sortProcessesForView([
  {{pid: 30, cpu: 5, rssMb: 10}},
  {{pid: 20, cpu: null, rssMb: 99}},
  {{pid: 40, cpu: 5, rssMb: 10}},
  {{pid: 10, cpu: 5, rssMb: 20}},
], "cpu");
assert.deepStrictEqual(cpuSorted.map((p) => p.pid), [10, 30, 40, 20]);

// 内存视图：rssMb 降序 -> cpu 降序(null 视作 -1) -> pid 升序
const memSorted = sortProcessesForView([
  {{pid: 30, cpu: 5, rssMb: 10}},
  {{pid: 10, cpu: null, rssMb: 10}},
  {{pid: 40, cpu: 20, rssMb: 10}},
  {{pid: 20, cpu: 5, rssMb: 10}},
  {{pid: 50, cpu: 0, rssMb: 20}},
], "mem");
assert.deepStrictEqual(memSorted.map((p) => p.pid), [50, 40, 20, 30, 10]);

// CPU 视图进度条按绝对 100% 映射，微小读数不再满格
assert.strictEqual(procBarWidth(0.3, "cpu", 0.3), 1);
assert.strictEqual(procBarWidth(1.7, "cpu", 1.7), 2);
assert.strictEqual(procBarWidth(50, "cpu", 50), 50);
assert.strictEqual(procBarWidth(0, "cpu", 50), 0);
assert.strictEqual(procBarWidth(-2, "cpu", 50), 0);
assert.strictEqual(procBarWidth(120, "cpu", 120), 100);

// 内存视图按当前列表最大值相对缩放
assert.strictEqual(procBarWidth(50, "mem", 200), 25);
assert.strictEqual(procBarWidth(1, "mem", 1000), 1);
assert.strictEqual(procBarWidth(0, "mem", 200), 0);
assert.strictEqual(procBarWidth(200, "mem", 200), 100);

// 峰值高亮阈值：CPU 视图 rawMaxVal/val 均需 >= 5，内存视图仅首行且有峰值
assert.strictEqual(procPeakFlag(0.3, "cpu", 0.3, 0), false);
assert.strictEqual(procPeakFlag(1.7, "cpu", 1.7, 0), false);
assert.strictEqual(procPeakFlag(5, "cpu", 5, 0), true);
assert.strictEqual(procPeakFlag(50, "cpu", 50, 1), false);
assert.strictEqual(procPeakFlag(50, "cpu", 4, 0), false);
assert.strictEqual(procPeakFlag(10, "mem", 10, 0), true);
assert.strictEqual(procPeakFlag(10, "mem", 10, 1), false);
assert.strictEqual(procPeakFlag(0, "mem", 0, 0), false);

console.log("FRONTEND_OK");
"""
    js_file = tmp_path / "frontend_contract.js"
    js_file.write_text(script, encoding="utf-8")
    completed = subprocess.run(
        [node, str(js_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "FRONTEND_OK" in completed.stdout
