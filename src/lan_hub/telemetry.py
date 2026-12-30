"""多主机资源与进程只读采集聚合器（纯标准库、纯内存 TTL 缓存、零落盘）。"""

from __future__ import annotations

import base64
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import ipaddress
import json
import re
import shlex
import subprocess
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import ProxyHandler, Request, build_opener

from lan_hub.config import DEFAULT_PROCESS_TOP_N, DEFAULT_TELEMETRY_TIMEOUT_SEC
from lan_hub.devices import DeviceRecord, normalize_ssh_os
from lan_hub.metrics import HostMetricsCollector, HostProcessCollector, RingBuffer

HttpGetTransport = Callable[[str, float], tuple[int, str]]
SshRunner = Callable[[list[str], float], tuple[int, str, str]]
HostMetricsFn = Callable[[], dict[str, Any]]
ProcessListFn = Callable[[int], list[dict[str, Any]]]

_TAILNET_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_HHMMSS_RE = re.compile(r"^(\d{1,2}):(\d{2}):(\d{2})$")
_MAX_REMOTE_HISTORY_SEED = 60

# 远端固定只读 Linux 采集脚本（绝不拼接任何用户输入）
_LINUX_PROBE_SCRIPT = (
    "import json,os,shutil,subprocess,time\n"
    "def rstat():\n"
    " f=[int(x) for x in open('/proc/stat').readline().split()[1:9]]\n"
    " return sum(f),f[3]+(f[4] if len(f)>4 else 0)\n"
    "def rprocs():\n"
    " res={}\n"
    " for d in os.listdir('/proc'):\n"
    "  if not d.isdigit(): continue\n"
    "  try:\n"
    "   s=open('/proc/'+d+'/stat').read()\n"
    "   rp=s.rfind(')')\n"
    "   if rp==-1: continue\n"
    "   ps=s[rp+2:].split()\n"
    "   res[int(d)]=int(ps[11])+int(ps[12])\n"
    "  except Exception: pass\n"
    " return res\n"
    "t1,i1=rstat();p1=rprocs();time.sleep(0.25);t2,i2=rstat();p2=rprocs()\n"
    "dt=max(0,t2-t1);di=max(0,i2-i1)\n"
    "cpu_pct=round(max(0.0,min(100.0,(1.0-di/dt)*100.0)),1) if dt>0 else 0.0\n"
    "try: cores=sum(1 for ln in open('/proc/cpuinfo') if ln.startswith('processor')) or (os.cpu_count() or 1)\n"
    "except Exception: cores=os.cpu_count() or 1\n"
    "l=open('/proc/loadavg').read().split()\n"
    "try: uptime=round(float(open('/proc/uptime').read().split()[0]),1)\n"
    "except Exception: uptime=None\n"
    "m={k.strip():int(v.split()[0]) for k,v in (x.split(':',1) for x in open('/proc/meminfo') if ':' in x)}\n"
    "tot=m.get('MemTotal',0);avail=m.get('MemAvailable',m.get('MemFree',0));used=max(0,tot-avail)\n"
    "d=shutil.disk_usage('/')\n"
    "temp=None\n"
    "try: temp=round(float(open('/sys/class/thermal/thermal_zone0/temp').read().strip())/1000.0,1)\n"
    "except Exception: pass\n"
    "items=[]\n"
    "for pid,tk2 in p2.items():\n"
    " try:\n"
    "  st={}\n"
    "  for ln in open('/proc/'+str(pid)+'/status'):\n"
    "   if ':' in ln:\n"
    "    k,v=ln.split(':',1);st[k.strip()]=v.strip()\n"
    "  rss_kb=int(st.get('VmRSS','0').split()[0]) if st.get('VmRSS') else 0\n"
    "  thr=int(st.get('Threads','1').split()[0]) if st.get('Threads') else 1\n"
    "  name=st.get('Name','pid-'+str(pid))\n"
    "  state=(st.get('State','?')[:1] or '?')\n"
    "  dp=max(0,tk2-p1.get(pid,tk2))\n"
    "  pcpu=round(dp/dt*100.0,1) if dt>0 else 0.0\n"
    "  pmem=round(rss_kb/tot*100.0,1) if tot>0 else 0.0\n"
    "  items.append({'pid':pid,'name':name,'state':state,'rss_mb':round(rss_kb/1024.0,1),'threads':thr,'cpu_pct':pcpu,'mem_pct':pmem})\n"
    " except Exception: pass\n"
    "top_cpu=sorted(items,key=lambda x:(-x['cpu_pct'],-x['rss_mb'],x['pid']))[:8]\n"
    "top_mem=sorted(items,key=lambda x:(-x['rss_mb'],-x['cpu_pct'],x['pid']))[:12]\n"
    "seen=set();procs=[]\n"
    "for it in top_cpu+top_mem:\n"
    " if it['pid'] in seen: continue\n"
    " seen.add(it['pid']);procs.append(it)\n"
    " if len(procs)>=15: break\n"
    "gpu=None\n"
    "try:\n"
    " r=subprocess.run(['nvidia-smi','--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit','--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=2)\n"
    " if r.returncode==0 and r.stdout.strip():\n"
    "  fs=[x.strip() for x in r.stdout.strip().splitlines()[0].split(',')]\n"
    "  def pf(idx):\n"
    "   try: return round(float(fs[idx]),1)\n"
    "   except Exception: return None\n"
    "  mu=pf(2);mt=pf(3)\n"
    "  vp=round(min(100.0,max(0.0,mu/mt*100.0)),1) if (mu is not None and mt and mt>0) else None\n"
    "  gpu={'model':fs[0] if fs else None,'util_pct':pf(1),'vram_used_mb':mu,'vram_total_mb':mt,'vram_pct':vp,'temp_c':pf(4),'power_w':pf(5),'power_max_w':pf(6)}\n"
    "except Exception: pass\n"
    "print(json.dumps({'cpu_pct':cpu_pct,'cpu_cores':cores,'temp_c':temp,'load_1m':float(l[0]),'load_5m':float(l[1]),'load_15m':float(l[2]),'uptime_sec':uptime,'mem_total_mb':round(tot/1024.0,1),'mem_used_mb':round(used/1024.0,1),'mem_available_mb':round(avail/1024.0,1),'mem_used_pct':round(used/tot*100.0,1) if tot else None,'disk_used_pct':round(d.used/d.total*100.0,1) if d.total else None,'disk_free_gb':round(d.free/1073741824.0,2),'gpu':gpu,'processes':procs}))"
)
_SSH_READONLY_PROBE_CMD = f"python3 -c {shlex.quote(_LINUX_PROBE_SCRIPT)}"

# 远端固定只读 Windows PowerShell 采集脚本（UTF-16LE Base64 编码，防 CLIXML 与编码污染）
_WINDOWS_PROBE_SCRIPT = """$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$cpus = @(Get-CimInstance Win32_Processor)
$cores = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
if (-not $cores -or $cores -lt 1) { $cores = [Environment]::ProcessorCount }
$cpuPct = ($cpus | Measure-Object -Property LoadPercentage -Average).Average
if ($null -ne $cpuPct) { $cpuPct = [math]::Round([double]$cpuPct, 1) }
$maxMhz = ($cpus | Measure-Object -Property MaxClockSpeed -Maximum).Maximum
if ($maxMhz -and $maxMhz -gt 0) {
  $ghz = [math]::Round([double]$maxMhz / 1000.0, 2)
  $cpuDetail = "$cores 核 · $ghz GHz"
} else {
  $cpuDetail = "$cores 核"
}
$os = Get-CimInstance Win32_OperatingSystem
$memTotalMb = $null; $memAvailMb = $null; $memUsedMb = $null; $memPct = $null; $uptimeSec = $null
if ($os) {
  $memTotalMb = [math]::Round([double]$os.TotalVisibleMemorySize / 1024.0, 1)
  $memAvailMb = [math]::Round([double]$os.FreePhysicalMemory / 1024.0, 1)
  $memUsedMb = [math]::Round([math]::Max(0.0, $memTotalMb - $memAvailMb), 1)
  if ($memTotalMb -gt 0) { $memPct = [math]::Round(($memUsedMb / $memTotalMb) * 100.0, 1) }
  if ($os.LastBootUpTime) { $uptimeSec = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalSeconds, 1) }
}
$p1 = @{}
foreach ($p in Get-Process) {
  $p1[$p.Id] = if ($null -ne $p.CPU) { [double]$p.CPU } else { 0.0 }
}
Start-Sleep -Milliseconds 350
$items = @()
$totalBytes = if ($memTotalMb -and $memTotalMb -gt 0) { $memTotalMb * 1048576.0 } else { 0.0 }
$denom = 0.35 * [double]$cores
foreach ($p in Get-Process) {
  $c2 = if ($null -ne $p.CPU) { [double]$p.CPU } else { 0.0 }
  $c1 = if ($p1.ContainsKey($p.Id)) { $p1[$p.Id] } else { $c2 }
  $dc = [math]::Max(0.0, $c2 - $c1)
  $pCpu = if ($denom -gt 0) { [math]::Round([math]::Min(100.0, ($dc / $denom) * 100.0), 1) } else { 0.0 }
  $rssBytes = [double]$p.WorkingSet64
  $rssMb = [math]::Round($rssBytes / 1048576.0, 1)
  $pMem = if ($totalBytes -gt 0) { [math]::Round(($rssBytes / $totalBytes) * 100.0, 1) } else { 0.0 }
  $thr = if ($p.Threads) { [int]$p.Threads.Count } else { 0 }
  $items += [pscustomobject]@{
    pid = [int]$p.Id
    name = [string]$p.ProcessName
    state = 'R'
    rss_mb = $rssMb
    threads = $thr
    cpu_pct = $pCpu
    mem_pct = $pMem
  }
}
$topCpu = $items | Sort-Object -Property @{Expression='cpu_pct';Descending=$true}, @{Expression='rss_mb';Descending=$true} | Select-Object -First 8
$topMem = $items | Sort-Object -Property @{Expression='rss_mb';Descending=$true}, @{Expression='cpu_pct';Descending=$true} | Select-Object -First 12
$seen = @{}
$procs = @()
foreach ($it in @($topCpu) + @($topMem)) {
  if ($null -eq $it -or $seen.ContainsKey($it.pid)) { continue }
  $seen[$it.pid] = $true
  $procs += $it
  if ($procs.Count -ge 15) { break }
}
$gpu = $null
$nvsmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($nvsmi) {
  $rawGpu = & $nvsmi.Source --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit --format=csv,noheader,nounits 2>$null
  if ($LASTEXITCODE -eq 0 -and $rawGpu) {
    $line = ($rawGpu | Select-Object -First 1) -split ','
    if ($line.Count -ge 7) {
      $inv = [System.Globalization.CultureInfo]::InvariantCulture
      $ns = [System.Globalization.NumberStyles]::Float
      $parseF = { param($s) $v = 0.0; if ([double]::TryParse(($s.Trim()), $ns, $inv, [ref]$v)) { [math]::Round($v, 1) } else { $null } }
      $mu = & $parseF $line[2]
      $mt = & $parseF $line[3]
      $vp = if ($null -ne $mu -and $null -ne $mt -and $mt -gt 0) { [math]::Round([math]::Min(100.0, [math]::Max(0.0, ($mu / $mt) * 100.0)), 1) } else { $null }
      $gpu = [ordered]@{
        model = $line[0].Trim()
        util_pct = & $parseF $line[1]
        vram_used_mb = $mu
        vram_total_mb = $mt
        vram_pct = $vp
        temp_c = & $parseF $line[4]
        power_w = & $parseF $line[5]
        power_max_w = & $parseF $line[6]
      }
    }
  }
}
$out = [ordered]@{
  cpu_pct = $cpuPct
  cpu_cores = [int]$cores
  cpu_detail = $cpuDetail
  mem_total_mb = $memTotalMb
  mem_used_mb = $memUsedMb
  mem_available_mb = $memAvailMb
  mem_used_pct = $memPct
  uptime_sec = $uptimeSec
  gpu = $gpu
  processes = $procs
}
$out | ConvertTo-Json -Compress -Depth 4
"""
_WINDOWS_PROBE_B64 = base64.b64encode(_WINDOWS_PROBE_SCRIPT.encode("utf-16le")).decode("ascii")
_SSH_WINDOWS_PROBE_CMD = (
    f"powershell -NoProfile -NonInteractive -EncodedCommand {_WINDOWS_PROBE_B64}"
)


def _is_internal_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _TAILNET_IPV4_NET:
        return True
    return False


def validate_telemetry_url(url: str) -> str:
    """校验只读遥测 URL：仅允许内网/Tailnet/回环地址，严禁访问 :18020/v1/* 推理接口。"""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("telemetry_url 不能为空")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"telemetry_url 必须是合法的 http/https URL：{cleaned!r}")
    if parsed.port == 18020 and parsed.path.startswith("/v1"):
        raise ValueError("严禁采集推理接口 :18020/v1/*，请改用轻量只读状态端点（如 :18025/api/status）")

    host = parsed.hostname.strip().lower()
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            if not _HOSTNAME_RE.match(host):
                raise ValueError(f"telemetry_url 主机名非法：{host!r}")
        else:
            if not _is_internal_ip(addr):
                raise ValueError(f"telemetry_url 仅允许内网/Tailnet/回环 IP：{host!r}")
    return cleaned


def validate_ssh_target(target: str) -> str:
    """校验 SSH 目标（user@host 或 host），拒绝以 - 开头或含 shell 元字符。"""
    cleaned = target.strip()
    if not cleaned or not _SSH_TARGET_RE.match(cleaned):
        raise ValueError(f"ssh_target 格式非法或存在注入风险：{target!r}")
    return cleaned


def validate_ssh_identity(path: str) -> str:
    """校验专用只读 SSH 私钥路径，防止以 '-' 开头导致的 SSH 选项注入。"""
    cleaned = path.strip()
    if not cleaned:
        raise ValueError("ssh_identity 不能为空")
    if cleaned.startswith("-"):
        raise ValueError(f"ssh_identity 不能以 '-' 开头：{path!r}")
    if any(ch in cleaned for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"ssh_identity 包含非法控制字符：{path!r}")
    return cleaned


def _extract_json_object(raw: str) -> dict[str, Any]:
    """容错提取 JSON 对象：支持前后混有 MOTD 或 CLIXML 等非 JSON 杂行。"""
    text = raw.strip()
    if not text:
        raise ValueError("输出为空")
    try:
        parsed = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("未找到合法 JSON 对象") from None
        parsed = json.loads(text[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("JSON 根结构必须是对象")
    return parsed


def _default_http_get(url: str, timeout_sec: float) -> tuple[int, str]:
    # 绕过宿主机代理，确保直连内网/Tailnet 地址
    opener = build_opener(ProxyHandler({}))
    req = Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            return int(resp.status), body
    except HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")
        return int(exc.code), body
    except URLError as exc:
        raise OSError(f"HTTP 连接失败：{exc.reason}") from exc


def _default_ssh_runner(cmd: list[str], timeout_sec: float) -> tuple[int, str, str]:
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


def _to_float_or_none(value: Any, *, digits: int = 1) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return round(float(value), digits)
    except (TypeError, ValueError):
        return None


def _gib_to_mb(value: Any) -> float | None:
    gib = _to_float_or_none(value, digits=4)
    if gib is None:
        return None
    return round(gib * 1024.0, 1)


def _parse_hhmmss_ts(raw_t: str, now_dt: datetime, now_ts: float) -> float | None:
    match = _HHMMSS_RE.match(raw_t)
    if not match:
        return None
    hh, mm, ss = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
        return None
    candidate = now_dt.replace(hour=hh, minute=mm, second=ss, microsecond=0).timestamp()
    # 处理跨午夜场景：若时间明显在未来，则回推一天
    if candidate > now_ts + 60.0:
        candidate -= 86400.0
    return round(candidate, 3)


def _normalize_gpu_dict(
    source: dict[str, Any],
    *,
    fallback_gpu_model: str | None = None,
) -> dict[str, Any] | None:
    raw_gpu = source.get("gpu") if isinstance(source.get("gpu"), dict) else None
    flat_keys = (
        "gpu_model",
        "gpu_util_pct",
        "vram_used_mb",
        "vram_total_mb",
        "vram_pct",
        "gpu_temp_c",
        "gpu_power_w",
        "gpu_power_max_w",
    )
    has_flat = any(k in source and source[k] is not None for k in flat_keys)
    if raw_gpu is None and not has_flat and not fallback_gpu_model:
        return None

    def pick_gpu(keys: tuple[str, ...], flat_key: str) -> Any:
        if raw_gpu is not None:
            for k in keys:
                if k in raw_gpu and raw_gpu[k] is not None:
                    return raw_gpu[k]
        return source.get(flat_key)

    model_val = (
        (raw_gpu.get("model") if raw_gpu else None)
        or (raw_gpu.get("name") if raw_gpu else None)
        or source.get("gpu_model")
        or fallback_gpu_model
    )
    model = str(model_val).strip() if model_val is not None and str(model_val).strip() else None

    util_pct = _to_float_or_none(pick_gpu(("util_pct", "util_gpu_pct"), "gpu_util_pct"))
    vram_used_mb = _to_float_or_none(pick_gpu(("vram_used_mb", "mem_used_mib"), "vram_used_mb"))
    vram_total_mb = _to_float_or_none(
        pick_gpu(("vram_total_mb", "mem_total_mib"), "vram_total_mb")
    )
    vram_pct = _to_float_or_none(pick_gpu(("vram_pct", "mem_pct"), "vram_pct"))
    if vram_pct is None and vram_used_mb is not None and vram_total_mb and vram_total_mb > 0:
        vram_pct = round(min(100.0, max(0.0, (vram_used_mb / vram_total_mb) * 100.0)), 1)
    temp_c = _to_float_or_none(pick_gpu(("temp_c",), "gpu_temp_c"))
    power_w = _to_float_or_none(pick_gpu(("power_w",), "gpu_power_w"))
    power_max_w = _to_float_or_none(pick_gpu(("power_max_w", "power_limit_w"), "gpu_power_max_w"))
    return {
        "model": model,
        "util_pct": util_pct,
        "vram_used_mb": vram_used_mb,
        "vram_total_mb": vram_total_mb,
        "vram_pct": vram_pct,
        "temp_c": temp_c,
        "power_w": power_w,
        "power_max_w": power_max_w,
    }


def _normalize_metrics_dict(
    payload: dict[str, Any],
    *,
    fallback_gpu_model: str | None = None,
) -> dict[str, Any]:
    source = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else payload
    keys = (
        "cpu_pct",
        "cpu_cores",
        "cpu_detail",
        "temp_c",
        "load_1m",
        "load_5m",
        "load_15m",
        "uptime_sec",
        "mem_total_mb",
        "mem_used_mb",
        "mem_available_mb",
        "mem_used_pct",
        "disk_used_pct",
        "disk_free_gb",
    )
    out: dict[str, Any] = {}
    for key in keys:
        if key in source:
            out[key] = source[key]

    # 兼容 gpu220:18025/api/status 的嵌套 host 结构（GiB 自动换算 MiB/MB）
    host = source.get("host") if isinstance(source.get("host"), dict) else None
    if host is not None:
        for key in keys:
            if key not in out and key in host:
                out[key] = host[key]
        if "mem_total_mb" not in out and "mem_total_gib" in host:
            mb = _gib_to_mb(host.get("mem_total_gib"))
            if mb is not None:
                out["mem_total_mb"] = mb
        if "mem_used_mb" not in out and "mem_used_gib" in host:
            mb = _gib_to_mb(host.get("mem_used_gib"))
            if mb is not None:
                out["mem_used_mb"] = mb
        if "mem_available_mb" not in out and "mem_avail_gib" in host:
            mb = _gib_to_mb(host.get("mem_avail_gib"))
            if mb is not None:
                out["mem_available_mb"] = mb
        if "mem_used_pct" not in out and "mem_pct" in host:
            pct = _to_float_or_none(host.get("mem_pct"))
            if pct is not None:
                out["mem_used_pct"] = pct

    gpu = _normalize_gpu_dict(source, fallback_gpu_model=fallback_gpu_model)
    if gpu is not None:
        out["gpu"] = gpu
    return out


def _normalize_remote_history(
    payload: dict[str, Any],
    *,
    fallback_vram_total_mb: float | None,
    now_ts: float,
    max_points: int = _MAX_REMOTE_HISTORY_SEED,
) -> list[dict[str, Any]]:
    raw = payload.get("history")
    if not isinstance(raw, list) or not raw:
        return []
    cap = max(1, min(_MAX_REMOTE_HISTORY_SEED, int(max_points)))
    sliced = raw[-cap:]
    now_dt = datetime.fromtimestamp(now_ts)
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(sliced):
        if not isinstance(item, dict):
            continue
        ts_val = _to_float_or_none(item.get("ts"), digits=3)
        if ts_val is None:
            ts_val = _to_float_or_none(item.get("timestamp"), digits=3)
        if ts_val is None and isinstance(item.get("t"), str):
            ts_val = _parse_hhmmss_ts(item["t"].strip(), now_dt, now_ts)
        if ts_val is None:
            ts_val = round(now_ts - (len(sliced) - idx) * 5.0, 3)

        util_val = _to_float_or_none(
            item.get("gpu_util_pct")
            if "gpu_util_pct" in item
            else (item.get("util_pct") if "util_pct" in item else item.get("util"))
        )
        vram_pct = _to_float_or_none(
            item.get("gpu_vram_pct") if "gpu_vram_pct" in item else item.get("vram_pct")
        )
        if (
            vram_pct is None
            and "vram" in item
            and fallback_vram_total_mb
            and fallback_vram_total_mb > 0
        ):
            vram_mib = _to_float_or_none(item.get("vram"))
            if vram_mib is not None:
                vram_pct = round(
                    min(100.0, max(0.0, (vram_mib / fallback_vram_total_mb) * 100.0)), 1
                )
        temp_val = _to_float_or_none(
            item.get("gpu_temp_c")
            if "gpu_temp_c" in item
            else (item.get("temp_c") if "temp_c" in item else item.get("temp"))
        )
        out.append(
            {
                "ts": ts_val,
                "cpu_pct": _to_float_or_none(item.get("cpu_pct")),
                "mem_used_pct": _to_float_or_none(item.get("mem_used_pct")),
                "gpu_util_pct": util_val,
                "gpu_vram_pct": vram_pct,
                "gpu_temp_c": temp_val,
            }
        )
    return out


def _normalize_processes_list(payload: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    raw_list = payload.get("processes")
    if not isinstance(raw_list, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("pid", 0))
        except (TypeError, ValueError):
            pid = 0
        try:
            rss_mb = round(float(item.get("rss_mb", 0.0)), 1)
        except (TypeError, ValueError):
            rss_mb = 0.0
        try:
            threads = int(item.get("threads", 1))
        except (TypeError, ValueError):
            threads = 1
        out.append(
            {
                "pid": pid,
                "name": str(item.get("name") or f"pid-{pid}"),
                "state": str(item.get("state") or "?")[:1],
                "rss_mb": rss_mb,
                "threads": max(0, threads),
                "cpu_pct": _to_float_or_none(item.get("cpu_pct")),
                "mem_pct": _to_float_or_none(item.get("mem_pct")),
            }
        )
    out.sort(key=lambda p: (-p["rss_mb"], p["pid"]))
    return out[: max(1, limit)]


def _build_ssh_setup_hint(device: DeviceRecord) -> str | None:
    if (device.telemetry_mode or "none") != "ssh_readonly":
        return None
    target = device.ssh_target or "<user>@<host>"
    id_part = ""
    if device.ssh_identity:
        try:
            validated = validate_ssh_identity(device.ssh_identity)
        except ValueError:
            validated = None
        if validated is not None:
            id_part = f"-i {validated} -o IdentitiesOnly=yes "
    check_cmd = "whoami" if normalize_ssh_os(device.ssh_os) == "windows" else "python3 --version"
    return f"请确认免密只读 SSH 已就绪：ssh -o BatchMode=yes {id_part}{target} '{check_cmd}'"


class TelemetryCollector:
    """支持 local / http_json / ssh_readonly / none 的纯内存多主机采集聚合器。"""

    def __init__(
        self,
        *,
        host_metrics_collector: HostMetricsFn | None = None,
        process_collector: ProcessListFn | None = None,
        http_transport: HttpGetTransport | None = None,
        ssh_runner: SshRunner | None = None,
        process_top_n: int = DEFAULT_PROCESS_TOP_N,
        timeout_sec: float = DEFAULT_TELEMETRY_TIMEOUT_SEC,
        cache_ttl_sec: float = 5.0,
        history_capacity: int = 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._host_metrics = (
            HostMetricsCollector() if host_metrics_collector is None else host_metrics_collector
        )
        self._process_collector = (
            HostProcessCollector() if process_collector is None else process_collector
        )
        self._http_transport = _default_http_get if http_transport is None else http_transport
        self._ssh_runner = _default_ssh_runner if ssh_runner is None else ssh_runner
        self._process_top_n = max(1, int(process_top_n))
        self._timeout_sec = float(timeout_sec)
        self._cache_ttl_sec = max(0.0, float(cache_ttl_sec))
        self._history_capacity = max(1, int(history_capacity))
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._history_lock = threading.Lock()
        self._history: dict[str, RingBuffer[dict[str, Any]]] = {}

    def _seed_remote_history_if_sparse(
        self,
        device_id: str,
        points: list[dict[str, Any]],
    ) -> None:
        if not points:
            return
        with self._history_lock:
            buf = self._history.get(device_id)
            if buf is None:
                buf = RingBuffer(self._history_capacity)
                self._history[device_id] = buf
            if len(buf) >= 2:
                return
            for pt in points:
                buf.append(pt)

    def _record_history(self, device_id: str, snapshot: dict[str, Any]) -> None:
        metrics = snapshot.get("metrics")
        if not isinstance(metrics, dict):
            return
        gpu = metrics.get("gpu") if isinstance(metrics.get("gpu"), dict) else None
        point = {
            "ts": snapshot["collected_at"],
            "cpu_pct": metrics.get("cpu_pct"),
            "mem_used_pct": metrics.get("mem_used_pct"),
            "gpu_util_pct": gpu.get("util_pct") if gpu else None,
            "gpu_vram_pct": gpu.get("vram_pct") if gpu else None,
            "gpu_temp_c": gpu.get("temp_c") if gpu else None,
        }
        with self._history_lock:
            buf = self._history.get(device_id)
            if buf is None:
                buf = RingBuffer(self._history_capacity)
                self._history[device_id] = buf
        buf.append(point)

    def _get_history(self, device_id: str) -> list[dict[str, Any]]:
        with self._history_lock:
            buf = self._history.get(device_id)
        return buf.snapshot() if buf is not None else []

    def _local_virtual_device(self) -> DeviceRecord:
        return DeviceRecord(
            device_id="local",
            name="本机 (dc-pi)",
            role="router",
            ip=None,
            mac=None,
            tailnet_ip=None,
            source="local",
            lease_state="unknown",
            capabilities=("monitor",),
            telemetry_mode="local",
        )

    def _collect_uncached(
        self,
        device: DeviceRecord,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        mode = device.telemetry_mode or "none"
        now = round(self._clock(), 3)
        base: dict[str, Any] = {
            "device_id": device.device_id,
            "name": device.name,
            "role": device.role,
            "ip": device.ip,
            "mac": device.mac,
            "tailnet_ip": device.tailnet_ip,
            "os_name": device.os_name,
            "hardware": device.hardware,
            "gpu_model": device.gpu_model,
            "capabilities": list(device.capabilities),
            "shutdown_mode": device.shutdown_mode,
            "mode": mode,
            "collected_at": now,
            "status": "unconfigured",
            "error": None,
            "ssh_setup_hint": None,
            "metrics": None,
            "processes": [],
        }

        if mode == "none":
            return base, []

        if mode == "local":
            try:
                raw_metrics = self._host_metrics()
                processes = self._process_collector(self._process_top_n)
            except Exception as exc:  # noqa: BLE001
                base["status"] = "unreachable"
                base["error"] = f"本机采集失败：{exc}"
                return base, []
            metrics = dict(raw_metrics) if isinstance(raw_metrics, dict) else {}
            if device.gpu_model and not isinstance(metrics.get("gpu"), dict):
                metrics["gpu"] = _normalize_gpu_dict(metrics, fallback_gpu_model=device.gpu_model)
            base["status"] = "ok"
            base["metrics"] = metrics
            base["processes"] = processes
            return base, []

        if mode == "http_json":
            if not device.telemetry_url:
                base["status"] = "unconfigured"
                base["error"] = "缺少 telemetry_url"
                return base, []
            try:
                url = validate_telemetry_url(device.telemetry_url)
                status_code, body = self._http_transport(url, self._timeout_sec)
            except ValueError as exc:
                base["status"] = "unreachable"
                base["error"] = str(exc)
                return base, []
            except OSError as exc:
                base["status"] = "unreachable"
                base["error"] = f"HTTP 采集失败：{exc}"
                return base, []
            if not (200 <= status_code < 300):
                base["status"] = "unreachable"
                base["error"] = f"HTTP 采集返回非 2xx：{status_code}"
                return base, []
            try:
                payload = json.loads(body)
            except ValueError:
                base["status"] = "unreachable"
                base["error"] = "遥测端点返回的不是合法 JSON"
                return base, []
            if not isinstance(payload, dict):
                base["status"] = "unreachable"
                base["error"] = "遥测端点 JSON 根结构必须是对象"
                return base, []
            metrics = _normalize_metrics_dict(payload, fallback_gpu_model=device.gpu_model)
            gpu_info = metrics.get("gpu") if isinstance(metrics.get("gpu"), dict) else None
            remote_history = _normalize_remote_history(
                payload,
                fallback_vram_total_mb=gpu_info.get("vram_total_mb") if gpu_info else None,
                now_ts=now,
                max_points=min(_MAX_REMOTE_HISTORY_SEED, self._history_capacity),
            )
            base["status"] = "ok"
            base["metrics"] = metrics
            base["processes"] = _normalize_processes_list(payload, self._process_top_n)
            return base, remote_history

        if mode == "ssh_readonly":
            if not device.ssh_target:
                base["status"] = "unconfigured"
                base["error"] = "缺少 ssh_target"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []
            try:
                target = validate_ssh_target(device.ssh_target)
                identity = (
                    validate_ssh_identity(device.ssh_identity)
                    if device.ssh_identity is not None
                    else None
                )
            except ValueError as exc:
                base["status"] = "unreachable"
                base["error"] = str(exc)
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []

            connect_timeout = max(1, int(self._timeout_sec))
            cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                f"ConnectTimeout={connect_timeout}",
            ]
            if identity is not None:
                cmd.extend(["-i", identity, "-o", "IdentitiesOnly=yes"])
            ssh_os = normalize_ssh_os(device.ssh_os)
            probe_cmd = _SSH_WINDOWS_PROBE_CMD if ssh_os == "windows" else _SSH_READONLY_PROBE_CMD
            cmd.extend([target, probe_cmd])
            try:
                code, stdout, stderr = self._ssh_runner(cmd, self._timeout_sec)
            except FileNotFoundError:
                base["status"] = "unreachable"
                base["error"] = "未找到 ssh 可执行文件"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []
            except subprocess.TimeoutExpired:
                base["status"] = "unreachable"
                base["error"] = f"SSH 只读采集超时（>{self._timeout_sec}s）"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []
            except OSError as exc:
                base["status"] = "unreachable"
                base["error"] = f"SSH 采集失败：{exc}"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []

            if code != 0:
                detail = (stderr or stdout).strip()[:160] or f"退出码 {code}"
                base["status"] = "unreachable"
                base["error"] = f"SSH 返回异常：{detail}"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []
            try:
                payload = _extract_json_object(stdout)
            except ValueError:
                base["status"] = "unreachable"
                base["error"] = "SSH 只读输出不是合法 JSON"
                base["ssh_setup_hint"] = _build_ssh_setup_hint(device)
                return base, []
            base["status"] = "ok"
            base["metrics"] = _normalize_metrics_dict(
                payload, fallback_gpu_model=device.gpu_model
            )
            base["processes"] = _normalize_processes_list(payload, self._process_top_n)
            return base, []

        base["status"] = "unconfigured"
        return base, []

    def collect_device(self, device: DeviceRecord) -> dict[str, Any]:
        """采集单个设备快照（支持短 TTL 纯内存缓存，成功时记录历史采样）。"""
        now = self._clock()
        if self._cache_ttl_sec > 0:
            with self._cache_lock:
                cached = self._cache.get(device.device_id)
                if cached is not None and (now - cached[0]) < self._cache_ttl_sec:
                    return dict(cached[1])
        result, remote_history = self._collect_uncached(device)
        if result.get("status") == "ok":
            if remote_history:
                self._seed_remote_history_if_sparse(device.device_id, remote_history)
            self._record_history(device.device_id, result)
        if self._cache_ttl_sec > 0:
            with self._cache_lock:
                self._cache[device.device_id] = (now, result)
        return dict(result)

    def collect_all(self, devices: list[DeviceRecord]) -> list[dict[str, Any]]:
        """并发聚合全部受管主机快照，保持返回列表与目标顺序一致。"""
        has_local = any(dev.telemetry_mode == "local" for dev in devices)
        targets = devices if has_local else [self._local_virtual_device(), *devices]
        if len(targets) <= 1:
            return [self.collect_device(dev) for dev in targets]
        max_workers = min(4, len(targets))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            return list(executor.map(self.collect_device, targets))

    def collect_by_id(self, device_id: str, devices: list[DeviceRecord]) -> dict[str, Any] | None:
        """按 device_id 采集单个主机快照并附带内存历史缓冲；支持虚拟 ID 'local'。"""
        for dev in devices:
            if dev.device_id == device_id:
                snap = self.collect_device(dev)
                snap["history"] = self._get_history(dev.device_id)
                return snap
        if device_id == "local":
            snap = self.collect_device(self._local_virtual_device())
            snap["history"] = self._get_history("local")
            return snap
        return None
