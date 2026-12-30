"""只读设备源加载与合并：inventory.json + devices.yaml + dnsmasq.leases（纯标准库）。"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import re
import time
from typing import Any

DEFAULT_DESKTOP_PORT = 7444
_MAC_HEX_RE = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    """合并后的统一只读设备视图。"""

    device_id: str
    name: str
    role: str
    ip: str | None
    mac: str | None
    tailnet_ip: str | None
    source: str
    lease_state: str
    capabilities: tuple[str, ...]
    tailremote_url: str | None
    desktop_port: int = DEFAULT_DESKTOP_PORT
    upsnap_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "name": self.name,
            "role": self.role,
            "ip": self.ip,
            "mac": self.mac,
            "tailnet_ip": self.tailnet_ip,
            "source": self.source,
            "lease_state": self.lease_state,
            "capabilities": list(self.capabilities),
            "tailremote_url": self.tailremote_url,
            "desktop_port": self.desktop_port,
            "upsnap_id": self.upsnap_id,
        }


def normalize_mac_optional(raw: str | None) -> str | None:
    """将常见 MAC 格式归一化为小写冒号分隔；非法或空值返回 None。"""
    if not raw:
        return None
    compact = raw.strip().lower().replace(":", "").replace("-", "").replace(".", "")
    if not _MAC_HEX_RE.match(compact):
        return None
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in {"null", "Null", "NULL", "~"}:
        return None
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        return val


def _extract_device_list(obj: Any) -> list[dict[str, Any]]:
    """从 JSON/YAML 解析结果抽取设备字典列表。"""
    if isinstance(obj, list):
        return [item for item in obj if isinstance(item, dict)]
    if not isinstance(obj, dict):
        return []
    for key in ("devices", "nodes", "servers"):
        if key not in obj:
            continue
        section = obj[key]
        if isinstance(section, list):
            return [item for item in section if isinstance(item, dict)]
        if isinstance(section, dict):
            result: list[dict[str, Any]] = []
            for dev_id, attrs in section.items():
                if isinstance(attrs, dict):
                    merged = dict(attrs)
                    merged.setdefault("device_id", str(dev_id))
                    result.append(merged)
            return result
    return []


def parse_devices_yaml(text: str) -> list[dict[str, Any]]:
    """纯标准库解析 JSON 或常用扁平/嵌套 YAML 设备档案子集（不依赖 PyYAML）。"""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in {"{", "["}:
        return _extract_device_list(json.loads(stripped))

    # 轻量级状态机解析：支持顶层 devices: 下的列表项（- key: val）与简单嵌套列表（capabilities:）
    items: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    current_list_key: str | None = None
    current_list_indent: int = -1
    in_devices_section = False
    devices_indent = 0
    item_indent = -1

    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned.lstrip(" ")

        if not in_devices_section:
            if content == "devices:" or content.startswith("devices:"):
                in_devices_section = True
                devices_indent = indent
                tail = content[len("devices:") :].strip()
                if tail.startswith("[") and tail.endswith("]"):
                    parsed = json.loads(tail)
                    return _extract_device_list({"devices": parsed})
                continue
            # 兼容直接以列表开头的 devices.yaml
            if content.startswith("- "):
                in_devices_section = True
                devices_indent = -1
            else:
                continue

        if devices_indent >= 0 and indent <= devices_indent and not content.startswith("- "):
            # 离开 devices 区块
            break

        if content.startswith("- "):
            rest = content[2:].strip()
            # 嵌套字段列表项（例如 capabilities:\n  - wol）
            if current is not None and current_list_key is not None and indent > item_indent:
                target = current.setdefault(current_list_key, [])
                if isinstance(target, list):
                    target.append(_parse_yaml_scalar(rest))
                continue

            # 新设备记录
            if current is not None:
                items.append(current)
            current = {}
            current_list_key = None
            current_list_indent = -1
            item_indent = indent
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = _parse_yaml_scalar(v)
            continue

        if current is None:
            continue

        if ":" in content:
            k, v = content.split(":", 1)
            key = k.strip()
            val_raw = v.strip()
            if val_raw == "":
                current[key] = []
                current_list_key = key
                current_list_indent = indent
            else:
                current[key] = _parse_yaml_scalar(val_raw)
                if indent <= current_list_indent:
                    current_list_key = None
                    current_list_indent = -1

    if current is not None:
        items.append(current)
    return items


def parse_dnsmasq_leases(
    path: Path,
    *,
    clock: Callable[[], float] = time.time,
) -> list[dict[str, Any]] | None:
    """只读解析 5 列 dnsmasq.leases；文件缺失或不可读时返回 None。"""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    now = clock()
    leases: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        try:
            expiry = int(parts[0])
        except ValueError:
            continue
        mac = normalize_mac_optional(parts[1])
        ip = parts[2].strip() or None
        hostname = parts[3].strip()
        client_id = parts[4].strip() if len(parts) >= 5 else "*"
        if hostname == "*":
            hostname = ""
        lease_state = "active" if (expiry == 0 or expiry > now) else "expired"
        leases.append(
            {
                "expiry": expiry,
                "mac": mac,
                "ip": ip,
                "hostname": hostname,
                "client_id": client_id,
                "lease_state": lease_state,
            }
        )
    return leases


def _to_str_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _to_capabilities(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            s = str(item).strip()
            if s and s not in out:
                out.append(s)
        return out
    text = str(value).strip()
    return [text] if text else []


def _to_port(value: Any) -> int:
    if value is None:
        return DEFAULT_DESKTOP_PORT
    try:
        port = int(value)
    except (TypeError, ValueError):
        return DEFAULT_DESKTOP_PORT
    return port if 1 <= port <= 65535 else DEFAULT_DESKTOP_PORT


def _normalize_raw_entry(raw: dict[str, Any]) -> dict[str, Any] | None:
    dev_id = (
        _to_str_or_none(raw.get("device_id"))
        or _to_str_or_none(raw.get("id"))
        or _to_str_or_none(raw.get("hostname"))
        or _to_str_or_none(raw.get("name"))
    )
    if not dev_id:
        return None
    return {
        "device_id": dev_id,
        "name": _to_str_or_none(raw.get("name")) or dev_id,
        "role": _to_str_or_none(raw.get("role")) or "device",
        "ip": _to_str_or_none(raw.get("ip"))
        or _to_str_or_none(raw.get("lan_ip"))
        or _to_str_or_none(raw.get("host")),
        "mac": normalize_mac_optional(_to_str_or_none(raw.get("mac"))),
        "tailnet_ip": _to_str_or_none(raw.get("tailnet_ip"))
        or _to_str_or_none(raw.get("tailscale_ip")),
        "capabilities": _to_capabilities(raw.get("capabilities")),
        "tailremote_url": _to_str_or_none(raw.get("tailremote_url")),
        "desktop_port": _to_port(raw.get("desktop_port")),
        "upsnap_id": _to_str_or_none(raw.get("upsnap_id")),
    }


def _merge_entry(base: dict[str, Any], ext: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for field in ("name", "role", "ip", "mac", "tailnet_ip", "tailremote_url", "upsnap_id"):
        ext_val = ext.get(field)
        if ext_val is not None:
            # 保留 inventory 中显式 name/role 除非 ext 显式提供了非占位值
            if field == "name" and ext_val == ext["device_id"] and base.get("name"):
                continue
            if field == "role" and ext_val == "device" and base.get("role"):
                continue
            merged[field] = ext_val
    if ext.get("desktop_port") and ext["desktop_port"] != DEFAULT_DESKTOP_PORT:
        merged["desktop_port"] = ext["desktop_port"]
    elif not merged.get("desktop_port"):
        merged["desktop_port"] = DEFAULT_DESKTOP_PORT
    caps = list(base.get("capabilities", []))
    for cap in ext.get("capabilities", []):
        if cap not in caps:
            caps.append(cap)
    merged["capabilities"] = caps
    return merged


def _read_inventory_entries(path: Path, warnings: list[str]) -> list[dict[str, Any]]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as exc:
        warnings.append(f"inventory 读取失败：{exc}")
        return []
    try:
        data = json.loads(raw_text)
    except ValueError as exc:
        warnings.append(f"inventory JSON 解析失败：{exc}")
        return []
    return _extract_device_list(data)


def _read_devices_yaml_entries(path: Path, warnings: list[str]) -> list[dict[str, Any]]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as exc:
        warnings.append(f"devices.yaml 读取失败：{exc}")
        return []
    try:
        return parse_devices_yaml(raw_text)
    except (ValueError, json.JSONDecodeError) as exc:
        warnings.append(f"devices.yaml 解析失败：{exc}")
        return []


def load_device_records(
    inventory_path: Path,
    devices_path: Path,
    leases_path: Path,
    *,
    clock: Callable[[], float] = time.time,
) -> tuple[list[DeviceRecord], bool, list[str]]:
    """加载并合并三类只读源，返回 (DeviceRecord 列表, 租约文件可读标志, 告警列表)。"""
    warnings: list[str] = []
    merged: dict[str, dict[str, Any]] = {}
    sources: dict[str, list[str]] = {}

    for raw in _read_inventory_entries(inventory_path, warnings):
        norm = _normalize_raw_entry(raw)
        if norm is None:
            continue
        dev_id = norm["device_id"]
        merged[dev_id] = norm
        sources[dev_id] = ["inventory"]

    for raw in _read_devices_yaml_entries(devices_path, warnings):
        norm = _normalize_raw_entry(raw)
        if norm is None:
            continue
        dev_id = norm["device_id"]
        if dev_id in merged:
            merged[dev_id] = _merge_entry(merged[dev_id], norm)
            if "devices.yaml" not in sources[dev_id]:
                sources[dev_id].append("devices.yaml")
        else:
            merged[dev_id] = norm
            sources[dev_id] = ["devices.yaml"]

    leases = parse_dnsmasq_leases(leases_path, clock=clock)
    lease_file_available = leases is not None
    by_mac: dict[str, dict[str, Any]] = {}
    by_ip: dict[str, dict[str, Any]] = {}
    matched_macs: set[str] = set()
    matched_ips: set[str] = set()

    if leases is not None:
        for lease in leases:
            if lease["mac"]:
                by_mac[lease["mac"]] = lease
            if lease["ip"]:
                by_ip[lease["ip"]] = lease

    records: list[DeviceRecord] = []
    for dev_id, entry in merged.items():
        ip = entry.get("ip")
        mac = entry.get("mac")
        lease_state = "unknown"
        if leases is not None:
            matched_lease = None
            if mac and mac in by_mac:
                matched_lease = by_mac[mac]
                matched_macs.add(mac)
            elif ip and ip in by_ip:
                matched_lease = by_ip[ip]
                matched_ips.add(ip)

            if matched_lease is not None:
                lease_state = matched_lease["lease_state"]
                if not ip and matched_lease["ip"]:
                    ip = matched_lease["ip"]
                if not mac and matched_lease["mac"]:
                    mac = matched_lease["mac"]
            else:
                lease_state = "absent"

        records.append(
            DeviceRecord(
                device_id=dev_id,
                name=entry["name"],
                role=entry["role"],
                ip=ip,
                mac=mac,
                tailnet_ip=entry.get("tailnet_ip"),
                source="+".join(sources[dev_id]),
                lease_state=lease_state,
                capabilities=tuple(entry.get("capabilities", [])),
                tailremote_url=entry.get("tailremote_url"),
                desktop_port=entry.get("desktop_port", DEFAULT_DESKTOP_PORT),
                upsnap_id=entry.get("upsnap_id"),
            )
        )

    # 补充仅出现在 dnsmasq.leases 中的动态终端
    if leases is not None:
        for lease in leases:
            mac = lease["mac"]
            ip = lease["ip"]
            if (mac and mac in matched_macs) or (ip and ip in matched_ips):
                continue
            suffix = mac.replace(":", "") if mac else (ip or "unknown").replace(".", "-")
            dev_id = f"lease-{suffix}"
            if dev_id in merged:
                continue
            records.append(
                DeviceRecord(
                    device_id=dev_id,
                    name=lease["hostname"] or ip or dev_id,
                    role="dynamic",
                    ip=ip,
                    mac=mac,
                    tailnet_ip=None,
                    source="dnsmasq",
                    lease_state=lease["lease_state"],
                    capabilities=(),
                    tailremote_url=None,
                    desktop_port=DEFAULT_DESKTOP_PORT,
                    upsnap_id=None,
                )
            )

    return records, lease_file_available, warnings


def load_devices(
    inventory_path: Path,
    devices_path: Path,
    leases_path: Path,
    *,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """返回可直接 JSON 序列化的设备视图字典。"""
    records, lease_file_available, warnings = load_device_records(
        inventory_path,
        devices_path,
        leases_path,
        clock=clock,
    )
    return {
        "devices": [rec.to_dict() for rec in records],
        "lease_file_available": lease_file_available,
        "warnings": warnings,
    }
