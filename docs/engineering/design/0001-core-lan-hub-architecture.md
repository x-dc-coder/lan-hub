# lan-hub 局域网本地中控面板架构设计

> 状态：rfc · 日期：2027-01-02 · Scope：core
> 承接来源：`x-dc-coder/Agent-Terraform` · `docs/engineering/design/0003-router-lan-control-hub.md`（经 2026-12-30 范围收敛决议及 2027-01-02 本地与云端互补联动设计修订）

## 目标与边界

本设计确立 `x-dc-coder/lan-hub` 的核心架构与运维边界：`lan-hub` 部署于树莓派 `dc-pi` 的局域网/Tailscale 内网，是面向单人运维的轻量本地监控、电源控制、Tailnet 交叉诊断及可选云端双向看门狗面板。

### 要解决的工程问题

1. **纯内网免登录直达与硬性防火墙隔离**：部署模板绑定 `0.0.0.0:8443`，同时覆盖 LAN `eth1` 与 Tailnet `tailscale0`，`upsnap` 保持绑定 `0.0.0.0:8090`，二者均保证 Tailscale 内网与 LAN 设备可访问；`pi-router` `nftables` 前置阻断双 WAN `eth0`/`wlan0` 入站 `{8090,8443}`。免登录直开（`LAN_HUB_AUTH_MODE=none`），不自建口令或 Cookie 登录体系；未来需要公网入口或多人协作时直接对接用户既有的 Casdoor（OIDC/SSO）。
2. **局域网 Inside-Out 观测与电源控制**：覆盖跨平台 Linux/Windows 主机 CPU、内存、磁盘、GPU（利用率、显存、温度、功耗）与 Top 进程采集，多帧原生 UDP WOL 唤醒，经显式能力门禁与二次确认的受控关机，以及局域网二层租约/遥测与 Tailnet 链路的交叉诊断。
3. **本地 `lan-hub` 与云端 `monitor-panel` 五维互补**：在保持本地 100% 离线自治前提下，补齐云端监控面板缺失的外部黑盒探活、本地兜底 Webhook 告警以及内网集群摘要与边缘硬件越界事件上云。
4. **保护 `dc-pi` SD 卡与 `gpu220` 显存边界**：Python `>=3.11` 纯标准库运行期零第三方依赖（`pyproject.toml` 中 `dependencies = []`），纯内存 Ring Buffer 与 TTL 缓存，零 SQLite，禁用逐请求 HTTP access log，零外部 CDN；只读遥测显式拦截 `gpu220` `:18020/v1/*`。

### 本地与云端五维互补与硬边界

| 维度 | 本地 `lan-hub`（`dc-pi`） | 云端 `monitor-panel` | 协作边界与硬约束 |
| --- | --- | --- | --- |
| **1. 观测视角互补** | **Inside-Out**：局域网 DHCP 租约、主机进程/GPU 遥测、`diagnose_lan_tailnet` 交叉诊断（识别内网在线但尾网离线、同网直连降级 DERP、版本漂移） | **Outside-In**：公网入口可用性、HTTPS 证书、FRP 隧道与远端聚合视图 | 各自基于物理位置采集独有信号，不重复拉取相同公网探针 |
| **2. 控制面职责隔离** | 承载二层 UDP WOL、受控关机（`POST /api/v1/devices/{id}/shutdown`）与按需 `tailscale ping` | 纯只读观测与历史聚合，不向内网发起任何电源控制命令 | 云端永不持有内网电源控制权，控制面严格留在局域网/Tailnet 边界内 |
| **3. 双向看门狗** | `CloudBridge.check_cloud_health()` 每 60s 探测云端 `/api/healthz`，连续失联达阈值时触发本地兜底 Webhook，恢复时发一次 `ok` | 通过 `/api/ingest` 接收 `dc-pi` 节点的 `last_seen_ts` 心跳，云端侧判定树莓派上报超时 | 本地看门狗防抖态纯内存维护；未配置云端 URL 时零外网请求 |
| **4. 数据面低频单向桥接** | `CloudBridge.sync_to_cloud()` 在独立 daemon 线程每 300s 向 `/api/ingest` 推送 `lan_summary` 摘要与 GPU/磁盘硬件越界统一事件 v1（`ttl_sec=900`） | 接收 `results`（`group="lan_summary"`）与 `events`（`schema_version=1`）并纳入统一告警面板 | 低频（默认 300s）仅推汇总与越界事件，绝不上报高频逐进程明细 |
| **5. 离线自治与物理边界** | 断外网时本地 UI、遥测、WOL 与 Tailnet 观测不受影响；云端探活/上报失败静默降级至内存状态 | 外网中断时历史数据驻留云端 SQLite | `lan-hub` 不落盘 SQLite、不写高频日志，不因云端超时拖慢本地 10s 采样 |

### 免登录模式下的硬性安全边界

当前 `LAN_HUB_AUTH_MODE=none` 阶段已实现 `POST /api/v1/devices/{id}/shutdown` 受控关机（要求设备 `capabilities` 显式含 `"shutdown"`、`shutdown_mode` 为受控枚举 `ssh_windows` / `ssh_linux` / `upsnap` 且请求体必须携带 `{"confirm": true}`）。在该模式下将服务绑定非回环地址上线前，必须满足以下前置条件：

1. **宿主网络边界**：必须由 `pi-router` 的 `nftables` 严格阻断校园网双 WAN（`eth0` / `wlan0`）对 `:8443`（`lan-hub`）与 `:8090`（`UpSnap`）的入站访问，仅允许受信任的 LAN 与 Tailnet 接口入站。
2. **凭据最小化与物理隔离**：SSH 私钥统一放在 `/etc/lan-hub/keys/`，对启用 `ssh_readonly` 遥测的设备通过 `ssh_identity` 配置独立只读私钥（`IdentitiesOnly=yes`），与关机凭据物理隔离；设置可选 `LAN_HUB_SSH_KNOWN_HOSTS=/etc/lan-hub/known_hosts`，使 `ProtectHome=true` 沙箱下的只读遥测与受控关机使用 `GlobalKnownHostsFile` 校验已信任指纹，并将 `UserKnownHostsFile` 指向 `/dev/null`，不写入用户目录。配置文件 `/etc/lan-hub/env` 若包含云端 `LAN_HUB_CLOUD_INGEST_TOKEN` 或 `LAN_HUB_CLOUD_ALERT_WEBHOOK_URL`，权限须设为 `0640 root:lanhub`。
3. **凭据零外泄约束**：`HubConfig` 对 `cloud_ingest_token` 与 `cloud_alert_webhook_url` 禁用 `repr` 输出；`GET /api/v1/cloud/status`、错误文案及日志中禁止出现 token 或 webhook URL 明文。

### 分阶段范围与工作树现状对照

| 模块 | 当前工作树现状（2027-01-02 已实现并经单测覆盖） | 后续规划（阶段 2/3 与实机上线） |
| --- | --- | --- |
| 仓库与依赖 | `pyproject.toml` 声明 Python `>=3.11` 且运行期 `dependencies = []`（纯标准库，仅开发组含 `pytest`）；systemd 通过 `PYTHONPATH=/opt/lan-hub/src` 与 `/usr/bin/python3 -m lan_hub serve` 直接启动，无需运行期 `.venv` | 实机部署至 `dc-pi:/opt/lan-hub` |
| `src/lan_hub/config.py` | 默认 HTTP + `auth_mode=none`（非 `none` 启动拒启）；禁 `10000-19999` 扫描段；`UpSnap` 回环校验；可选 `ssh_known_hosts`（环境变量 `LAN_HUB_SSH_KNOWN_HOSTS`，拒绝 `-` 开头与控制字符）；新增 `LAN_HUB_NODE_ID` 及全部默认关闭的 `LAN_HUB_CLOUD_*` 与 `LAN_HUB_GPU_TEMP_WARN_C` / `LAN_HUB_DISK_WARN_PCT` 边界校验（配 `cloud_ingest_url` 必须同配 `cloud_ingest_token`） | 阶段 2 增加 `auth_mode="casdoor"` OIDC 配置校验 |
| `src/lan_hub/devices.py` | 只读合并 `inventory.json`、`devices.yaml`、`dnsmasq.leases`（缺失降级 `unknown`），支持 `telemetry_mode`、`telemetry_url`、`ssh_target`、`ssh_os`、`ssh_identity`、`shutdown_mode`、`os_name`、`hardware`、`gpu_model` | 与 `Agent-Terraform` 对齐 `inventory.json` 投放路径 |
| `src/lan_hub/metrics.py` | 线程安全纯内存 `RingBuffer`、`/proc` 增量 CPU%、`cpu_cores`、`temp_c`、`load`、内存、磁盘、Top 进程（含 `cpu_pct`/`mem_pct`）及 SSE 帧格式化 | 实机观察 `dc-pi` 采样负载与常驻内存 |
| `src/lan_hub/telemetry.py` | 多主机纯内存 TTL 缓存与 singleflight/SWR 采集聚合器，支持 `local` / `http_json`（禁公网与 `:18020/v1/*`）/ `ssh_readonly`（Linux `/proc`+`nvidia-smi` 与 Windows PowerShell Base64 只读探针，可选只读 `known_hosts`）/ `none`，含 GPU 显存功耗温度归一化与历史点缓存 | 按实际新增主机按需扩展只读字段 |
| `src/lan_hub/actions.py` | 标准库原生多帧（1..5）102B UDP WOL、可选回环 `UpSnap` 适配，以及 `shutdown_device`（支持 `ssh_windows` / `ssh_linux` / `upsnap`，固定参数数组禁止 shell 拼接，SSH 关机支持只读 `known_hosts`） | 阶段 2 接入 Casdoor 后评估更细粒度 RBAC 控制 |
| `src/lan_hub/tailnet.py` | `tailscale status --json` 双层白名单脱敏（零 key 泄露）、按需 `tailscale ping`、以及 Inside-Out 交叉诊断纯函数 `diagnose_lan_tailnet`（`lan_online_tailnet_offline` / `lan_derp_degraded` / `tailscale_version_drift`） | 阶段 2 按需增加 `netcheck` 只读诊断 |
| `src/lan_hub/cloud_bridge.py` | 云端外部看门狗 `check_cloud_health()`（含状态翻转防抖 Webhook）与低频上云 `sync_to_cloud()`（`results` 通道 `lan_summary` + `events` 统一事件契约 v1）及 `tick()` 节流调度 | 与云端 `monitor-panel` 实机联调 `lan_summary` 展示卡片 |
| `src/lan_hub/server.py` 与 `static/index.html` | 纯标准库 `ThreadingHTTPServer` + SSE，禁用逐请求 access log；新增 `/api/v1/ui-config`、`/api/v1/cloud/status`、`/api/v1/devices/{id}/shutdown` 及 `/api/v1/tailnet/status` 的 `diagnostics` 字段；独立 `lan-hub-cloud-bridge` 后台线程；浅/深双主题响应式离线控制台展示云端联动胶囊、失联横幅与 Tailnet 交叉诊断徽标 | 阶段 2 挂载 Casdoor OIDC 中间件与可选公网 TLS；阶段 3 评估多机 GPU 作业台 |

### 明确不做什么

| 排除项 | 原因 |
| --- | --- |
| 不自建口令、Cookie 会话或独立账号体系 | 仅面向受 `nftables` 隔离的内网/Tailnet；未来需要鉴权时直接对接既有 Casdoor OIDC/SSO |
| 不在云端 `monitor-panel` 中反向控制内网电源 | 避免公网面板被攻破后波及局域网主机供电，控制面严格停留在内网边界 |
| 不引入 FastAPI / SQLAlchemy / PyYAML / SQLite | 树莓派资源受限且须避免 SD 卡写放大；纯标准库与纯内存缓存已满足单人内网需求 |
| 不向云端推送高频逐进程明细或每秒采样点 | 避免外网带宽与云端存储膨胀；每 300s 仅同步集群摘要与越界事件 |
| 不直接修改 `dc-pi` 内核 `nftables` 规则 | 网络隔离由 `pi-router` 单源治理，`lan-hub` 保持只读观测与明确职责边界 |
| 不在只读遥测中请求 `gpu220` 的 `:18020/v1/*` 推理接口 | 避免打断空闲显存回收或触发推理负载 |

## 工作方式

### 1. 进程内拓扑与并发边界

```text
[内网 / Tailnet 浏览器（HTTP :8443，受 pi-router nftables 隔离，零外部 CDN）]
        │
        ▼
[lan-hub（dc-pi，纯标准库 ThreadingHTTPServer，零 SQLite，禁用 access log）]
  ├── UpSnap（0.0.0.0:8090）──► 后端经 127.0.0.1:8090 调用，前端外链使用 Tailnet 地址
  ├── HTTP / SSE 请求线程 ──► LanHubHandler（只读快照走内存缓存；wake/shutdown 记审计日志）
  ├── 本地采样线程（10s） ──► lan-hub-sampler
  │                             ├── HostMetricsCollector ──► RingBuffer（3600s 内存窗口）
  │                             ├── TelemetryCollector   ──► local / http_json / ssh_readonly
  │                             └── TailnetClient        ──► tailscale status --json（双层脱敏）
  └── 云端桥接线程（可选）──► lan-hub-cloud-bridge（仅当配置 cloud_healthz_url 或 cloud_ingest_url 时启动）
                                ├── 60s 节拍 ──► GET cloud_healthz_url ──► 连续失败越阈发本地 Webhook（翻转防抖）
                                └── 300s节拍 ──► POST cloud_ingest_url
                                                   ├── {"results": [{group: "lan_summary", ...}]}
                                                   └── {"schema_version": 1, "events": [...]}（仅存在越界/恢复事件时）
```

### 2. 并发与线程隔离边界

1. **采样与云端完全解耦**：`lan-hub-cloud-bridge` 运行在独立 daemon 线程中，外网超时（最长 `cloud_timeout_sec`，默认 5s）不会阻塞本地 10s `lan-hub-sampler` 线程与 HTTP 请求处理线程；当未配置 `cloud_healthz_url` 与 `cloud_ingest_url` 时，不启动该线程。
2. **共享状态锁粒度**：`CloudBridge` 使用独立 `threading.Lock` 保护状态快照、防抖标志与活跃告警事件字典，所有网络 I/O（探活、Webhook、`/api/ingest` POST）均在锁外执行，避免慢请求阻塞 `GET /api/v1/cloud/status` 读取。
3. **跨层诊断零额外 I/O**：`GET /api/v1/tailnet/status` 复用 `TelemetryCollector` 的内存缓存快照与 `TailnetClient` 缓存状态执行纯函数 `diagnose_lan_tailnet`，不触发同步远端重采。

## 数据与接口

### 1. HTTP / SSE 接口清单（全部携带 `X-Lan-Hub-Auth-Mode: none`）

| 端点 | 方法 | 职责与边界约束 |
| --- | --- | --- |
| `/`（`/index.html`） | `GET` | 浅/深双主题响应式离线单页控制台，零外部 CDN，顶栏含云端状态胶囊与交叉导航 |
| `/healthz` | `GET` | 返回 `status`、`version`、`mode`（`lan-only`）、`auth_mode`、`uptime_sec`、内存缓冲点数与 `tls_enabled` |
| `/api/v1/ui-config` | `GET` | 返回前端运行参数（`subnet_cidr`、`upsnap_public_url`、`wol_broadcast_ip`、`wol_repeat`、`metrics_interval_sec`、`cloud_panel_url`、`cloud_bridge_enabled`） |
| `/api/v1/cloud/status` | `GET` | 返回脱敏后的云端桥接状态快照（`enabled`、`status`、`latency_ms`、`cloud_mode`、`cloud_version`、`consecutive_failures`、`last_checked_at`、`error`、`panel_url`、`ingest_enabled`、`last_ingest_at`、`last_ingest_ok`、`last_ingest_error`） |
| `/api/v1/devices` | `GET` | 只读合并 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases` |
| `/api/v1/devices/{id}/wake` | `POST` | 触发 WOL 唤醒（已配 `upsnap_id` 走回环 `UpSnap`，否则发送多帧原生 102B UDP 魔术包），记录结构化审计日志 |
| `/api/v1/devices/{id}/shutdown` | `POST` | 受控远程关机：必须提交 JSON `{"confirm": true}`，且设备 `capabilities` 含 `"shutdown"` 且 `shutdown_mode != "none"`，参数数组调用无 shell 拼接，记录结构化审计日志 |
| `/api/v1/nodes/telemetry` | `GET` | 全部受管主机 CPU/内存/磁盘/GPU 与 Top 进程快照 |
| `/api/v1/nodes/{id}/telemetry` | `GET` | 指定主机遥测快照及近期内存历史点（未找到返回 `404`） |
| `/api/v1/tailnet/status` | `GET` | 双层白名单脱敏 Tailnet 节点表，附加 `diagnostics` 交叉诊断对象（`available`、`anomalies`、`summary`） |
| `/api/v1/tailnet/ping` | `POST` | JSON `{"target": "...", "count": 3}` 按需单点延迟与路径探测（参数非法返回 `400`） |
| `/api/v1/metrics/recent` | `GET` | 返回纯内存 RingBuffer 近期本机指标点 |
| `/api/v1/metrics/stream` | `GET` | SSE 实时指标流（支持 `?max_events=N`） |

### 2. 云端双向桥接配置契约（`src/lan_hub/config.py`）

SSH 只读边界使用可选环境变量 `LAN_HUB_SSH_KNOWN_HOSTS`（默认空，即 `ssh_known_hosts=None`）：非空时去除首尾空白后不得以 `-` 开头且不得包含控制字符；SSH 参数数组固定追加 `-o GlobalKnownHostsFile=<path> -o UserKnownHostsFile=/dev/null`。私钥统一存放于 `/etc/lan-hub/keys/`。

除既有基础监听、WOL、遥测与 Tailnet 参数外，云端联动配置默认全部关闭：

| 环境变量 | 默认值 | 校验边界与敏感性 |
| --- | --- | --- |
| `LAN_HUB_NODE_ID` | `dc-pi` | 非空、长度 `<=80`、无控制字符/换行 |
| `LAN_HUB_CLOUD_PANEL_URL` | 空（关闭） | 非空须为合法 `http`/`https` URL，供前端顶栏跳转 |
| `LAN_HUB_CLOUD_HEALTHZ_URL` | 空（关闭） | 非空须为合法 `http`/`https` URL（如云端 `/api/healthz`） |
| `LAN_HUB_CLOUD_CHECK_INTERVAL_SEC` | `60` | 整数，范围 `10..3600` |
| `LAN_HUB_CLOUD_FAIL_THRESHOLD` | `3` | 整数，范围 `1..20` |
| `LAN_HUB_CLOUD_ALERT_WEBHOOK_URL` | 空（关闭） | 非空须为合法 `http`/`https` URL；**敏感，禁入 API/`repr`/日志** |
| `LAN_HUB_CLOUD_INGEST_URL` | 空（关闭） | 非空须为合法 `http`/`https` URL（如云端 `/api/ingest`）；非空时强制要求 `LAN_HUB_CLOUD_INGEST_TOKEN` 非空 |
| `LAN_HUB_CLOUD_INGEST_TOKEN` | 空（关闭） | 无控制字符/换行；**敏感，禁入 API/`repr`/日志** |
| `LAN_HUB_CLOUD_SYNC_INTERVAL_SEC` | `300` | 整数，范围 `30..3600` |
| `LAN_HUB_CLOUD_TIMEOUT_SEC` | `5.0` | 浮点数，范围 `(0, 30]` |
| `LAN_HUB_GPU_TEMP_WARN_C` | `85.0` | 浮点数，范围 `(0, 150]`（`>=90°C` 升级为 `crit`） |
| `LAN_HUB_DISK_WARN_PCT` | `90.0` | 浮点数，范围 `(0, 100]`（`>=95%` 升级为 `crit`） |

### 3. 云端 `/api/ingest` 双通道与 Webhook 契约

1. **摘要通道（每次 300s 同步发送）**：`POST /api/ingest`（`Authorization: Bearer <token>`），载荷 `{"results": [{"node_id": "<node_id>", "group": "lan_summary", "metrics": [...], "payload": {"devices_total", "devices_online", "leases_active", "gpu_nodes_online", "max_gpu_temp_c", "max_vram_percent", "updated_at"}}]}`；当不存在在线 GPU 指标时，`metrics` 列表不包含 `max_gpu_temp_c` / `max_vram_percent`（避免空值触发云端浮点校验失败）。
2. **统一事件契约 v1 通道（仅存在活跃越界或回落恢复事件时追加发送）**：`POST /api/ingest`，载荷 `{"schema_version": 1, "events": [...]}`，每条事件携带 `schema_version=1`、`event_id`、`source="lan_hub"`、`node_id`、`rule_id`（`gpu-overtemp-<id>` / `disk-high-<id>`）、`observed_at`、`severity`（`warn`/`crit`/`info`）、`state`（`firing`/`ok`）、`summary`、`ttl_sec=900`、`labels`、`evidence`。
3. **本地兜底 Webhook 载荷**：同时包含 `msgtype: "text"` 与 `text: {"content": ...}`（兼容企业微信/钉钉机器人）及顶层结构化字段 `title`、`body`、`level`、`state`（`"firing"` / `"ok"`）、`source: "lan_hub_watchdog"`、`node_id`、`consecutive_failures`、`ts`。

## 异常与兼容

1. **外网断开与云端超时**：`CloudBridge` 绕过宿主机代理直连，统一捕获全部 HTTP/网络/解析异常并仅更新内存字段；本地监控、WOL、关机、Tailnet 观测与离线页面加载不受外网状态影响。
2. **Webhook 自身可达性的物理极限**：若故障根因是校园网出口整体断网而非云端单点宕机，本地兜底 Webhook 同样无法触达外网告警渠道；此时只能通过内网浏览器顶栏的“云端失联”胶囊与首页告警横幅人工获知。
3. **进程重启后的状态边界**：因坚持零 SQLite 与 SD 卡零写放大，进程重启后内存 `RingBuffer`、云端看门狗防抖标志及活跃硬件告警表都会重置；若重启期间云端或硬件持续异常，重启后首个越阈周期会重新发送一次告警，不会产生历史积压。
4. **Tailnet 交叉诊断降级与兼容**：当本机未安装 `tailscale` 或命令超时，`/api/v1/tailnet/status` 返回 `available: false` 且 `diagnostics: {"available": false, "anomalies": [], "summary": {"total": 0, "warn": 0, "info": 0}}`，所有既有顶层字段保持向后兼容。
5. **非 Linux 与上游遥测隔离**：Windows/macOS 本地开发时 `/proc` 缺失自动降级；任一远端主机关机或 SSH 失败仅该节点标记 `unreachable`，不拖垮其他节点。

## 备选与取舍

| 备选方案 | 权衡与否决原因 |
| --- | --- |
| **完全合并入云端 `monitor-panel`，撤销独立 `lan-hub`** | 云端 `monitor-panel` 具备完善的 SQLite 历史库与统一展示，但物理上位于公网云主机，无法直发局域网二层 WOL 魔术包，也无法在校园网断网时维持局域网内控制与观测；独立部署轻量 `lan-hub` 并做低频摘要上云，在故障隔离上收益更高 |
| **在 `dc-pi` 直接部署 Prometheus + Alertmanager + Grafana + UpSnap** | 开源监控栈在长期时序查询、PromQL 与告警路由上远强于本项目的纯内存实现，但引入持久化时序库写盘与多容器常驻内存开销，且仍需额外胶水集成 `dnsmasq.leases` 与 Tailnet Inside-Out 诊断；在当前 4 台核心设备的薄契约规模下，纯标准库单进程运维成本明显更低 |
| **将云端摘要与事件合并在单次 `/api/ingest` 请求体中发送** | 核查 `monitor-panel/app/api/ingest.py` 源码可知其 `if "events" in body` 与 `results` 分支互斥，混发会导致 `results` 被忽略或返回 HTTP 400；拆分为两次独立请求既完全兼容云端现有双契约，又避免改动云端协议 |

### 重新评估与退出条件

出现以下任一信号时，应推翻当前薄层自建方案或升级架构：

1. **受管主机超过 15 台**，或需要跨重启保留超过 24 小时的细粒度主机/GPU 时序趋势用于容量规划时，迁移至标准时序监控栈（如 VictoriaMetrics / Prometheus + Grafana）。
2. **需要开放公网访问、多人协作或引入高危编排（如多机 GPU 作业调度）**时，必须先接入既有 Casdoor OIDC/SSO 与 HTTPS，禁止继续在 `LAN_HUB_AUTH_MODE=none` 下扩展控制面。
3. **云端联动规则超过 10 条或需要复杂静默/值班排班路由**时，将告警路由整体上收至 Alertmanager 或云端专职告警引擎，不再在 `cloud_bridge.py` 中堆积状态机。

## 验证

### 1. 自动化检查命令（零密码环境变量、零真实外网）

| 命令 | 预期结果 |
| --- | --- |
| `uv run pytest -q` | 全部单测与端到端集成测试 0 失败、0 警告通过（含 `test_cloud_bridge.py`、`test_tailnet.py`、`test_server.py`、`test_backend_upgrade.py` 等） |
| `uv run lan-hub --check-config` | 退出码 `0`，默认无云端配置与无密码环境变量直接通过校验 |
| `python -S C:\Users\32841\.verdor\daemon\plugins\dev-quality\lib\cli.py audit-tests E:\AllProjects202612\lan-hub\tests --json` | `error_count: 0, blocking_count: 0` |
| `node C:\Users\32841\.verdor\daemon\plugins\engineering-design\skills\docs-clean\scripts\scan_docs.mjs E:\AllProjects202612\lan-hub --skip-http` | `error: 0, warning: 0` |

### 2. 实机部署后关键核验点

1. 在 LAN `eth1` 与 Tailnet `tailscale0` 设备上访问 `dc-pi:8443` 与 `upsnap:8090` 必须成功；在校园网 WAN 侧（`eth0`/`wlan0`）访问两者必须被 `pi-router` `nftables` 丢弃。
2. 未配置 `LAN_HUB_CLOUD_*` 时，顶栏显示“纯内网离线”，抓包确认零外网出站连接。
3. 配置 `LAN_HUB_CLOUD_HEALTHZ_URL`、`LAN_HUB_CLOUD_INGEST_URL` 与 `LAN_HUB_CLOUD_INGEST_TOKEN` 后，顶栏显示云端延迟且可一键跳转，云端 `monitor-panel` 每 300s 收到 `dc-pi` 的 `lan_summary` 与心跳刷新。
4. 人为阻断云端探活 3 次后，确认仅触发 1 次本地兜底 Webhook `firing`，恢复后仅触发 1 次 `ok`；检查 `/api/v1/cloud/status` 与 `journalctl -u lan-hub` 无 token 与 webhook URL 泄露。

## 待确认

| # | 待确认事项 | 是否阻塞阶段 1 实现 | 说明 |
| --- | --- | :---: | --- |
| 1 | `dc-pi` 实机部署时的绑定 IP（Tailnet IP 或 LAN IP）与 `pi-router` `nftables` 阻断双 WAN 入站 `:8443`/`:8090` 规则核验 | 不阻塞本地开发，**阻塞非回环实机上线** | 代码默认安全回环 `127.0.0.1:8443` |
| 2 | 云端 `monitor-panel` 侧是否已登记 `dc-pi` 节点及 `MONITOR_INGEST_TOKEN` 分发与权限落盘（`0640`） | 不阻塞本地开发，阻塞启用云端上云 | 未配置时默认纯内网离线零请求 |
| 3 | 本地兜底 Webhook 的具体接收渠道（企微/钉钉/飞书或自建网关） | 不阻塞本地开发，阻塞启用本地兜底告警 | 当前载荷同时兼容企微/钉钉文本格式与标准 JSON 字段 |
| 4 | 阶段 2 对接既有 Casdoor 的应用参数与公网/HTTPS 方案 | 不阻塞当前阶段 | 当前严格维持 `auth_mode=none` 内网隔离 |
| 5 | 本设计稿评审通过后由人工拍板升格为 `adr` | 不阻塞当前阶段 | 当前处于 `rfc` 评审态，须经人工确认后再升级 `adr` |
