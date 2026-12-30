# lan-hub 局域网本地中控面板架构设计

> 状态：draft · 日期：2026-12-30 · Scope：core
> 承接来源：`x-dc-coder/Agent-Terraform` · `docs/engineering/design/0003-router-lan-control-hub.md`（并经 2026-12-30 人工范围收敛决议修订）

## 目标与边界

本设计确立 `x-dc-coder/lan-hub` 的极简务实架构：第一期只做面向树莓派 `dc-pi` Tailscale/局域网内网的**免登录极简监控与唤醒面板**，彻底不与公网产生任何耦合；所有需要登录、公网入口或重型控制编排的能力均后置到二期及以后规划，未来需要鉴权时直接对接用户已有的 Casdoor（OIDC/SSO），绝不自研第二套账号体系。

### 要解决的工程问题

1. **纯内网免登录直达**：仅部署于树莓派 `dc-pi` 的 Tailscale/局域网内网，默认 HTTP 直连（`127.0.0.1:8443`，生产可绑 `dc-pi` 的 Tailnet/LAN IP），开箱即用，无任何口令或 Cookie 登录负担。
2. **三大高频实用核心能力**：聚焦「不同设备/主机资源与进程监控」「局域网远程唤醒（WOL）」「Tailscale 节点链路观测与按需延迟探测」，做彻底减法。
3. **保护 `dc-pi` SD 卡与 `gpu220` 显存边界**：纯内存 Ring Buffer 与短 TTL 内存缓存，零 SQLite，禁用逐请求 HTTP access log；只读遥测严禁请求 `gpu220` `:18020/v1/*`。
4. **轻量可审计实现**：坚持 Python `>=3.11` 纯标准库优先，零运行期第三方依赖（`pyproject.toml` `dependencies = []`），零前端构建、零外部 CDN，断外网 100% 可用。

### 分阶段范围与边界

| 阶段 | 交付范围 | 说明 |
| --- | --- | --- |
| **阶段 1（当前实现 · 纯内网免登录三核心）** | 免登录直开（`LAN_HUB_AUTH_MODE=none`）、只读合并 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases`、本机 `dc-pi` CPU/内存/负载/磁盘/Top 进程与多主机可插拔只读采集（`local` / `http_json` / `ssh_readonly` / `none`）、纯内存 Ring Buffer 与 SSE 指标流、标准库原生 102B UDP WOL（可选回环 `UpSnap` 适配）、`tailscale status --json` 双层白名单脱敏与按需单点 `tailscale ping` 延迟/路径探测、零外网依赖暗色单页控制台 | 仅运行于 `dc-pi` 的 Tailscale/LAN 内网，默认 HTTP 直连，彻底不涉及公网 |
| **阶段 2（对接 Casdoor SSO 后的受控扩展与公网/HTTPS 入口）** | 接入用户已有 Casdoor OIDC/SSO（替换 `auth_mode=none`）、按需启用公网入口与域名/DNS-01 TLS 证书、TailRemote 入口探测与编排、受限 SSH 远程关机/重启强控 | 须待 Casdoor 对接方案明确后推进；绝不自建第二套口令/Cookie 账号体系 |
| **阶段 3（多机电源编排与 GPU 作业台）** | 三机异构 GPU（`gpu220`、`desktop-dc`、`desktop-jwd`）实验作业提交、状态查询、按偏移增量日志与互斥屏障控制 | 待多机调度底座就绪后再启动设计 |

### 明确不做什么

| 排除项 | 原因 |
| --- | --- |
| 不在第一期自建口令、Cookie 会话或独立账号体系 | 仅面向 Tailscale/局域网内网，免登录直开最简实用；未来需要登录时直接对接现有 Casdoor |
| 不在第一期接入公网入口、公网域名或强制 DNS-01 TLS 证书 | 当前严格限制于 `dc-pi` 的 Tailscale/局域网内网，默认 HTTP 直连 |
| 不在第一期实现 TailRemote 编排、远程关机强控与三机 GPU 作业调度 | 全部后置至阶段 2/3，避免阶段 1 过度设计 |
| 不引入 FastAPI / Django / SQLAlchemy / Celery / PyYAML / SQLite | 树莓派资源受限且需零写放大；纯标准库足以覆盖单人内网面板需求 |
| 不在 `lan-hub` 中管理 `mihomo` / `Zashboard` / `taishan*` 代理栈 | 保持单一职责，不介入已退役代理栈 |
| 不直接修改 `dc-pi` 内核 `nftables` 防火墙规则 | 网络边界由 `pi-router` 与宿主防火墙单源治理，`lan-hub` 只读观测 |
| 不在只读遥测中请求 `gpu220` 的 `:18020/v1/*` 推理接口 | 避免打断空闲回收或触发昂贵推理与显存溢出 |

### 工作树现状 vs 后续规划

| 模块 | 当前工作树现状（2026-12-30 范围收敛重构后） | 后续规划（阶段 2/3 与实机部署） |
| --- | --- | --- |
| 仓库与依赖 | `E:\AllProjects202612\lan-hub`，`uv` 管理 `pyproject.toml`（Python `>=3.11`，运行期零第三方依赖 `dependencies = []`） | 实机部署至 `dc-pi:/opt/lan-hub` |
| `src/lan_hub/config.py` | 已移除口令/会话密钥与默认强 TLS；默认 `tls_enabled=False`、`auth_mode="none"`（配置非 `"none"` 明确拒启并提示 Casdoor 尚未启用）；保留 `10000-19999` 扫描端口禁令与 `UpSnap` 回环强校验；新增 `LAN_HUB_PROCESS_TOP_N`、`LAN_HUB_TELEMETRY_TIMEOUT_SEC`、`LAN_HUB_PING_TIMEOUT_SEC` | 阶段 2 增加 `auth_mode="casdoor"` 对应的 OIDC 参数校验 |
| `src/lan_hub/auth.py` | **已删除**（同步删除 `tests/test_auth.py`） | 阶段 2 直接对接用户既有 Casdoor OIDC/SSO |
| `src/lan_hub/devices.py` | 已支持只读合并 `inventory.json`、`devices.yaml`、`dnsmasq.leases`（缺失降级 `unknown`），新增 `telemetry_mode`、`telemetry_url`、`ssh_target` 字段，移除阶段 1 不用的 `tailremote_url` / `desktop_port` | 与 `Agent-Terraform` 对齐 `inventory.json` 只读投放路径 |
| `src/lan_hub/metrics.py` | 已实现线程安全内存 `RingBuffer`、`/proc` 只读 `cpu_pct`（跨采样点增量）、`load_1m/5m/15m`、`mem_used_pct`、`uptime_sec`、`disk_used_pct`/`disk_free_gb`（`shutil.disk_usage`）、`HostMetricsCollector` 与 `collect_top_processes`（按 `rss_mb` 降序、非 Linux 优雅降级）及 SSE 帧格式化 | 实机观察 `dc-pi` 采样负载与内存占用 |
| `src/lan_hub/telemetry.py` | 已新增纯内存 TTL 缓存多主机只读采集聚合器，支持 `local` / `http_json`（禁公网与 `:18020/v1/*`）/ `ssh_readonly`（固定只读命令 + 参数数组无 shell 注入）/ `none`，失败或超时优雅降级 `unreachable` | 阶段 2 扩展 `gpu220` `:18025/api/status` 实机字段对齐 |
| `src/lan_hub/tailnet.py` | 保留 `tailscale status --json` 双层白名单脱敏（零 key 泄露），新增 `validate_ping_target`、`parse_tailscale_ping_output` 与 `ping_tailnet_peer`（按需单点参数数组探测延迟 min/avg/max 与 `direct`/`peer_relay`/`derp`） | 阶段 2 按需增加 `netcheck` 只读诊断 |
| `src/lan_hub/actions.py` | 保留标准库原生 102 字节 UDP WOL 与可选本机回环 `UpSnapClient`（已配 `upsnap_id` 走回环 `UpSnap`，未配直接发原生 UDP 魔术包）；已移除 TailRemote `7444` 探测 | 阶段 2 评估受控电源动作编排 |
| `src/lan_hub/server.py` 与 `static/index.html` | 已移除全部 `/api/v1/auth/*` 与登录遮罩，统一返回 `X-Lan-Hub-Auth-Mode: none`，保留禁用逐请求 access log；离线单页直达展示 KPI、多主机资源与 Top 进程、WOL 卡片与 Tailnet 节点 `[Ping]` 探测 | 阶段 2/3 挂载 Casdoor SSO 中间件与扩展视图 |
| `deploy/` 模板 | `env.example`、`lan-hub.service`、`devices.example.yaml` 已更新为纯内网免登录 HTTP 极简配置并示例化 `telemetry_mode` | 实机按 `dc-pi` Tailnet/LAN IP 与资产档案启用 |

## 工作方式

### 1. 全局定位与调用拓扑

```text
[内网 / Tailnet 浏览器（免登录直开，HTTP 默认直连）]
        │  HTTP :8443（X-Lan-Hub-Auth-Mode: none，零外部 CDN）
        ▼
[lan-hub（dc-pi，纯标准库 ThreadingHTTPServer + SSE，零 SQLite、禁 access log）]
  ├── 配置边界层   ──► HubConfig（默认 HTTP + auth_mode=none；禁 10000-19999；UpSnap 仅回环）
  ├── 只读设备源   ──► inventory.json + /etc/lan-hub/devices.yaml + /run/dnsmasq.leases
  ├── 本机指标缓冲 ──► HostMetricsCollector + RingBuffer（3600s / 10s，SSE 实时推送）
  ├── 多主机遥测   ──► TelemetryCollector（内存 TTL 缓存）
  │                    ├── local        ──► /proc CPU/负载/内存/Top 进程 + shutil.disk_usage
  │                    ├── http_json    ──► 内网/Tailnet 只读 GET（绕过代理，禁 :18020/v1/*）
  │                    ├── ssh_readonly ──► 固定只读命令 + 参数数组（禁 shell 拼接）
  │                    └── none         ──► status: unconfigured
  ├── 远程唤醒 WOL ──► 原生 102B UDP 魔术包 / 可选本机回环 UpSnap（127.0.0.1:8090）
  └── Tailnet 观测 ──► 本机 tailscale status --json（双层白名单脱敏）
                       + 按需 tailscale ping --c N <白名单目标>
```

### 2. 核心组件与安全边界

1. **鉴权与网络隔离策略**：第一期不提供任何登录接口，依赖 `dc-pi` 的 Tailscale/LAN 内网边界隔离；所有响应显式携带 `X-Lan-Hub-Auth-Mode: none`。若误将 `LAN_HUB_AUTH_MODE` 设为 `casdoor` 或其他非 `none` 值，进程启动即报错退出，防止误以为已启用鉴权。
2. **多主机只读遥测边界**：
   - `http_json` 强制绕过宿主机 `HTTP_PROXY`，仅允许回环/私网/`100.64.0.0/10` Tailnet IP 或合法主机名，显式拒绝 `:18020/v1/*`；
   - `ssh_readonly` 严格校验 `ssh_target`（正则 `^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`），固定使用参数数组调用且远端执行命令为常量只读脚本，绝不拼接用户输入；
   - 任一主机不可达、超时或返回非法 JSON 时，仅该节点降级为 `status: "unreachable"`，绝不拖垮整个接口。
3. **Tailnet 双层脱敏与按需探测**：
   - `tailscale status --json` 先经第一层字段白名单抽取，再经第二层递归键名/前缀清洗（剥离任何含 `key` 的键及 `nodekey:` / `mkey:` / `privkey:` 值）；
   - `tailscale ping` 目标经严格 IP 或 `^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$` 校验，`count` 限定 `1..10`，参数数组调用杜绝参数注入。
4. **SD 卡零写放大与 WOL 兜底**：
   - 监控曲线仅驻留定长内存 `RingBuffer`，遥测聚合仅使用短 TTL 内存字典缓存；重写 `log_message` 禁用逐请求 access log，仅记录启停与 WOL 动作等低频结构化审计日志；
   - 未配置 `upsnap_id` 时直接用标准库发送 102 字节 UDP 魔术包，无需强依赖 `UpSnap`；配置了 `upsnap_id` 时可选经回环 `UpSnap` 转发。

## 数据与接口

### 1. 阶段 1 REST / SSE 端点清单（全部免登录，均返回 `X-Lan-Hub-Auth-Mode: none`）

| 端点 | 方法 | 阶段 | 职责与边界约束 |
| --- | --- | :---: | --- |
| `/`（`/index.html`） | `GET` | 阶段 1 | 离线暗色原生单页控制台，零外部 CDN，无登录遮罩 |
| `/healthz` | `GET` | 阶段 1 | 返回 `status`、`version`、`mode`（`lan-only`）、`auth_mode`（`none`）、`uptime_sec`、内存缓冲点数与 `tls_enabled` |
| `/api/v1/devices` | `GET` | 阶段 1 | 只读合并 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases`（含 `telemetry_mode`；租约缺失标注 `unknown`） |
| `/api/v1/devices/{id}/wake` | `POST` | 阶段 1 | 触发 WOL 唤醒（已配 `upsnap_id` 走回环 `UpSnap`，否则发原生 102B UDP 魔术包），记录低频结构化审计日志 |
| `/api/v1/nodes/telemetry` | `GET` | 阶段 1 | 返回全部受管主机（及未声明时自动补充的本机 `local`）资源与 Top 进程监控快照 |
| `/api/v1/nodes/{id}/telemetry` | `GET` | 阶段 1 | 返回指定主机资源与 Top 进程快照（支持虚拟 ID `local`，未找到返回 `404`） |
| `/api/v1/tailnet/status` | `GET` | 阶段 1 | 本机 `tailscale status --json` 双层白名单脱敏视图（含路径类型与期望版本基线对照） |
| `/api/v1/tailnet/ping` | `POST` | 阶段 1 | JSON `{"target": "...", "count": 3}` 按需单点延迟探测（目标非法或越界返回 `400`） |
| `/api/v1/metrics/recent` | `GET` | 阶段 1 | 返回纯内存 RingBuffer 中的近期本机指标点集合 |
| `/api/v1/metrics/stream` | `GET` | 阶段 1 | SSE 实时推送本机指标（支持 `?max_events=N`，首帧 `snapshot`，后续 `metric` 与心跳） |
| `/api/v1/auth/oidc/*` | `GET/POST` | 阶段 2 | 预留对接既有 Casdoor OIDC/SSO 登录与回调（第一期不存在） |
| `/api/v1/devices/{id}/power` | `POST` | 阶段 2/3 | 预留受控关机/重启/取消动作（第一期不存在） |
| `/api/v1/jobs` | `GET/POST` | 阶段 3 | 预留多机 GPU 实验作业台（第一期不存在） |

### 2. 配置契约（已落地于 `src/lan_hub/config.py`）

| 环境变量 | 默认值 | 校验边界 |
| --- | --- | --- |
| `LAN_HUB_HOST` | `127.0.0.1` | 默认安全回环；生产在 `dc-pi` 可绑定其 Tailnet 或局域网 IP |
| `LAN_HUB_PORT` | `8443` | 必须在 `1..65535`，且禁止落入 `10000-19999` 自动扫描段 |
| `LAN_HUB_TLS_ENABLED` | `false` | 默认 HTTP 内网直连；显式设为 `true` 时强制同时提供证书与私钥路径 |
| `LAN_HUB_TLS_CERT` / `LAN_HUB_TLS_KEY` | 无 | 仅在显式开启 TLS 时使用 |
| `LAN_HUB_AUTH_MODE` | `none` | 第一期仅允许 `none`；设为 `casdoor` 或其他值启动即拒启 |
| `LAN_HUB_INVENTORY_PATH` | `/etc/lan-hub/inventory.json` | 只读 SSOT 路径 |
| `LAN_HUB_DEVICES_PATH` | `/etc/lan-hub/devices.yaml` | 扩展设备档案与遥测声明（敏感本地版命名 `devices.local.yaml` 已入 `.gitignore`） |
| `LAN_HUB_DNSMASQ_LEASES_PATH` | `/run/dnsmasq.leases` | 只读动态租约文件 |
| `LAN_HUB_UPSNAP_URL` | `http://127.0.0.1:8090` | 强制 `http`/`https` 且仅允许回环地址 |
| `LAN_HUB_UPSNAP_WAKE_PATH_TEMPLATE` | `/api/upsnap/wake/{upsnap_id}` | 必须以单个 `/` 开头且含 `{upsnap_id}` |
| `LAN_HUB_WOL_BROADCAST_IP` | `255.255.255.255` | 必须是合法 IPv4 地址 |
| `LAN_HUB_TAILSCALE_EXPECTED_VERSION` | `1.106.6` | 用于 `tailnet/status` 基线对照 |
| `LAN_HUB_METRICS_RETENTION_SEC` | `3600` | 不得小于 `LAN_HUB_METRICS_INTERVAL_SEC` |
| `LAN_HUB_METRICS_INTERVAL_SEC` | `10` | 必须大于 `0` |
| `LAN_HUB_PROCESS_TOP_N` | `15` | 必须在 `1..100` 之间 |
| `LAN_HUB_TELEMETRY_TIMEOUT_SEC` | `3.0` | 必须在 `(0, 30]` 秒之间 |
| `LAN_HUB_PING_TIMEOUT_SEC` | `5.0` | 必须在 `(0, 30]` 秒之间 |

### 3. `devices.yaml` 可选遥测来源字段

```yaml
devices:
  - device_id: dc-pi
    name: Raspberry Pi
    role: router
    ip: 192.168.220.1
    telemetry_mode: local
  - device_id: gpu220
    name: GPU 220
    role: gpu
    ip: 192.168.220.22
    mac: 00:00:00:00:00:22
    telemetry_mode: http_json
    telemetry_url: "http://192.168.220.22:18025/api/status"
  - device_id: desktop-dc
    name: Desktop DC
    role: workstation
    ip: 192.168.220.10
    mac: 00:00:00:00:00:01
    telemetry_mode: ssh_readonly
    ssh_target: "lanhub@100.64.0.10"
```

## 异常与兼容

1. **非 Linux 与 `/proc` 缺失兼容**：在 Windows/macOS 本地开发或容器受限环境中，`/proc/stat`、`/proc/loadavg`、`/proc/meminfo` 或 `/proc/<pid>/*` 不可读时，本机指标自动标注 `degraded: true` 并置空缺失字段，进程列表安全返回空列表，进程扫描期间遇到已退出 PID 自动跳过，不抛出异常。
2. **首次 CPU 采样无基线**：`cpu_pct` 依赖 `/proc/stat` 两次采样点的 tick 差值，首次采集返回 `null`，从第二次采样起稳定产出百分比。
3. **动态租约文件缺失**：`/run/dnsmasq.leases` 不存在或暂时不可读时，`lease_file_available` 返回 `false`，设备状态降级标注为 `unknown`，静态档案列表与 WOL 仍完全可用。
4. **遥测上游故障隔离**：任一远端主机关机、HTTP 超时、返回非 2xx/非 JSON 或 SSH 失败，仅该节点标记 `status: "unreachable"` 并附简短 `error`，不影响本机与其他健康节点展示。
5. **Tailscale 未安装或执行超时**：`tailnet/status` 与 `tailnet/ping` 统一捕获 `FileNotFoundError`、`TimeoutExpired`、`OSError` 并返回结构化不可用状态，不导致 HTTP 500。
6. **Pi 5 物理限制**：树莓派本身无 WOL 芯片且无电池 RTC，重启后系统时钟可能短暂漂移，排障时需结合 `uptime_sec` 判断实际运行时长。

## 备选与取舍

| 备选方案 | 权衡与否决原因 |
| --- | --- |
| **第一期自研口令/Cookie 登录体系** | 与用户既有 Casdoor 体系重复造轮子；纯内网阶段反而增加部署门槛（必填密码/密钥环境变量）与维护成本，已决定第一期免登录、二期直接接 Casdoor |
| **第一期强制公网域名 + DNS-01 TLS 证书** | 当前仅部署于 `dc-pi` Tailscale/局域网内网，引入公网 DNS 与证书续期徒增故障面，已后置到阶段 2 |
| **Beszel / Uptime Kuma / Prometheus + Grafana** | 长期趋势与告警生态更强，但引入持久化存储与额外组件开销，且不直接集成原生 WOL、`dnsmasq.leases` 融合与按需 `tailscale ping`；若后续规模扩张，仍保留迁移出口 |

### 重新评估与退出条件

- 当 `lan-hub` 需要暴露到公网、提供给多人协作或增加高危控制动作（远程关机、服务启停、作业调度）时，必须先接入既有 Casdoor OIDC/SSO 并启用 HTTPS，严禁在 `auth_mode=none` 下放开公网或高危强控接口。
- 当受管主机超过 15 台或需要长期历史时序持久化时，重新评估引入独立轻量时序库或开源监控组件。

## 验证

### 1. 本地自动化核验命令（零密码环境变量依赖）

- `uv run pytest -q`：全量单测与集成测试通过（0 失败、0 警告），覆盖配置免密默认与非 `none` 鉴权拒启、多源设备合并与遥测字段、CPU/磁盘/Top 进程采样与降级、`telemetry.py` 三模式采集与 `:18020/v1/*` 拦截、`tailnet` 双层脱敏与 `ping` 防注入、WOL 102B 魔术包与回环 `UpSnap`、HTTP/SSE 端到端免登录接口及禁用 access log。
- `uv run lan-hub --check-config`：无需设置任何密码或 TLS 环境变量直接返回退出码 `0`，输出 `auth_mode=none` 与 `tls=False`。
- `python -S C:\Users\32841\.verdor\daemon\plugins\dev-quality\lib\cli.py audit-tests E:\AllProjects202612\lan-hub\tests --json`：返回 `error_count: 0, blocking_count: 0`。
- `node C:\Users\32841\.verdor\daemon\plugins\engineering-design\skills\docs-clean\scripts\scan_docs.mjs E:\AllProjects202612\lan-hub --skip-http`：返回 `error: 0, warning: 0`。

### 2. 实机部署后手动核验清单

| 核验项 | 预期结果 |
| --- | --- |
| 内网/Tailnet 浏览器打开 `http://<dc-pi-ip>:8443` | 免登录直达面板，显示本机实时指标、Top 进程、设备卡片与 Tailnet 节点表，零外网请求 |
| 点击设备 `唤醒 (WOL)` | 未配 `upsnap_id` 时成功发送 102B UDP 魔术包唤醒目标机；日志记录 `wake_succeeded` |
| 切换监控主机选择器 | 可切换查看 `dc-pi` 与已配置 `http_json`/`ssh_readonly` 的主机状态，关机主机优雅显示 `unreachable` |
| 点击 Tailnet 节点 `[Ping]` | 正确返回延迟 `min/avg/max ms` 与 `direct` / `peer_relay` / `derp` 路径 |
| 长时间驻留运行 | 无 SQLite 文件生成，无高频 HTTP access log 写入 SD 卡 |

## 待确认

| # | 待确认事项 | 是否阻塞阶段 1 实现 | 说明 |
| --- | --- | :---: | --- |
| 1 | `dc-pi` 实机部署时的监听地址选择（绑定 Tailnet IP 或 LAN IP，以及 `pi-router` `nftables` 放行条目） | 不阻塞本地开发，阻塞实机上线 | 代码默认 `127.0.0.1:8443`，生产可通过 `LAN_HUB_HOST` 显式调整 |
| 2 | 各受管主机（`gpu220`、`desktop-dc`、`desktop-jwd`）的只读遥测接入方式确认（`http_json` 端口或 `ssh_readonly` 非特权只读账户） | 不阻塞阶段 1 实现 | 未配置主机默认 `telemetry_mode: none`，不影响本机与其他主机展示 |
| 3 | `dc-pi` 实机若需复用 `UpSnap`，确认其当前版本号与唤醒 HTTP API 路径模板 | 不阻塞阶段 1 实现 | 未配 `upsnap_id` 时直接走标准库原生 102B UDP 魔术包 |
| 4 | 阶段 2 对接既有 Casdoor 的具体应用配置（Issuer URL、Client ID、回调域名与公网/HTTPS 入口方案） | 不阻塞阶段 1 实现 | 第一期保持 `auth_mode=none` 纯内网免登录 |
| 5 | 本设计稿何时由用户确认升格为 `rfc` / `adr` | 不阻塞阶段 1 实现 | 按 `design-er` 纪律，当前保持 `draft`，须经人工确认后再升级 |
