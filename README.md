# lan-hub

部署于树莓派 `dc-pi` Tailscale/局域网内网的轻量本地监控、电源控制、Tailnet 交叉诊断与可选云端双向看门狗面板（默认 HTTP 直连，免登录直开）。

> 当前状态：**本地中控与可选云端双向联动能力已实现**（Python `>=3.11` 纯标准库运行期零第三方依赖 `dependencies = []`，零 SQLite，禁用逐请求 HTTP access log，零外部 CDN 浅/深双主题响应式离线控制台）。架构设计详见 [`docs/engineering/design/0001-core-lan-hub-architecture.md`](./docs/engineering/design/0001-core-lan-hub-architecture.md)（当前 `rfc` 评审态）。

## 项目定位与硬性安全边界

- **纯内网免登录直达**：面向 `dc-pi` 的局域网/Tailscale 内网，部署模板配置 `LAN_HUB_HOST=0.0.0.0` 开放 `:8443`，同时覆盖 LAN `eth1` 与 Tailnet `tailscale0`（`LAN_HUB_AUTH_MODE=none`），不自建口令或 Cookie 登录体系；本地开发默认仍为安全回环 `127.0.0.1:8443`，未来需要公网入口或多人协作时直接对接既有 Casdoor（OIDC/SSO）。
- **非回环上线前的硬性防火墙前提**：当前已包含受控远程关机端点（`POST /api/v1/devices/{id}/shutdown`）。将 `LAN_HUB_HOST` 绑定为非回环 LAN/Tailnet IP 上线前，**必须由 `pi-router` 的 `nftables` 严格阻断校园网双 WAN（`eth0`/`wlan0`）对 `:8443` 与 `:8090` 的入站访问，仅允许 LAN 与 Tailnet 接口访问**。
- **纯标准库与 SD 卡零写放大**：运行期 `dependencies = []`；指标曲线、多主机遥测、云端探活与告警防抖状态均纯内存维护，不使用 SQLite，禁用逐请求 HTTP access log。
- **默认纯内网离线，按需对接云端 `monitor-panel`**：所有 `LAN_HUB_CLOUD_*` 配置默认留空关闭（零外网请求）；按需配置后启用外部黑盒看门狗（每 60s 探活云端 `/api/healthz` + 状态翻转防抖本地兜底 Webhook）与低频上云（每 300s 向 `/api/ingest` 推送 `lan_summary` 摘要及 GPU/磁盘越界统一事件 v1），断外网静默降级且不阻塞本地采样。

### 部署与 SSH 只读边界

- `lan-hub` 绑定 `0.0.0.0:8443`，`upsnap` 保持绑定 `0.0.0.0:8090`，二者均保证 LAN 与 Tailscale 内网设备可访问；后端调用 UpSnap 始终使用 `LAN_HUB_UPSNAP_URL=http://127.0.0.1:8090`，前端外链通过 `LAN_HUB_UPSNAP_PUBLIC_URL=http://100.64.0.7:8090` 等地址跳转。`pi-router` 的 `nftables` 必须前置阻断双 WAN `eth0`/`wlan0` 入站 `{8090,8443}`。
- SSH 私钥统一放在 `/etc/lan-hub/keys/`，并通过设备 `ssh_identity` 引用。systemd 保留 `ProtectHome=true` 沙箱；设置 `LAN_HUB_SSH_KNOWN_HOSTS=/etc/lan-hub/known_hosts` 后，只读遥测与受控关机使用 `GlobalKnownHostsFile` 校验已信任主机指纹，并将 `UserKnownHostsFile` 指向 `/dev/null`，不会写入 `~/.ssh/known_hosts`。
- `deploy/lan-hub.service` 直接使用系统 Python 启动：`PYTHONPATH=/opt/lan-hub/src`、`PYTHONUNBUFFERED=1`、`ExecStart=/usr/bin/python3 -m lan_hub serve`，无需维护运行期 `.venv`。

## 核心能力范围

| 阶段 | 能力范围 | 状态 |
| --- | --- | --- |
| 阶段 1（当前已实现） | 1. **跨平台主机与 GPU 遥测**：本机 `dc-pi` `/proc` 指标 + 多主机只读采集（`local` / `http_json` / `ssh_readonly` 支持 Linux 与 Windows GPU 显存功耗温度与 Top 进程，`ssh_identity` 私钥隔离，拦截 `:18020/v1/*`）+ 内存 Ring Buffer 与 SSE 流<br>2. **局域网电源控制**：标准库原生多帧 102B UDP WOL（可选回环 `UpSnap` 适配）+ 受控关机（要求 `{"confirm": true}`、`capabilities` 含 `"shutdown"` 且 `shutdown_mode` 受控，固定参数数组无 shell 拼接）<br>3. **Tailnet 观测与 Inside-Out 交叉诊断**：`tailscale status --json` 双层白名单脱敏 + 按需 `tailscale ping` + `diagnose_lan_tailnet`（识别内网在线/尾网离线、同网直连降级 DERP、版本漂移）<br>4. **可选云端双向看门狗与低频摘要上云**：外部探活云端 `/api/healthz`、本地兜底 Webhook 防抖外发、每 300s 推送 `lan_summary` 与硬件越界事件 v1 | 已实现（待 `dc-pi` 实机部署与 `nftables` 核验） |
| 阶段 2（后续规划） | 对接既有 Casdoor（OIDC/SSO）、按需公网 HTTPS 入口与 DNS-01 TLS 证书、TailRemote 入口编排 | 规划中 |
| 阶段 3（后续规划） | 三机异构 GPU 作业台与互斥调度 | 规划中 |

## HTTP / SSE 接口清单

全部内网接口免登录直开，响应头统一携带 `X-Lan-Hub-Auth-Mode: none`：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/` | 零构建、零外部 CDN 浅/深双主题离线单页控制台 |
| `GET` | `/healthz` | 版本、uptime、运行模式（`lan-only` / `auth_mode=none`）、内存缓冲点数 |
| `GET` | `/api/v1/ui-config` | 前端运行配置（网段、UpSnap 链接、WOL 帧数、`cloud_panel_url`、`cloud_bridge_enabled`） |
| `GET` | `/api/v1/cloud/status` | 脱敏后的云端看门狗与低频上报状态快照（严禁暴露 token 与 webhook URL） |
| `GET` | `/api/v1/devices` | 只读合并 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases` |
| `POST` | `/api/v1/devices/{id}/wake` | 触发 WOL 唤醒（已配 `upsnap_id` 走回环 `UpSnap`，未配发多帧原生 102B UDP 魔术包） |
| `POST` | `/api/v1/devices/{id}/shutdown` | 受控关机（须提交 `{"confirm": true}` 且设备启用 `shutdown` 能力与受控 `shutdown_mode`） |
| `GET` | `/api/v1/nodes/telemetry` | 全部受管主机 CPU/内存/磁盘/GPU 与 Top 进程快照 |
| `GET` | `/api/v1/nodes/{id}/telemetry` | 指定主机资源、GPU、历史点与 Top 进程快照（支持 `local`） |
| `GET` | `/api/v1/tailnet/status` | 双层白名单脱敏 Tailnet 节点链路表与 `diagnostics` 交叉诊断结果 |
| `POST` | `/api/v1/tailnet/ping` | 按需单点链路延迟探测（JSON `{"target": "...", "count": 3}`） |
| `GET` | `/api/v1/metrics/recent` | 纯内存 Ring Buffer 近期本机指标 |
| `GET` | `/api/v1/metrics/stream` | SSE 实时指标流（支持 `?max_events=N`） |

## 目录结构

```text
lan-hub/
├── pyproject.toml                  # uv 项目元数据（Python >=3.11，dependencies = []）
├── README.md                       # 项目说明与接口清单
├── deploy/
│   ├── lan-hub.service             # systemd 安全加固服务模板
│   ├── env.example                 # 纯内网 HTTP 与可选云端联动环境变量示例
│   └── devices.example.yaml        # 设备档案、跨平台遥测与受控关机示例
├── src/
│   └── lan_hub/
│       ├── __init__.py             # 包入口与 CLI（--version / --check-config / serve）
│       ├── config.py               # 运行配置与安全边界校验（含可选云端桥接配置）
│       ├── devices.py              # inventory.json + devices.yaml + dnsmasq.leases 只读合并
│       ├── metrics.py              # RingBuffer、/proc 资源与 Top 进程采集、SSE 帧格式化
│       ├── telemetry.py            # 跨平台多主机只读采集聚合器（Linux/Windows + GPU）
│       ├── tailnet.py              # tailscale status 双层脱敏、ping 与 Inside-Out 交叉诊断
│       ├── cloud_bridge.py         # 云端外部看门狗、本地兜底 Webhook 与低频摘要/事件上云
│       ├── actions.py              # 多帧原生 UDP WOL、回环 UpSnap 与受控关机
│       ├── server.py               # 纯标准库 ThreadingHTTPServer + SSE + 独立云端桥接线程
│       └── static/
│           └── index.html          # 零外部 CDN 双主题离线单页控制台
├── tests/                          # 纯内存离线 TDD 测试套件（零真实外网依赖）
└── docs/
    ├── README.md                   # 文档中心索引
    ├── scope-manage.md             # 业务域 Scope 词表
    ├── engineering/                # research / design / spec / runbook
    └── plan/                       # 实施计划与 archive/
```

## 本地开发与校验命令

本仓库统一使用 `uv` 管理 Python 环境与依赖：

```powershell
# 同步开发依赖（含 pytest）
uv sync --dev

# 运行测试套件
uv run pytest -q

# 无需任何密码或云端环境变量即可直接校验默认配置
uv run lan-hub --check-config

# 查看版本
uv run lan-hub --version

# 启动纯内网 HTTP 服务（默认绑定 127.0.0.1:8443）
uv run lan-hub serve
```

## 文档入口

- [文档中心](./docs/README.md)
- [Scope 词表](./docs/scope-manage.md)
- [架构设计稿 0001：lan-hub 局域网本地中控面板架构设计（RFC）](./docs/engineering/design/0001-core-lan-hub-architecture.md)
