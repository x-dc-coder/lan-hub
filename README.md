# lan-hub

部署于树莓派 `dc-pi` Tailscale/局域网内网的极简本地监控与远程唤醒面板（默认 HTTP 直连，免登录直开）。

> 当前状态：**阶段 1（纯内网免登录三核心）已实现**（纯 Python `>=3.11` 标准库零运行期第三方依赖，零 SQLite，禁用高频 HTTP access log，零外部 CDN 暗色离线单页控制台）。架构设计详见 [`docs/engineering/design/0001-core-lan-hub-architecture.md`](./docs/engineering/design/0001-core-lan-hub-architecture.md)。

## 项目定位

- **纯内网免登录极简面板**：第一期仅面向 `dc-pi` 的 Tailscale/局域网内网，默认 HTTP 直连（`127.0.0.1:8443`，生产可绑定 Tailnet/LAN IP），**彻底不与公网耦合**，不自建任何口令或 Cookie 登录系统。
- **后续统一对接 Casdoor**：若二期需要登录鉴权或公网 HTTPS 入口，直接对接用户已有的 Casdoor（OIDC/SSO），绝不造第二套账号体系。
- **纯标准库与 SD 卡零写放大**：运行期 `dependencies = []`；监控指标与主机遥测仅驻留纯内存 Ring Buffer / 短 TTL 缓存，不使用 SQLite，不写入逐请求 HTTP access log。
- **安全边界默认闭合**：`LAN_HUB_AUTH_MODE` 第一期仅允许 `none`（配置 `casdoor` 或其他值启动即拒启）；监听端口禁止落入 `10000-19999` 自动扫描段；`UpSnap` 仅允许回环地址；`http_json` 遥测仅允许内网/Tailnet/回环并严禁访问 `:18020/v1/*`。

## 分阶段范围

| 阶段 | 能力范围 | 状态 |
| --- | --- | --- |
| 阶段 1（当前实现） | 1. **主机资源与进程监控**：本机 `dc-pi` CPU/内存/负载/磁盘/Top 进程 + 多主机可插拔只读采集（`local` / `http_json` / `ssh_readonly` / `none`）+ 内存 Ring Buffer 与 SSE 实时流<br>2. **局域网远程唤醒（WOL）**：标准库原生 102 字节 UDP 魔术包，可选本机回环 `UpSnap` 适配<br>3. **Tailscale 节点链路观测**：`tailscale status --json` 双层白名单脱敏 + 按需单点 `tailscale ping` 延迟与路径探测 | 已实现（待 `dc-pi` 实机部署） |
| 阶段 2（后续规划） | 对接已有 Casdoor（OIDC/SSO）、公网入口与域名/DNS-01 TLS 证书、TailRemote 入口编排、受控远程关机/重启 | 规划中 |
| 阶段 3（后续规划） | 三机异构 GPU 作业台与互斥调度 | 规划中 |

## 第一期 HTTP / SSE 接口清单

全部内网接口免登录直开，响应头统一携带 `X-Lan-Hub-Auth-Mode: none`：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/` | 零构建、零外部 CDN 暗色离线单页控制台 |
| `GET` | `/healthz` | 版本、uptime、运行模式（`lan-only` / `auth_mode=none`）、内存缓冲点数 |
| `GET` | `/api/v1/devices` | 只读合并 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases`（含 `telemetry_mode`） |
| `POST` | `/api/v1/devices/{id}/wake` | 触发 WOL 唤醒（已配 `upsnap_id` 走回环 `UpSnap`，未配发原生 102B UDP 魔术包） |
| `GET` | `/api/v1/nodes/telemetry` | 全部受管主机（及未声明时自动补充的本机 `local`）资源与 Top 进程快照 |
| `GET` | `/api/v1/nodes/{id}/telemetry` | 指定主机资源与 Top 进程快照（支持 `local`） |
| `GET` | `/api/v1/tailnet/status` | 双层白名单脱敏 Tailnet 节点链路表 |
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
│   ├── env.example                 # 纯内网免登录 HTTP 极简环境变量示例
│   └── devices.example.yaml        # 设备档案与遥测来源示例
├── src/
│   └── lan_hub/
│       ├── __init__.py             # 包入口与 CLI（--version / --check-config / serve）
│       ├── config.py               # 运行配置与安全边界校验（默认 HTTP + auth_mode=none）
│       ├── devices.py              # inventory.json + devices.yaml + dnsmasq.leases 只读合并
│       ├── metrics.py              # RingBuffer、/proc 资源与 Top 进程采集、SSE 帧格式化
│       ├── telemetry.py            # 多主机只读采集聚合器（local/http_json/ssh_readonly/none）
│       ├── tailnet.py              # tailscale status 双层脱敏与按需 tailscale ping
│       ├── actions.py              # 原生 102B UDP WOL 与可选回环 UpSnap 适配
│       ├── server.py               # 纯标准库 ThreadingHTTPServer + SSE 服务端
│       └── static/
│           └── index.html          # 零外部 CDN 暗色离线单页控制台
├── tests/
│   ├── test_smoke.py               # 配置边界与 CLI 冒烟测试
│   ├── test_devices.py             # 设备合并、遥测字段与租约降级单测
│   ├── test_metrics.py             # RingBuffer、CPU/磁盘/进程采集与 SSE 帧单测
│   ├── test_telemetry.py           # 多主机采集聚合、缓存与安全校验单测
│   ├── test_tailnet.py             # 双层白名单脱敏与 ping 探测单测
│   ├── test_actions.py             # WOL 魔术包与 UpSnap 回环适配单测
│   └── test_server.py              # 全端点免登录集成测试与禁用 access log 验证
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

# 无需任何密码环境变量即可直接校验默认配置
uv run lan-hub --check-config

# 查看版本
uv run lan-hub --version

# 启动纯内网 HTTP 服务（默认绑定 127.0.0.1:8443）
uv run lan-hub serve
```

## 文档入口

- [文档中心](./docs/README.md)
- [Scope 词表](./docs/scope-manage.md)
- [架构设计稿 0001：lan-hub 局域网本地中控面板架构设计](./docs/engineering/design/0001-core-lan-hub-architecture.md)
