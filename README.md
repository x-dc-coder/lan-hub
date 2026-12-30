# lan-hub

部署于树莓派 `dc-pi:8443`（HTTPS）的局域网本地中控面板，与云端 `monitor-panel` 彻底解耦。

> 当前状态：**阶段 1 MVP 本地闭环已实现**（纯标准库 HTTP/SSE 服务端、无状态 HMAC 会话、只读三源设备合并、双层脱敏 `tailscale` 观测、纯内存 Ring Buffer、WOL 与 TailRemote 端口探测、零外网依赖离线控制台及 `systemd` 部署模板均已落地并经单测覆盖；尚未在 `dc-pi` 实机部署）。架构设计详见 [`docs/engineering/design/0001-core-lan-hub-architecture.md`](./docs/engineering/design/0001-core-lan-hub-architecture.md)。

## 项目定位

- **局域网本地控制面**：在校园网断外网时仍可独立访问，统一收口内网设备状态、内存态资源曲线、Tailnet 观测、电源编排、TailRemote 入口探测与后续 GPU 作业台。
- **纯标准库优先**：要求 Python `>=3.11`，运行期坚持零重型框架依赖（无 FastAPI/SQLAlchemy/Celery 等），保持低内存占用与可控审计面。
- **SD 卡零写放大**：监控指标仅驻留内存 Ring Buffer（默认保留 3600s、10s 粒度），不使用 SQLite，不写入高频 HTTP access log。
- **安全边界默认闭合**：默认绑定回环地址，TLS 与凭据须经环境变量显式注入，空密码/占位符拒启；上游 `UpSnap` 强制仅允许回环地址；监听端口避开 `10000-19999` 自动扫描端口段。

## 核心能力范围

| 阶段 | 能力范围 | 状态 |
| --- | --- | --- |
| 初始化骨架 | `pyproject.toml`、`HubConfig` 安全边界校验、CLI `--check-config`、冒烟测试与标准工程文档体系 | 已落地 |
| 阶段 1（MVP） | 会话鉴权（`HttpOnly; SameSite=Strict` + TLS `Secure`）、`inventory.json` + `/etc/lan-hub/devices.yaml` + `/run/dnsmasq.leases` 只读合并、纯内存 Ring Buffer 与 SSE 指标流、`UpSnap` 回环 WOL + 原生 UDP 兜底、TailRemote 端口就绪探测、双层脱敏 `tailscale status --json`、零构建离线单页控制台与 `deploy/` 模板 | 已落地（待 `dc-pi` 实机部署与 `UpSnap` 路径实测确认） |
| 阶段 2 | Windows 台式机受限 SSH 电源动作（`metrics`/`shutdown`/`reboot`/`abort`）、`gpu220` 只读状态采集（`:18025/api/status`）与推理服务互斥启停 | 规划中 |
| 阶段 3 | 三机异构 GPU OpenSSH 实验作业调度台（`gpu220`、`desktop-dc`、`desktop-jwd`） | 规划中 |

## 与周边项目的边界切分

| 项目 / 组件 | 职责定位 | 与 `lan-hub` 的边界 |
| --- | --- | --- |
| 云端 `monitor-panel` | 公网域名/TLS/端口探活与告警通知中转 | 彻底解耦：不持有内网控制密钥，关闭 LAN `10000-19999` 扫描；仅共用统一告警事件契约 v1 |
| `Agent-Terraform` | 云端/主机基线、`inventory.json` 生成、Headscale/Firewall IaC | `lan-hub` 只读消费 `inventory.json`，不反向篡改 Terraform 状态 |
| `pi-router` | `dc-pi` 主路由底座（`nftables`、`dnsmasq`、`journald`、`ugw`） | `lan-hub` 不直接修改内核防火墙规则，仅只读 `/run/dnsmasq.leases` |
| `UpSnap` | 二层 WOL 魔术包与基础探活执行器 | 收敛至 `127.0.0.1:8090` 仅回环监听，由 `lan-hub` 单源封装鉴权与审计调用 |
| `TailRemote` | Windows 台式机浏览器直连 WebRTC P2P 远程桌面 | `lan-hub` 仅探测端口就绪并以新标签页直连；不经 `dc-pi` 代理媒体流，不使用跨域 `iframe` |
| `gpu220` 推理栈 | `qwen38-batch` / `qwen4-seppia` 等本地推理服务 | 仅只读拉取 `:18025/api/status`，严禁请求 `:18020/v1/*`；启停须遵守 `experiment.active` 互斥屏障 |

## 目录结构

```text
lan-hub/
├── pyproject.toml                  # uv 项目元数据（Python >=3.11，零运行期依赖）
├── README.md                       # 项目说明与边界切分
├── deploy/
│   ├── lan-hub.service             # systemd 安全加固服务模板
│   ├── env.example                 # 环境变量示例（不含真实密钥）
│   └── devices.example.yaml        # 局域网设备档案示例
├── src/
│   └── lan_hub/
│       ├── __init__.py             # 包入口与 CLI（--version / --check-config / serve）
│       ├── config.py               # 运行配置与安全边界校验
│       ├── auth.py                 # 常量时间口令校验与无状态 HMAC-SHA256 会话
│       ├── devices.py              # inventory.json + devices.yaml + dnsmasq.leases 只读合并
│       ├── tailnet.py              # tailscale status --json 双层白名单脱敏观测
│       ├── metrics.py              # 线程安全内存 RingBuffer、/proc 只读采样与 SSE 格式化
│       ├── actions.py              # 回环 UpSnap WOL / 原生 UDP 兜底与 TailRemote 探测
│       ├── server.py               # 纯标准库 ThreadingHTTPServer + TLS + SSE 服务端
│       └── static/
│           └── index.html          # 零外部 CDN 依赖的暗色离线控制台
├── tests/
│   ├── test_smoke.py               # 配置安全边界与 CLI 冒烟测试
│   ├── test_auth.py                # 鉴权与 Cookie 属性单测
│   ├── test_devices.py             # 设备合并与租约降级单测
│   ├── test_tailnet.py             # 双层白名单脱敏与故障降级单测
│   ├── test_metrics.py             # RingBuffer、/proc 采样与 SSE 帧单测
│   ├── test_actions.py             # WOL 魔术包、UpSnap 与端口探测单测
│   └── test_server.py              # HTTP/SSE 全端点与 401 红线集成测试
└── docs/
    ├── README.md                   # 文档中心索引
    ├── scope-manage.md             # 业务域 Scope 词表
    ├── engineering/                # research / design / spec / runbook
    └── plan/                       # 实施计划与 archive/
```

## 本地开发与测试命令

本仓库统一使用 `uv` 管理 Python 环境与依赖：

```powershell
# 同步开发依赖（含 pytest）
uv sync --dev

# 运行测试套件
uv run pytest -q

# 查看版本
uv run lan-hub --version

# 启动本地服务（须预先注入合法环境变量与凭据）
uv run lan-hub serve
```

环境变量配置校验示例（生产环境严禁在命令行或仓库中写入真实密钥，应通过 `systemd` `EnvironmentFile` 等安全途径注入）：

```powershell
$env:LAN_HUB_HOST = "127.0.0.1"
$env:LAN_HUB_PORT = "8443"
$env:LAN_HUB_TLS_ENABLED = "true"
$env:LAN_HUB_TLS_CERT = "/etc/letsencrypt/live/lan.dc-sy.cn/fullchain.pem"
$env:LAN_HUB_TLS_KEY = "/etc/letsencrypt/live/lan.dc-sy.cn/privkey.pem"
$env:LAN_HUB_ADMIN_PASSWORD = "<strong-password-from-secret-store>"
$env:LAN_HUB_SESSION_SECRET = "<random-secret-from-secret-store>"
uv run lan-hub --check-config
```

## 文档入口

- [文档中心](./docs/README.md)
- [Scope 词表](./docs/scope-manage.md)
- [架构设计稿 0001：lan-hub 局域网本地中控面板架构设计](./docs/engineering/design/0001-core-lan-hub-architecture.md)
