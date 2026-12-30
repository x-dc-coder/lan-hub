# lan-hub 局域网本地中控面板架构设计

> 状态：draft · 日期：2026-12-30 · Scope：core
> 承接来源：`x-dc-coder/Agent-Terraform` · `docs/engineering/design/0003-router-lan-control-hub.md`（状态：`rfc`，2026-12-30）

## 目标与边界

本设计承接 `Agent-Terraform` 仓 `0003-router-lan-control-hub.md` 中关于局域网本地中控面板（`lan-hub`）的架构决议，收敛独立仓库 `x-dc-coder/lan-hub` 的阶段 1 MVP 范围、核心调用链路、数据与接口契约、异常与 SD 卡零写放大约束、备选与退出条件以及验证矩阵。

### 要解决的工程问题

1. **内网本地可控可观测**：部署于 `dc-pi:8443`（HTTPS），在校园网断外网时仍 100% 可用，统一展示受管设备、资源曲线、Tailnet 链路质量与远程桌面就绪状态。
2. **与云端 `monitor-panel` 彻底解耦**：消除公网监控节点无二层 WOL 能力、校园断网不可达及持有内网开关机密钥带来的最小特权违背风险。
3. **单一事实源与零双写**：只读消费 `inventory.json` 与 `/run/dnsmasq.leases`，以 `/etc/lan-hub/devices.yaml` 扩展内网设备档案，避免与 `UpSnap`、`dnsmasq` 配置多处漂移。
4. **保护 `dc-pi` SD 卡与 `gpu220` 显存边界**：禁用 SQLite 与高频 HTTP access log，资源曲线纯内存驻留；所有 `gpu220` 状态采集严禁请求 `:18020/v1/*`。
5. **轻量可维护实现**：坚持 Python `>=3.11` 纯标准库优先原则，零重型 Web/任务框架依赖，保持极低内存占用与清晰安全边界。

### 阶段 1 MVP 范围与分阶段边界

| 阶段 | 交付范围 | 说明 |
| --- | --- | --- |
| **阶段 1（MVP）** | 管理员登录与会话 Cookie、设备列表只读合并（`inventory.json` + `devices.yaml` + `dnsmasq.leases`）、纯内存 Ring Buffer 与 SSE 指标流、`UpSnap`（`127.0.0.1:8090`）WOL 触发、TailRemote 端口就绪探测、本机 `tailscale status --json` 双层脱敏展示 | 本设计聚焦落地的首批闭环能力，不依赖三机 SSH 调度就绪即可交付 |
| **阶段 2（受控动作）** | Windows 台式机受限 SSH 电源编排（`metrics`/`shutdown`/`reboot`/`abort`）、按需 `tailscale ping`/`netcheck`、`gpu220` `:18025/api/status` 只读采集与互斥服务启停 | 待 `lanhub_ctrl_ed25519` 强制命令与 `gpu-sched-qwen-ctl` 落地后接入 |
| **阶段 3（GPU 作业台）** | 三机异构 GPU（`gpu220`、`desktop-dc`、`desktop-jwd`）作业提交、状态查询、按字节偏移日志拉取与取消 | 待 `Agent-Terraform` 侧 `gpu-nodes.yaml` 与 `node_agent.py` 就绪后对接 |

### 明确不做什么

| 排除项 | 原因 |
| --- | --- |
| 不在 `lan-hub` 中管理 `mihomo` / `Zashboard` / `taishan*` 代理栈 | 相关组件已从 `dc-pi` 彻底退役，避免重新引入端口与鉴权冲突 |
| 不把 `lan-hub` 部署到公网或赋予云端 `monitor-panel` 内网电源控制权 | 公网无二层 WOL 能力、校园断网不可达且扩大攻击面 |
| 不引入 FastAPI / Django / SQLAlchemy / Celery / SQLite | 树莓派资源受限且需零写放大；纯标准库足以覆盖单人内网中控需求 |
| 不使用 `iframe` 跨域嵌套 TailRemote 或由 `dc-pi` 代理 WebRTC 媒体流 | 跨域 `iframe` 阻断安全上下文与全屏键鼠锁；代理媒体流损耗 `dc-pi` CPU 且违背 P2P 直通原则 |
| 不直接修改 `dc-pi` 内核 `nftables` 防火墙规则 | 网络边界由 `pi-router` 与 `workstation/windows/firewall/` 单源治理，`lan-hub` 只读观测 |
| 不在 `lan-hub` 中请求 `gpu220` 的 `:18020/v1/*` 推理接口 | 避免打断 `qwen4-idle-reaper` 空闲回收或触发昂贵推理与 OOM |
| 不宣称仅靠源 IP 白名单即可替代身份认证 | 源 IP 仅作网络边界层，必须叠加 `lan-hub` 会话 Cookie 与 TailRemote 独立 Token |

### 当前工作树现状 vs 本次/后续规划分流

| 模块 | 当前工作树现状（2026-12-30 阶段 1 MVP 本地实现后） | 后续规划（阶段 2/3 与实机上线） |
| --- | --- | --- |
| 仓库与环境 | `E:\AllProjects202612\lan-hub` 已建 `git`（`main`）、配置 `origin`、`uv` 管理 `pyproject.toml`（Python `>=3.11`，运行期零第三方依赖） | 实机克隆至 `dc-pi:/opt/lan-hub` 并接通上线 |
| `src/lan_hub/config.py` | 已实现 `HubConfig` 与全部安全边界校验（空/占位符凭据拒启、`10000-19999` 端口禁令、回环 `UpSnap` 强校验、TLS 必填校验、`upsnap_wake_path_template`、`wol_broadcast_ip`、`tailscale_expected_version`、`session_ttl_sec`） | 阶段 2 按需增加受控配置只读热校验 |
| `src/lan_hub/auth.py` | 已实现 `hmac.compare_digest` 常量时间口令比对、无状态 HMAC-SHA256 会话签发/验签/过期判定及 `HttpOnly; SameSite=Strict`（TLS 时带 `Secure`）Cookie 处理 | 按需评估多账号或令牌吊销名单 |
| `src/lan_hub/devices.py` | 已实现只读合并 `inventory.json`（兼容 `servers`/`nodes`）、`devices.yaml`（纯标准库 YAML 子集/JSON 解析）与 `/run/dnsmasq.leases`（缺失降级 `unknown`） | 与 `Agent-Terraform` 对齐生产投放路径 |
| `src/lan_hub/tailnet.py` | 已实现 `tailscale status --json` 双层白名单脱敏、`direct`/`peer_relay`/`derp`/`none` 路径分类与期望版本基线对照 | 阶段 2 增加参数白名单校验的按需 `ping`/`netcheck` |
| `src/lan_hub/metrics.py` | 已实现线程安全定长内存 `RingBuffer`、Linux `/proc` 只读采集（非 Linux 降级快照）与标准 SSE 帧格式化 | 实机观察 `dc-pi` 采样负载与内存波动 |
| `src/lan_hub/actions.py` | 已实现 102 字节 WOL 魔术包、回环强校验 `UpSnapClient`（未配 `upsnap_id` 可回退原生 UDP WOL）与 TailRemote TCP 端口就绪探测 | 实机核对 `UpSnap` 版本与唤醒 API 路径 |
| `src/lan_hub/server.py` 与 `static/index.html` | 已实现纯标准库 `ThreadingHTTPServer`、可选 TLS、后台采样线程、禁用逐请求 access log、全部阶段 1 API/SSE 端点与零外部 CDN 离线控制台 | 阶段 2/3 挂载受限 SSH 电源、GPU220 状态与作业台端点 |
| `src/lan_hub/__init__.py` | 已支持 `--version`、`--check-config` 与 `serve` 子命令 | 后续按需增加运维自检诊断子命令 |
| `tests/` | 已覆盖配置、鉴权、设备合并与租约降级、双层脱敏、Ring Buffer、WOL/探测与全端点 401/SSE 集成测试（54 用例全绿，纯内存或 `tmp_path`） | 实机验收阶段补齐 `NEG` / `DR` / `WOL` / `GPU` 联调矩阵 |
| `deploy/` 与实机对接 | 已新增 `deploy/lan-hub.service`、`deploy/env.example`、`deploy/devices.example.yaml` 安全加固模板 | 在 `dc-pi` 收敛 `upsnap` 至 `127.0.0.1:8090`、挂载 `*.lan.dc-sy.cn` 证书与 `EnvironmentFile` |

## 工作方式

### 1. 全局定位与调用拓扑

```text
[浏览器客户端（LAN / Tailnet，*.lan.dc-sy.cn 安全上下文）]
        │  HTTPS :8443（HttpOnly + Secure + SameSite=Strict Cookie）
        ▼
[lan-hub（dc-pi:8443，纯标准库 HTTP/SSE 服务，无 SQLite、禁高频 access log）]
  ├── 配置与安全边界 ──► HubConfig（环境变量注入凭据，占位符/非回环上游拒启）
  ├── 只读设备源     ──► inventory.json + /etc/lan-hub/devices.yaml + /run/dnsmasq.leases
  ├── 内存指标缓冲   ──► Ring Buffer（3600s / 10s 粒度，SSE 推送）
  ├── WOL 适配层     ──► UpSnap（http://127.0.0.1:8090，仅回环监听，加审计日志）
  ├── Tailnet 观测   ──► 本机 tailscale status --json（双层白名单剥离全部 key 字段）
  ├── 桌面入口探测   ──► TCP 探测 desktop-dc (.10) / desktop-jwd (.11) TailRemote 7444
  │                      前端以 target="_blank" 新标签页直连（媒体流 P2P 不经 dc-pi）
  ├── [阶段 2] 电源  ──► 受限 SSH（lanhub_ctrl_ed25519，ForceCommand 仅 4 枚举动作）
  └── [阶段 2/3] GPU ──► 只读拉取 http://<gpu220>:18025/api/status（禁 :18020/v1/*）
                         + 星型单向 SSH 对接 gpu-sched / node_agent.py
```

### 2. 核心组件与读写/并发边界

1. **单源设备表合并（只读）**：
   - 受管 Linux 节点以 `Agent-Terraform` 产出的 `inventory.json` 为 SSOT；
   - 内网扩展属性（MAC、静态 IPv4、能力标签、TailRemote URL）存于 `/etc/lan-hub/devices.yaml`（主键为不可变 `device_id`）；
   - `/run/dnsmasq.leases` 仅只读解析动态租约；文件缺失或不可读时将动态终端状态标注为“未知”，不崩溃不伪造在线态；
   - 严禁在 `lan-hub` 内反向修改 `inventory.json` 或双写 `UpSnap`/`dnsmasq` 事实源。
2. **`UpSnap` 回环适配层**：
   - `lan-hub` 上线前将 `pi-router` 侧 `upsnap.service` 改绑为 `--http=127.0.0.1:8090`；
   - `HubConfig.validate()` 强制校验 `upsnap_url` 必须指向回环地址；
   - 具体 `UpSnap` API 路径与版本字段在实机对接时实测确认，不在此阶段硬编码臆测字段。
3. **`dnsmasq` 与 `*.lan.dc-sy.cn` TLS 协同**：
   - `dnsmasq` 需补充 `local=/lan.dc-sy.cn/` 与显式 `address=/<host>.lan.dc-sy.cn/<IP>`（公网 AliDNS 严禁建内网泛解析）；
   - 复用 `certbot-dns-aliyun` DNS-01 签发 `*.lan.dc-sy.cn` 公信证书挂载给 `lan-hub` 与目标机 TailRemote 信令（零公网端口暴露），解锁浏览器安全上下文（`WebCodecs` 硬解、剪贴板与全屏键盘锁）。
4. **Tailnet 观测与脱敏边界**：
   - 仅调用本机 `tailscale status --json`（只读、短超时），输出前执行双层白名单过滤，剥离全部 `NodeKey` / `PublicKey` / `MachineKey` / `Key` 类字段；
   - 阶段 2 的 `tailscale ping --c 3` / `netcheck` 必须经参数白名单校验，严禁拼接 shell 字符串防命令注入。
5. **SD 卡零写放大机制**：
   - 资源与状态采样仅写入定长内存 Ring Buffer（默认 `3600s / 10s = 360` 个采样点）；
   - 禁止写入 SQLite 与逐请求 HTTP access log；仅对登录失败、WOL/电源动作、配置错误输出低频结构化审计日志至内存态 `journald`（`journald-volatile.conf`）。
6. **并发模型（待阶段 1 细化）**：
   - 推荐标准库 `ThreadingHTTPServer` 配合只读快照锁与有界后台采集线程；慢上游（`UpSnap`、`tailscale`、TCP 探测）统一配置短超时与失败退避，避免阻塞 SSE 推送线程。

## 数据与接口

### 1. REST / SSE 接口规划（阶段 1 为核心，阶段 2/3 预留）

| 端点 | 方法 | 阶段 | 职责与安全约束 |
| --- | --- | :---: | --- |
| `/api/v1/auth/login` | `POST` | 阶段 1 | 管理员登录，签发 `HttpOnly + Secure + SameSite=Strict` 会话 Cookie；空密码或占位符启动即拒启 |
| `/api/v1/devices` | `GET` | 阶段 1 | 合并只读 `inventory.json` + `devices.yaml` + `/run/dnsmasq.leases`（缺失标注未知） |
| `/api/v1/devices/{id}/wake` | `POST` | 阶段 1 | 经本机 `UpSnap` (`127.0.0.1:8090`) 触发二层 WOL 魔术包，记录低频审计日志 |
| `/api/v1/devices/{id}/desktop-status` | `GET` | 阶段 1 | 探测目标机 TailRemote 端口就绪态，支撑“唤醒 -> 等端口 OPEN -> 新标签页直连”编排 |
| `/api/v1/metrics/stream` | `GET` | 阶段 1 | SSE 推送纯内存 Ring Buffer（默认 60min、10s 粒度），断线重连带可控心跳 |
| `/api/v1/tailnet/status` | `GET` | 阶段 1 | 本机 `tailscale status --json` 双层白名单脱敏视图（含连接路径与版本基线对照） |
| `/api/v1/devices/{id}/power` | `POST` | 阶段 2 | `shutdown \| reboot \| abort`：Windows 走受限 SSH 延时；`dc-pi` 的 `poweroff` 与 `gpu220` 整机 `poweroff` 默认锁定高危确认 |
| `/api/v1/tailnet/ping` | `POST` | 阶段 2 | 按需手动触发 `tailscale ping --c 3` / `netcheck`（严格白名单校验防注入） |
| `/api/v1/gpu220/service` | `POST` | 阶段 2 | 受控启停 `qwen38-batch` / `qwen4-seppia`（遵守 `experiment.active` 互斥屏障） |
| `/api/v1/jobs` & `/api/v1/jobs/{id}/*` | `GET/POST` | 阶段 3 | 三机 GPU 作业提交、查态、按 `--offset` 字节偏移增量拉日志、取消与产物清单查询 |

### 2. 配置契约（已落地于 `src/lan_hub/config.py`）

| 环境变量 | 默认值 | 校验边界 |
| --- | --- | --- |
| `LAN_HUB_HOST` | `127.0.0.1` | 默认安全回环；实机部署时按 `dc-pi` 内网/尾网监听需求显式配置 |
| `LAN_HUB_PORT` | `8443` | 必须在 `1..65535`，且禁止落入 `10000-19999` 扫描端口段 |
| `LAN_HUB_TLS_ENABLED` | `true` | 为 `true` 时强制同时提供 `LAN_HUB_TLS_CERT` 与 `LAN_HUB_TLS_KEY` |
| `LAN_HUB_TLS_CERT` / `LAN_HUB_TLS_KEY` | 无 | 指向 `*.lan.dc-sy.cn` 证书与私钥（禁止提交仓库） |
| `LAN_HUB_INVENTORY_PATH` | `/etc/lan-hub/inventory.json` | 只读 SSOT 路径 |
| `LAN_HUB_DEVICES_PATH` | `/etc/lan-hub/devices.yaml` | 扩展设备档案（本地敏感版命名 `devices.local.yaml` 已入 `.gitignore`） |
| `LAN_HUB_DNSMASQ_LEASES_PATH` | `/run/dnsmasq.leases` | 只读动态租约文件 |
| `LAN_HUB_UPSNAP_URL` | `http://127.0.0.1:8090` | 强制 `http`/`https` 且仅允许回环主机 |
| `LAN_HUB_METRICS_RETENTION_SEC` | `3600` | 不得小于 `LAN_HUB_METRICS_INTERVAL_SEC` |
| `LAN_HUB_METRICS_INTERVAL_SEC` | `10` | 必须大于 `0` |
| `LAN_HUB_ADMIN_PASSWORD` | 无（必填） | 非空、非占位符、长度 `>=12` |
| `LAN_HUB_SESSION_SECRET` | 无（必填） | 非空、非占位符、长度 `>=24` |

### 3. 统一告警事件最小契约（与云端 `monitor-panel` 共用）

```json
{
  "schema_version": 1,
  "event_id": "evt-uuid",
  "source": "log_sentinel",
  "node_id": "dc-pi",
  "rule_id": "r7-firewall-deny",
  "observed_at": "2026-12-29T16:00:00Z",
  "severity": "crit",
  "state": "firing",
  "summary": "主机防火墙近 5 分钟拒绝 75 个包",
  "ttl_sec": 900,
  "labels": {"backend": "nftables"},
  "evidence": "table=inet pi_router chain=input delta=75"
}
```

约束：去重键固定为 `source + node_id + rule_id`；`firing` 刷新同条活跃告警；`ok` 仅关闭对应规则；`suppressed` 不创建不清除。

### 4. 三权分立 SSH 密钥矩阵（阶段 2/3 对接契约）

| 密钥 | 持有源 | 目标与用户 | 边界约束 |
| --- | --- | --- | --- |
| 既有运维密钥（`dc_pi_ed25519` 等） | 仅 `local` 控制端 | `cloud`/`pi`/`gpu220` | 严禁复制到 `dc-pi`、`lan-hub` 或台式机 |
| `lanhub_ctrl_ed25519` | `dc-pi`（`lanhub` 用户） | `desktop-dc`、`desktop-jwd` | `restrict,from="...",command="..."`，仅枚举 `metrics/shutdown/reboot/abort` |
| `gpu_sched_ed25519` | 星型单向：`local` + `dc-pi` | 三机专用非特权 `gpu-sched` | 禁转发、限 `from=`、无 `docker` 组；`gpu220` 仅 sudo `gpu-sched-qwen-ctl *` |

## 异常与兼容

1. **Pi 5 物理限制**：无 WOL 芯片，主路由软关机将导致全 LAN 断网及面板自身下线。冷开机须依赖独立链路智能插座断电放电 **20~30s** 再通电；无电池 RTC 导致重启后时钟可能漂移，日志排障须结合 `/proc/uptime` 反推。
2. **SD 卡写放大与掉电保护**：`lan-hub` 不落地 SQLite 与高频请求日志；若上游 `dnsmasq.leases` 因 tmpfs 重建短暂缺失，接口仅降级标注“未知”并保留静态设备列表可用。
3. **进程超时与级联故障**：`UpSnap`、`tailscale`、TCP 探测与阶段 2 SSH 动作必须带显式短超时；任一节点不可达或挂起不得拖垮 `/api/v1/devices` 与 SSE 推送。
4. **`gpu220` 显存与推理栈兼容**：`qwen38-batch` 曾占用 `23,586 / 24,576 MiB`（96%）；监控与状态采集严禁请求 `:18020/v1/*`，启停动作须尊重 `experiment.active` 屏障。
5. **Windows 与 TailRemote 边界**：
   - Windows `mpsdrv.sys` 不展开 `%LOCALAPPDATA%` / `%USERPROFILE%`，规则需用绝对路径；非管理员调度账号规避 `administrators_authorized_keys` 陷阱；无网关时 NLA 降级 `Public`，需靠有线口 `InterfaceAlias` + `AlternateConfiguration` 备用静态地址保活二层互通。
   - Linux 端 TailRemote 仅支持 Wayland（不支持 X11），`gpu220` 升级至 Ubuntu 24.04 后须实测，不能预设可用；Direct 模式缺多用户源 IP RBAC，必须由宿主防火墙 + `nftables` + Headscale `grants` 三层纵深收敛。
6. **历史状态文件脱敏**：若后续消费 `Agent-Terraform` / `linux-ops/state/*.json`，必须强制过滤脱敏 `notes` 等自由文本字段，禁止原样回显。

## 备选与取舍

| 备选方案 | 权衡与否决原因 |
| --- | --- |
| **开源监控 Beszel / Uptime Kuma** | 可显著减少监控 UI 自研维护量；但两者不原生承接 `UpSnap` WOL 编排、`dnsmasq.leases` 融合、TailRemote 端口就绪跳转与三机异构 GPU 作业互斥控制，在“本地控制面”主目标上仍需另建控制胶水服务 |
| **Prometheus + Grafana** | 指标生态完备且适合多节点长期趋势；但引入额外时序落盘（不利于 `dc-pi` SD 卡保护）与更高内存占用，且同样不提供电源/远程桌面/作业控制面 |
| **Apache Guacamole（远程桌面）** | 成熟无客户端且内建账号/审计 RBAC；但在树莓派上转码消耗 CPU，帧率与延迟不及 WebRTC P2P 直连，且 JVM + `guacd` 栈偏重 |
| **RustDesk 自建（远程桌面）** | 跨平台与 X11 兼容性优于 TailRemote；但浏览器免安装直连体验弱于原生客户端，且需额外维护 `hbbs`/`hbbr` |
| **Slurm / Kubernetes / Ray（GPU 调度）** | 多机分布式与配额能力完备；但当前仅 3 台异构单卡设备（含 2 台兼职 Windows 桌面），部署与排障开销远高于 OpenSSH + 纯标准库 `node_agent.py` |

### 重新评估与退出条件

- **退出自建 `lan-hub`**：若受控设备超过 **15 台**、出现多人协作 / SSO / 细粒度 RBAC 需求，或自建代码维护时间持续超过 **每周 2 小时**，重新评估拆分为 **开源监控（Beszel / Uptime Kuma）+ 独立轻量 WOL/SSH 执行微接口**。
- **放弃 TailRemote（或改用 RustDesk / RDP / WebSSH）**：`gpu220` 升级至 Ubuntu 24.04 后 Wayland/NVIDIA 虚拟显示连续 2 轮未通过黑屏/重连/推理并发测试，或实测其动态 UDP 端口无法被宿主防火墙精确收敛。
- **替换 OpenSSH 作业调度器**：引入多机多卡 DDP 常规训练、节点扩至 `>= 6` 台或出现多人抢占式队列调度需求时，迁往 Slurm / Ray / Kueue。

## 验证

### 1. 当前初始化阶段本地验证命令

- `uv run pytest -q`：预期全部冒烟测试通过（退出码 `0`），覆盖配置默认值、弱/占位符口令拒启、非回环 `UpSnap` 拒启、`10000-19999` 端口拒启与 TLS 校验。
- `uv run lan-hub --version`：预期输出 `lan-hub 0.1.0`（退出码 `0`）。
- `node C:\Users\32841\.verdor\daemon\plugins\engineering-design\skills\docs-clean\scripts\scan_docs.mjs E:\AllProjects202612\lan-hub --skip-http`：预期 0 报错（退出码 `0`）。

### 2. 后续阶段验收矩阵（承接 `0003` 编号）

| 类别 | 编号范围 | 核心必测点 |
| --- | --- | --- |
| 配置与鉴权安全 | 阶段 1 单测 | 未登录访问全部 `/api/v1/*` 返回 `401`；空密码/占位符拒启；Cookie 带 `HttpOnly + Secure + SameSite=Strict`；`tailscale status --json` 输出零 key 字段 |
| 源 IP 负向阻断 | `NEG-01` ~ `NEG-15` | 非授权客户端跨机访问 `7444` 被宿主防火墙阻断；IPv4/IPv6 交叉绕过阻断；Token 轮换后旧 Token 失效 |
| 容灾与断网 | `DR-01` ~ `DR-12` | 断外网仍可打开 `lan-hub`、读取静态设备与触发 WOL；`dnsmasq.leases` 缺失时优雅标未知不崩溃 |
| WOL 全状态 | `WOL-01` ~ `WOL-13` | 分机实测 S3/S4/S5/快速启动/ErP/NIC 节能与交换机重启后唤醒 |
| 推理与 GPU 调度 | `GPU-01` ~ `GPU-20` | 监控不触发 `:18020/v1/*`、不打断 30min 空闲回收；双模型互斥；SSH 断连作业存活与强杀无占卡孤儿进程 |

## 待确认

| # | 待确认事项 | 是否阻塞阶段 1 实现 | 说明 |
| --- | --- | :---: | --- |
| 1 | `devices.yaml` 最终字段 Schema 与路径同步机制（`Agent-Terraform` 产出 `inventory.json` 到 `dc-pi` 的只读投放方式） | 阻塞阶段 1 设备合并模块 | 需确认是由 `Agent-Terraform` apply 投放至 `/etc/lan-hub/inventory.json`，还是软链至已有目录 |
| 2 | `dc-pi` 实机 `UpSnap` 当前版本号与 HTTP API 路径核对 | 阻塞阶段 1 WOL 适配层 | 改绑 `127.0.0.1:8090` 前须实测其认证方式与触发 WOL 接口路径 |
| 3 | 阶段 1 前端形态选型（零构建原生 HTML/JS/CSS 由 `lan-hub` 直出 vs 独立静态构建产物） | 阻塞阶段 1 UI 实现 | 若坚持零外部依赖与低维护成本，倾向纯原生单页静态资源直出 |
| 4 | 阶段 1 监听范围与防火墙放行（`LAN` + `Tailnet` 绑定方式与 `nftables` `pi_router` `8443` 放行条目） | 不阻塞本地开发，阻塞实机上线 | 需与 `Agent-Terraform` `pi-router/config/nftables-router.conf` 协同确认 |
| 5 | 逐机运行期参数（`desktop-jwd` 入网后 Tailnet IP、`gpu220` `eno1` MAC、`tailRemoteClients` 按需收窄列表） | 不阻塞阶段 1 实现 | 承接自 `0003-router-lan-control-hub.md`，当前已支持默认/留空 |
| 6 | 本设计稿何时由用户确认升格为 `rfc` / `adr` | 不阻塞本地骨架 | 按 `design-er` 纪律，当前新建落盘保持 `draft`，须经人工确认后再升级 |
