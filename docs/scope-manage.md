# 业务域词表总账（Scope）

> 本文件是 `lan-hub` 仓库业务域（Scope）词表的唯一事实源，约束 Git 提交信息前缀与 `docs/engineering/`、`docs/plan/` 受控文档命名中的 `<scope>` 段。维护公约见 [`engineering/MAINTENANCE.md`](./engineering/MAINTENANCE.md)。

## 1. 采用模式

- **受控文档命名与元信息**：统一采用 **英文单词** 列（全小写单个词），格式为 `NNNN-<scope>-<title>.md`。
- **Git 提交信息前缀**：统一采用 **4 字中文** 列，格式为 `type(4 字中文): 说明`（例如 `feat(核心控制): 实现配置安全边界校验`），与 `x-dc-coder/Agent-Terraform` 保持一致。
- `2 字中文` 仅用于口语讨论与正文简称，不进入提交前缀或文档文件名。

## 2. 词表

| 2 字中文 | 4 字中文 | 英文单词 | 适用范围 | 说明 |
| --- | --- | --- | --- | --- |
| 核心 | 核心控制 | `core` | 应用内核与公共契约 | `src/lan_hub/` 配置与安全边界、会话鉴权、设备表合并、内存态 Ring Buffer、HTTP/SSE 框架 |
| 电源 | 电源编排 | `power` | 电源与桌面入口编排 | `UpSnap` 回环 WOL 适配、受限 SSH `metrics/shutdown/reboot/abort`、TailRemote 端口就绪探测 |
| 网络 | 网络观测 | `net` | 局域网与尾网观测 | `/run/dnsmasq.leases` 只读解析、`*.lan.dc-sy.cn` 投影核对、`tailscale status --json` 脱敏与按需探针 |
| 算力 | 算力调度 | `gpu` | 推理监控与异构作业 | `gpu220` `:18025/api/status` 只读采集、推理服务互斥启停、三机 OpenSSH 作业台契约与接口 |
| 运维 | 部署运维 | `ops` | 运行部署与仓库基建 | `pyproject.toml`、`.gitignore`、`README.md`、`systemd` 单元、TLS 挂载、SD 卡零写放大与文档基建 |

## 3. Scope 与路径的对应关系

| 变更触及的路径 | 应选 4 字中文 | 文档 `<scope>` |
| --- | --- | --- |
| `src/lan_hub/__init__.py`、`src/lan_hub/config.py`、认证/设备合并/SSE 内核 | `核心控制` | `core` |
| `UpSnap` 适配器、电源动作执行器、TailRemote 端口探测器 | `电源编排` | `power` |
| `dnsmasq` 租约解析器、Tailscale 观测与探针模块 | `网络观测` | `net` |
| `gpu220` 采集/服务控制、GPU 作业调度模块 | `算力调度` | `gpu` |
| `pyproject.toml`、`.gitignore`、`README.md`、`deploy/`、`docs/scope-manage.md`、`docs/README.md` | `部署运维` | `ops` |
| `docs/engineering/`、`docs/plan/` | 取文档元信息中的 Scope；代码与文档同批变更时以代码为准 | 同左 |

## 4. 防同义词纪律

1. 只能使用第 2 节词表中已登记的词条，禁止临时自造或使用同义词（如用 `infra`、`auth`、`api`、`wol`、`tailnet`、`docs` 替代既有 5 个 Scope）。
2. 英文单词列全小写且不得包含连字符或下划线。
3. 确需新增业务域时，必须先在本文件追加词条与路径映射后再使用。
4. 本文件只增不删；停用词条须保留并在「说明」列标注停用日期与去向。
