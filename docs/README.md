# 文档中心

本项目文档按模式分区管理，不同模式的文档独立建表、互不混排。工程文档的命名、取号与状态流转规则由 [`engineering/MAINTENANCE.md`](./engineering/MAINTENANCE.md) 统一约束。

## 模式导航

| 顶层模式 | 子模式 / 入口 | 定位与职责 | 状态流转 |
| --- | --- | --- | --- |
| **工程研发模式**（`docs/engineering/`） | [调研模式 `research/`](./engineering/research/) | 客观现状、外部机制与实测证据 | 无状态（仅记日期） |
| **工程研发模式**（`docs/engineering/`） | [设计模式 `design/`](./engineering/design/) | 模块职责、数据接口、异常处理与验证方式 | `draft → rfc → adr` |
| **工程研发模式**（`docs/engineering/`） | [规范模式 `spec/`](./engineering/spec/) | 跨模块标准、协议格式与长期架构红线 | `draft → rfc → adr` |
| **工程研发模式**（`docs/engineering/`） | [手册模式 `runbook/`](./engineering/runbook/) | 部署发布、告警排查与故障止血恢复 SOP | `draft → active → deprecated` |
| **实施计划模式**（`docs/plan/`） | [计划看板 `./plan/README.md`](./plan/README.md) | 分阶段改造路线、兼容迁移与切流回滚（完结归入 `archive/`） | `draft → ready → in-progress → done` |
| **项目基建模式**（`docs/` 根级） | [`scope-manage.md`](./scope-manage.md) · [`MAINTENANCE.md`](./engineering/MAINTENANCE.md) | 业务域词表总账与工程文档维护器公约 | 持续维护 |

## 工程文档台账（按模式分表）

### 调研模式（`research/`）

| 编号 | 文档 | Scope | 调研日期 |
| --- | --- | --- | --- |

### 设计模式（`design/`）

| 编号 | 文档 | Scope | 阶段状态 |
| --- | --- | --- | --- |
| `0001` | [lan-hub 局域网本地中控面板架构设计](./engineering/design/0001-core-lan-hub-architecture.md) | `core` | `draft` |

### 规范模式（`spec/`）

| 编号 | 文档 | Scope | 阶段状态 |
| --- | --- | --- | --- |

### 手册模式（`runbook/`）

| 编号 | 文档 | Scope | 状态 |
| --- | --- | --- | --- |
