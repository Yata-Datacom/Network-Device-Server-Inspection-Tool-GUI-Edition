# Agent 接入交接书（CLI / MCP / LLM 端点）

> 适用版本：v6.6.0（`netinspectd` Linux 服务化形态 + 正式 Web 控制台）
> 事实来源：`docs/INTERFACE_CONTRACT.md`（契约）、`docs/HANDOFF_FRONTEND_BACKEND.md`（前后端交接）与代码。
> 本文与契约冲突时**以契约为准**。
> 执行方：本地 LLM / 下一位开发者。本文按「可直接执行」写：每阶段有明确落点、硬要求、测试点与验收命令。

---

## 0. 交接范围一览

| 阶段 | 产物 | 工作量 | 改 HTTP 契约？ | 可独立交付 |
|---|---|---|---|---|
| 阶段一 | CLI 自描述（`--schema` / `capabilities`）+ 根目录 `AGENTS.md` | 0.5–1 天 | 否 | 是 |
| 阶段二 | MCP server（stdio，工具压到 4–5 个） | 1–2 天 | 否 | 是 |
| 阶段三 | LLM 对话端点（tool-calling 回路 + 控制台对话抽屉） | 3–5 天 | **是**（走 §11） | 依赖阶段二 |

三阶段共享同一组 runner 与同一套安全策略，**不要另起一套工具实现**。

---

## 1. 执行方式约定

- 开工前必读：`docs/INTERFACE_CONTRACT.md` §1–§11、`docs/HANDOFF_FRONTEND_BACKEND.md` §1（分层职责）、本文 §2 与 §3。
- 每阶段必须做到：① 改动面干净（不夹带其它阶段的内容）；② 在 `tests/test_service.py` 补用例；③ 跑通 §8 验收命令；④ 在 `CHANGELOG.md` 的 `[Unreleased]` 追加条目；⑤ 在本文对应小节回填「实际实现」与「偏差说明」。
- 与契约冲突时：**停手，按 §11 提变更**，不要顺手改契约。
- 不要改动 `v5/`、`net_inspect_gui*.py`、`net_inspect_v6.py`（桌面版行为基准）。

---

## 2. 铁律（继承 + 本次新增）

继承仓库既有三条铁律：

1. 契约 §1–§11 不得擅自改动；要改先在 `docs/INTERFACE_CONTRACT.md` 的 §11 变更约定下提，再改代码。
2. 口令/令牌永不出现在响应、日志、事件、URL 中（契约 §8）。任何新接口都要过脱敏。
3. 服务层只做编排；业务规则（SSH 怪癖、判据、解析、报表）全部复用 `v5/` 与 `net_inspect_gui_v5`，**不许在服务层复制业务逻辑**。

本次新增（agent 场景专用）：

4. **agent 通路与人类通路共用同一组 runner**（`netinspect_service/tasks.py` 里已注册的 10 个 runner）。禁止在 MCP/LLM 层重写巡检、判据、解析、报表逻辑。
5. **agent 不能拿到明文口令**。工具面只暴露连接档案的主机/端口/用户名/设备类型；口令由服务端建连时从保险箱取（`netinspect_secrets.unprotect`），**不得作为工具入参或返回值**。
6. **破坏性工具默认要确认**。`traffic_send`、`backup` 这类会动网络或写文件的工具走「提议 → 确认 → 执行」两段式；agent 侧无法确认时**拒绝执行**并返回明确原因，不要自行代答。
7. **服务端必须设硬上限**（当前没有，见 §7）。UI 弹警示能约束人，约束不了 agent。

---

## 3. 现状勘察（代码锚点）

| 关注点 | 位置 | 备注 |
|---|---|---|
| HTTP 端点面 | `netinspect_service/api.py` | 全部 `/api/*` 强制 token；中间件只守 `/api/*`，静态资源放行 |
| 任务管理 | `netinspect_service/tasks.py` | `TaskManager`（start/get/list/cancel）+ 10 个 runner；`build_manager(engine)` 是装配入口 |
| 无头引擎 | `netinspect_service/engine.py` | 懒加载 v5，是**唯一**的业务接缝 |
| CLI | `netinspect_service/cli.py` | 已具备 `--json` / `--local` / `--follow` / `--password-env` |
| 凭据保险箱 | `netinspect_secrets.py` | Windows 走 DPAPI，非 Windows 走 Fernet 密钥文件 |
| 契约 | `docs/INTERFACE_CONTRACT.md` | §4 能力清单、§7 词表、§8 安全、§9 UX、§11 变更约定 |
| 前后端交接 | `docs/HANDOFF_FRONTEND_BACKEND.md` | 后端分层、验收口径、前端现状与缺口 |
| 桌面基准 | `net_inspect_v6.py` + `v5/` | 行为基准，改它要同步 CHANGELOG |

现有 CLI 子命令（阶段一要在此基础上扩）：`status` / `gateways` / `templates` / `reports` / `tasks` / `task` / `export` / `profiles` / `presets` / `cancel` / `traffic-send` / `traffic-recv` / `probe` / `security` / `ring` / `known-hosts` / `run`。

---

## 4. 阶段一：CLI 自描述（先做这个）

### 4.1 目标

让任何 agent 在**不读源码**的前提下知道：我能调什么、参数长什么样、返回长什么样、失败了怎么读。

### 4.2 落点

- `netinspect_service/cli.py`：
  - `build_parser()` 里新增全局开关 `--schema`（打印参数模型后退出码 0）；
  - 新增子命令 `capabilities`（打印能力清单 JSON）。
- 仓库根目录新增 `AGENTS.md`：面向 agent 的使用说明——怎么发现命令、怎么传口令（`--password-env`）、哪些命令有破坏性、长任务怎么办、常见退出码与错误。

### 4.3 输出形状（草案，**只定义形状，不要把这份草案抄进代码**）

```json
{
  "version": "6.6.0",
  "modes": ["daemon", "local"],
  "commands": [
    {
      "name": "run",
      "kinds": ["connectivity", "inspect_single", "inspect_batch", "backup", "baseline"],
      "args": [
        {"name": "--devices", "type": "string", "desc": "清单文件路径或 JSON 设备列表（single 除外）"},
        {"name": "--concurrency", "type": "integer", "range": [1, 10], "default": 3}
      ],
      "result": {"type": "object", "fields": ["state", "result", "error", "progress"]},
      "danger": "按 kind 而定：backup 可写，其余只读",
      "notes": "默认同步等结果；长任务可用 --follow，或走 daemon 模式用 task/cancel 轮询"
    }
  ],
  "exit_codes": {"0": "成功", "1": "任务失败", "2": "参数错误", "3": "无法连接守护进程或鉴权失败", "4": "已取消"}
}
```

### 4.4 硬要求

- `--schema` 的内容必须**由解析器本身生成**（遍历 `build_parser()` 的 subparsers 与每个 action），不要另写一份常量表，否则两处必然漂移。
- 退出码语义全局统一并写进 `--schema`：`0` 成功、`2` 参数错误、`1` 任务/业务失败、`3` 无法连接守护进程或鉴权失败、`4` 已取消。**注意现状**：`2` 已在用（参数错误、未知子命令），而**连接失败与鉴权失败目前也落在 `1`**；把这两类拆成 `3`、把「已取消」拆成 `4` 属于**行为变更**，改前先在 CHANGELOG 标注，并同步 `docs/HANDOFF_FRONTEND_BACKEND.md` §1.5 的验收口径。
- `--local` 与 daemon 两种模式都要在 `--schema` 里标明——agent 常常拿不到 daemon。
- `--schema` 的输出必须是**纯 JSON**（不含表格/装饰），方便 agent 直接 parse。
- 每个 kind 的 `danger` 标签要显式给出（只读 / 可写 / 破坏性），阶段二的 MCP 工具表直接复用这份标签。

### 4.5 测试点

- `--schema` 输出是合法 JSON，且覆盖全部 10 个 kind；
- `capabilities` 在 daemon 不可达时仍能输出（`--local` 模式）；
- 参数错误返回退出码 2；取消返回退出码 4。

---

## 5. 阶段二：MCP server

### 5.1 落点与依赖

- 新增 `netinspect_service/mcp/` 包（或 `netinspect_mcp.py` 单文件），入口命令 `netinspect-mcp`（登记到 `pyproject.toml` 的 `[project.scripts]`）。
- **打包注意**：`pyproject.toml` 的 `[tool.setuptools]` 写死了 `packages = ["netinspect_service"]`——若采用**子包**方案，必须同步加上 `netinspect_service.mcp`，否则 `pip install` 装出来的包会**静默丢掉这个子目录**（本地 `pip install -e .` 容易蒙混过关，用 `pip wheel` 或非 editable 安装验一次）。若用单文件 `netinspect_mcp.py`，则需把它加进 `py-modules`。
- **MCP 是客户端侧组件**：`netinspectd` 不 import 它，不给它加依赖。依赖放独立 extra（如 `agent`），daemon 的 `service` extra 保持不变，避免破坏「daemon 零额外运行时依赖」的约束。
- 依赖选型：优先用官方 Python SDK（包名以官方文档为准，本项目未联网核实；社区常用 `pip install mcp`）。若环境装不上包，可退到手写 stdio JSON-RPC——协议只用到 `initialize` / `tools/list` / `tools/call` / notifications，**行数只是量级估算（数百行），不是实测值**。

### 5.2 接法（推荐②，可同时支持①）

- **② 进程内**：`build_manager(HeadlessEngine())` → `manager.start(kind, params)` → 等待 → 返回 `task.result`。免 token、免端口，单机 agent 最省事。
- **① daemon 客户端**：HTTP 调 `127.0.0.1:8377`，token 从 `NETINSPECT_TOKEN` 环境变量或权限 0600 的 token 文件读取。优势是共用 daemon 的任务表、SSE 与 cancel；跨机器时只能走①。
- 建议用环境变量 `NETINSPECT_MCP_MODE=local|daemon|auto`（auto = daemon 可达则用 daemon，否则本地）。

### 5.3 工具清单（**压到 4–5 个**）

不要把 10 个 runner 拆成 10 个工具：模型会在同族工具间乱选，工具列表也会撑爆上下文。

| 工具 | 意图 | 入参 | 返回 | 标签 |
|---|---|---|---|---|
| `inspect_devices` | 巡检 / 连通性 / 基线 / 备份 / 安全核查 | `kind`（枚举）、`devices`（路径或数组）、`commands?`、`concurrency?`、`items?`、`smoke?`、`save?` | 结构化结果摘要 | 由 `kind` 决定：`connectivity`/`inspect_*`/`baseline`/`security_check` 只读，`backup` 可写 |
| `probe_network` | 主动探测 | `type`（icmp/dns/dhcp/arp/vlan）+ 对应参数 | 结论 + 证据摘要 | 只读（会发包；权限不足时返回明确提示） |
| `run_traffic_test` | 流量收发 | `protocol`、`target`、`port`、`duration`、`rate?` | 速率/包数统计 | **破坏性**：需确认 + 服务端硬上限 |
| `list_resources` | 列清单 / 报告 / 任务 / 档案 / 预设 | `kind`（枚举） | 列表 | 只读 |
| `read_result` | 取任务明细或报告 | `task_id` 或 `report_name` | 明细 / 报告内容 | 只读 |

另加 `cancel_task(task_id)`（只读但有副作用：停掉长任务）。

### 5.4 硬要求

- 每个工具都要有**输入 JSON Schema**：参数类型、枚举、范围、默认值、中文描述。描述要写清「这个参数会做什么」，模型靠它选参数。
- 长任务在工具调用内同步等待并设超时（建议 `connectivity`/`inspect_*`/`baseline` 15 分钟、`ring_online` 60 分钟、`traffic` = duration + 30s）。超时**不要硬失败**，要返回「任务仍在跑，task_id=xxx，用 cancel_task 停」。
- 单次工具返回体量 ≤ 8 KB。超长内容（巡检原始输出、报告全文）只返回摘要，另用 `read_result` 取。
- 错误消息用中文 + **稳定错误码**（如 `DEVICE_UNREACHABLE`、`RATE_LIMITED`、`PERMISSION_DENIED`、`NEEDS_CONFIRMATION`），不要把 Python traceback 透给模型。
- 工具返回里**不得出现明文口令**；档案只回显 `******`（服务端现有行为）。
- 破坏性工具在未确认时必须拒绝并返回 `NEEDS_CONFIRMATION`，不要自动放行。

### 5.5 配置示例

```json
{
  "mcpServers": {
    "netinspect": {
      "command": "netinspect-mcp",
      "env": {"NETINSPECT_MCP_MODE": "auto"}
    }
  }
}
```

> token 不要硬编码进 agent 配置文件（那是明文落盘）。优先由 daemon 侧持有 token，MCP 走 daemon 模式时从环境变量读。

### 5.6 测试点

- 进程内模式能起一个 `connectivity` 任务并返回结果；
- `probe` / `inspect` 的参数校验错误返回中文错误码，不抛裸异常；
- `run_traffic_test` 在未确认时拒绝执行；
- 工具清单 JSON 里不出现任何明文口令字段；
- 工具数量 ≤ 6（有测试断言上限，防止后来者把 10 个 runner 拆成 10 个工具）。

---

## 6. 阶段三：LLM 对话端点（可选，必须先过契约变更）

### 6.1 前置条件

- 阶段一、二已完成；LLM 端点**建在 MCP/CLI 的工具面之上**（LLM 调同一批工具），不重写工具逻辑。
- 先按 §11 提契约变更：`docs/INTERFACE_CONTRACT.md` 的 §4 能力清单加一条、§8 补 LLM 相关红线、§11 记录本次变更；同步 `CHANGELOG.md`。

### 6.2 数据出境策略（**这一节必须由人拍板，不要自行决定**）

- 默认**只发结构化结论与告警摘要**（设备、结论词、告警级别、证据要点），不发原始命令输出全文、不发配置片段。
- 原始输出要显式开关（默认关闭）。
- 明确选定模型与部署方式（内网自托管 / 公网 API），写进文档与契约。

### 6.3 密钥

- LLM API key 用 `netinspect_secrets.py` 同款模式存（Windows DPAPI / 非 Windows Fernet）。
- **不进仓库、不进 `netinspect_service/static/`、不进日志、不进命令行明文参数。**

### 6.4 两段式确认

破坏性工具（流量压测、备份写入）必须：LLM 先产出「提议」，用户在对话里确认，再执行；确认窗口内 daemon 侧可 `cancel`。

### 6.5 前端落点

- 建议做成**总览页里的对话抽屉**，不新增第 11 个工作区（契约 §9.1 固定 10 个工作区）。
- 产物仍是 `netinspect_service/static/` 下的静态文件，daemon 不加运行时依赖。
- 流式渲染复用现有 SSE 基础设施。

---

## 7. 必须新增的服务端硬约束（三条路线都受益）

| 约束 | 现状 | 建议 |
|---|---|---|
| 任务并发上限 | `TaskManager` 无上限，agent 并发调用会互相打架（`ring_online` 是分钟级长任务） | 加全局并发闸（建议 3），超限排队或明确拒绝 |
| 流量 rate/duration 上限 | `rate=0` 允许不限速，只有前端弹警示 | agent 通路服务端强制上限，**具体数值由人拍板**（本文不预设；`duration` 上限沿用现有 60s，`rate` 上限待定），超限拒绝 |
| 破坏性操作确认语义 | 无 | 任务启动参数加 `confirmed` 之类的策略位，未确认的破坏性 kind 直接拒绝 |

> 这三条改的是 `tasks.py` / `engine.py` 的**参数校验**，属于服务层，不动 `v5/` 业务逻辑；但改动了对外行为，需在 CHANGELOG 说明并补测试。

---

## 8. 验收门禁（每阶段都要跑）

```bash
# Windows 需 PYTHONUTF8=1，否则 known_hosts 用例会因 GBK 解码假失败
PYTHONUTF8=1 pytest -q                 # 当前基线：404 passed / 1 skipped
ruff check .                           # 必须 All checks passed
```

外加扫描检查：

- 令牌泄漏：`grep -rnE "X-Studio-Token|sessionStorage|Authorization: Bearer" netinspect_service/` 应无命中（`localStorage` 只允许存非敏感 UI 偏好）。
- CLI / MCP 输出与工具 schema 里不得出现明文口令字段。
- 阶段三新增 HTTP 端点时，`docs/INTERFACE_CONTRACT.md` §4 必须有对应条目。
- 新增依赖要进独立 extra，不得进 daemon 的 `service` extra。

---

## 9. 不要做的事

- 不要在 agent 层复制巡检 / 判据 / 解析 / 报表逻辑（`v5/` 已有）。
- 不要给 LLM / MCP 一条绕过 `tasks.py` 的直连引擎特权通路。
- 不要把 daemon token、LLM key、设备口令写进 `static/`、仓库、命令行明文参数或日志。
- 不要擅自改契约 §1–§11。
- 不要在没有确认语义的情况下把破坏性工具暴露给 agent。
- 不要为了让 agent 好用而放宽 `rate`、并发或时长上限。
- 不要新增第 11 个工作区（契约 §9.1 固定 10 个）。

---

## 附录 A：10 个任务类型的参数与结果（实证，来自 `netinspect_service/tasks.py`）

| kind | 关键 params | 结果关键字段 |
|---|---|---|
| `connectivity` | `devices:{path}` 或数组；`smoke:bool` | `rows[{host,type,ping,tcp,ssh,ms,result,detail}]`，result ∈ 通过 / SSH 失败 / 端口不通 / 不可达 |
| `inspect_single` / `inspect_batch` | `devices`；`commands:{title:cmd}`；`concurrency:1..10`（默认 3）；`command_timeout:30` | `results[{host,devtype,status:OK/WARNING/FAILED/UNREACHABLE,cmds_output[{title,output}],alerts[],error}]` |
| `backup` | `devices`；`output_dir` | `saved` / `skipped` / `dir`；设备事件 payload `{path,bytes}` |
| `baseline` | `devices`；`save:bool` | `rows[{host,type,status:一致/已变更/新基线/失败/跳过,added,deleted,baseline,detail}]` |
| `traffic_send` | `protocol:udp\|icmp\|tcp\|tcp-syn`；`target`；`port`（非 icmp 必填）；`rate:0..1e9`（0=不限速）；`duration:1..60`；`concurrency:1..16`；`packet_size:1..65507` | `stats{sent_packets,sent_bytes,avg_pps,avg_bps}`、`unlimited_rate`、`note` |
| `traffic_recv` | `port:1..65535`；`duration:1..60` | `stats{recv_packets,recv_bytes,avg_pps,avg_bps}`、`port`、`duration` |
| `security_check` | `devices`；`items:[key]`（缺省全部 5 项）；`port:22` | `rows[{host,devtype,status,items[{key,label,status:ok/warn/fail/na,detail[],advice}],summary}]`、`summary{ok,warn,fail,na}` |
| `probe` | `type:icmp\|dns\|dhcp\|arp\|vlan`；icmp/vlan：`target,count,timeout`；dns：`dns_server,domain,expected_ip,timeout`；dhcp：`timeout`；arp：`ip,repeat,timeout` | `{type,status:ok/warn/fail/na,summary,data,evidence,duration_ms}` |
| `ring_online` | `devices`；`interval_seconds` 或 `interval_minutes`；`device_class:core/aggregation/access`；`commands`；`rules`/`criteria` | `summary{total,high,medium,low,devices_with_alerts,interval_text,faults_total,faults_high}`、`alerts[]`、`faults[]`、`warnings[]`、`devices[]` |

安全核查 5 项 key（v5 `SECURITY_ORDER`）：`dhcp_snooping` / `dai` / `dns` / `vlan_isolate` / `port_security`。

环路判据 id（v5 `ring_rules.RULE_CATALOG`）：`D1`–`D13`；默认启用「除 D8/D9」。

## 附录 B：事件词表（契约 §5.2 / §7）

- 服务端事件：`{kind: task|device|log|done, state, device, detail, payload, ts}`。
- 设备级 `state ∈ ok|warning|failed|unreachable`；任务级 `state ∈ pending|running|ok|failed|cancelled`。
- SSE `GET /api/tasks/{id}/events` 在任务结束后服务端主动断流（属正常）；收尾以 `GET /api/tasks/{id}` 的 `state` 为准。
- 任务 `params` 与事件在出库前经 `tasks._redact` 脱敏。

## 附录 C：接手时先做的三件事

1. 跑一遍 §8 的验收命令，确认基线是干净的（404 passed / 1 skipped、ruff 通过）。
2. 读 `netinspect_service/tasks.py` 的 10 个 runner 与 `cli.py` 的 `build_parser()`，把实际字段与本文附录 A 对齐，有出入就改本文（本文是导航，代码是事实）。
3. 从阶段一开始做，做完在本文 §4 回填「实际实现」与「偏差说明」，再进阶段二。
