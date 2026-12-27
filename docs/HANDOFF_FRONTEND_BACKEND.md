# 前后端交接书 / Frontend & Backend Handoff

> 适用版本：v6.5.0（`netinspectd` Linux 服务化形态）
> 事实来源：`docs/INTERFACE_CONTRACT.md`（契约）与代码。本文与契约冲突时**以契约为准**；本文只是「现状 + 怎么接着干」的导航。
> 三条铁律：
> 1. **契约 §1–§11 不得擅自改动**；要改先在 `docs/INTERFACE_CONTRACT.md` 的 §11 变更约定下提，再改代码。
> 2. **口令/令牌永不出现在响应、日志、事件、URL 中**（契约 §8）。任何新接口都要过脱敏。
> 3. 本仓库的**行为基准是桌面 GUI `net_inspect_v6.py`（Tkinter V6）**：服务层只做编排，业务规则（SSH 怪癖、判据、解析、报表）全部复用 `v5/` 与 `net_inspect_gui_v5`，不许在服务层复制业务逻辑。

---

## 0. 交接范围一览

| 侧 | 位置 | 现状 | 下一位接手人要做的 |
|---|---|---|---|
| 后端 | `netinspect_service/`（`api.py` / `tasks.py` / `engine.py` / `cli.py`） | P0 骨架 + P1「token 鉴权」「报告导出 API」已落地；5 种能力（`connectivity` `inspect_single` `inspect_batch` `backup` `baseline`） | 按契约 §4 补齐剩余 P1 能力（**流量测试收发**是最近一项）、systemd 真机验证、known_hosts、任务视图细节 |
| 前端 | `netinspect_service/static/index.html` | **占位控制台**（单文件原生 JS，无构建链），只演示登录/健康/连通性任务/导出 | 按 `docs/INTERFACE_CONTRACT.md` + §9 设计令牌与 10 个工作区，做**正式 Web 控制台**，复用同一组 `/api/*` |
| 桌面 | `net_inspect_v6.py` + `v5/` | 功能完整、Windows 打包（`*.spec`） | 不动；只当行为参照，改它必须同步 CHANGELOG |

---

## 1. 后端交接

### 1.1 启动与依赖

```bash
# 安装（含服务与开发依赖）
pip install -e '.[dev,service]'          # fastapi / uvicorn / httpx / openpyxl / ruff / pytest

# 启动守护进程
python -m netinspect_service.api --host 127.0.0.1 --port 8377
# 生产：--host <监听地址> --token-file /run/netinspect/token（权限 0600）
# 令牌优先级：环境变量 NETINSPECT_TOKEN > --token > 回环地址自动生成（仅 stdout 输出一次）
# 非回环地址必须显式提供令牌，否则退出码 2

# CLI（同一套引擎，两种模式）
netinspect-cli status
netinspect-cli --local run connectivity --devices devices.txt    # 不连 daemon，无需 token
netinspect-cli export --task t0001-ab12cd --format html
```

- 依赖清单见 `pyproject.toml`；`service` extra 缺失时 FastAPI 相关用例会**跳过**（Windows 端 345 过 / 16 跳），WSL 装齐后 361/361。
- systemd 单元是示例模板：`packaging/netinspectd.service`，**尚未真机验证**。

### 1.2 分层职责

| 模块 | 职责 | 禁止 |
|---|---|---|
| `api.py` | FastAPI 应用工厂 `create_app()`、鉴权中间件、路由、`main()` 启动 | 写业务逻辑；改契约 |
| `tasks.py` | `TaskManager`（任务注册/状态机/事件队列/取消）、各能力 runner（**纯编排**）、本地操作 `op_*`、`_redact` 脱敏 | 复制 SSH/解析/判据代码（应在引擎里） |
| `engine.py` | `HeadlessEngine` 适配器：把 GUI 的 class 方法绑定成无头可调用；`report_dir()/profiles_file()` 等路径接口 | 实例化任何 Tkinter 对象 |
| `cli.py` | `netinspect-cli`：HTTP 客户端 + `--local` 进程内模式 | 接受命令行明文口令（只认 `--password-env`） |
| `v5/`、`net_inspect_gui_v5.py`、`ring_*.py` | 业务实现 | 服务层改动波及它们 |

### 1.3 API 清单（全部 `/api/*` 强制鉴权）

鉴权方式（任一满足）：
- `Authorization: Bearer <token>`
- `X-API-Token: <token>`
- Cookie `netinspect_token`：值为 `HMAC-SHA256(key=token, msg="netinspectd-session-v1")` 的十六进制摘要（**不是主令牌**），`HttpOnly; SameSite=Strict; Path=/`，由 `POST /auth/session` 或 `GET /?token=<令牌>`（校验后 303 清 URL）下发。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/auth/session` | `{token}` → 200 + Set-Cookie；错误 401 `unauthorized` |
| POST | `/auth/logout` | 删除 cookie |
| GET | `/api/health` | `{ok, version, uptime, task_kinds[], task_count}` |
| GET | `/api/system/gateways` | `{gateways:[{display, ip}]}` |
| GET | `/api/templates?vendor=` | 内置巡检方案（可按厂商过滤） |
| GET / POST / DELETE | `/api/profiles`、`/api/profiles/{name}` | 连接档案；保存时口令落盘加密（`netinspect_secrets.py`，Windows DPAPI / Linux Fernet），对外视图恒为 `******` |
| GET / POST / DELETE | `/api/presets`、`/api/presets/{name}` | 命令预设 |
| GET | `/api/reports` | 报告列表 `{name, size, mtime_str, …}` |
| POST | `/api/reports/export` | **同步**导出：`{task_id, format}` → `{name, size}`；`format ∈ html/csv/xlsx`（`connectivity` 只支持 `csv`） |
| GET | `/api/reports/{name}` | 下载（`Content-Disposition: attachment`，按扩展名给 Content-Type）；名校验 `^[A-Za-z0-9._-]+$`，拒绝 `../`、分母线、空名 |
| POST | `/api/tasks` | `{kind, params}` → `{task_id, state}`；未知 kind / 非法参数 400 |
| GET | `/api/tasks` | 任务列表 |
| GET | `/api/tasks/{task_id}` | `TaskState.public()`：`id, kind, state, params(脱敏), created_at, started_at, ended_at, progress{done,total,current}, error, result, events(最近 50 条)` |
| GET | `/api/tasks/{task_id}/events` | **SSE**（`text/event-stream`，每 0.3s 推增量，任务结束后断开）；事件格式 `data: {kind, task_id, state, device, detail, payload?, ts}` |
| POST | `/api/tasks/{task_id}/cancel` | 置 `stop_event`，设备边界停下（不强杀 SSH） |
| GET | `/` | 占位控制台；`/?token=…` 换 cookie 后 303 |

导出错误码（`{error, detail}`，HTTP 码见代码）：`invalid_format` / `unsupported_format` / `task_not_found`(404) / `report_not_found`(404) / `invalid_report_name`(400) / `unauthorized`(401) / `task_not_ready`(409) / `task_result_unavailable`(409) / `missing_dependency`(openpyxl 缺失) / `export_failed`。

事件词表（契约 §5.2 / §7）：`kind ∈ task|device|log|done`；设备级 `state ∈ ok|warning|failed`（由中文结果词 `通过/端口不通/SSH 失败/不可达…` 映射）；任务状态机 `pending → running → ok|failed|cancelled`。任务级 `ok` 只表示「runner 跑完」，个别设备失败是正常业务结果。

### 1.4 加一项新能力（P1 剩余：流量测试）

改动落点固定为 4 处：

1. `tasks.py`：写 `make_<kind>_runner(engine)`，**只编排**：取参 → 校验 → 调 `engine.*` → 发事件（契约 §5.2 词表）→ 返回结构化结果；参数校验失败抛 `ValueError`（API 自动 400）。在 `build_manager()` 里 `mgr.register("<kind>", ...)`。
2. `engine.py`：需要的新引擎接缝（如 `TrafficGenerator` / `Stats` / `TCPServer`，都是 v5 现有件）包成 `HeadlessEngine` 方法，禁止在 tasks 里直接 import v5 类做逻辑。
3. `api.py`：仅当需要**新的 HTTP 端点**或新请求模型时才动；能力本身走 `POST /api/tasks`，不需要新路由。导出支持新 kind 就在报告导出层加格式分支 + 测试。
4. `tests/test_service.py`（或新文件）：假引擎替身 + 事件断言 + 脱敏断言 + 错误码断言。契约锚点：`docs/INTERFACE_CONTRACT.md` §4 能力清单、§3.7–3.8（RingSample/RingAlert）、§3.10–3.11。

编码硬约束：
- `api.py` **禁止** `from __future__ import annotations`（FastAPI 运行时注解解析会踩坑）。
- ruff 门禁含 `B904`：`except` 里 `raise ...` 必须 `from exc` 或 `from None`。
- 所有对外 dict 过 `_redact`（键名 `password/pwd/secret/token` 恒 `******`）。
- 日志走 uvicorn 配置里的 `_TokenRedactingFilter`，任何新日志别打印 URL 原串。
- 文件读写用显式 `encoding="utf-8"`，CSV 导出带 BOM（`utf-8-sig`）给 Excel 用。

### 1.5 验收口径（提交前必跑）

```bash
ruff check .
pytest -q                                   # Windows：345 过 / 16 跳；WSL 装齐 service extra：361/361
# 真进程 e2e（WSL + xvfb）：起 daemon → /api/health → 任务 → SSE → 导出 → 下载
```

判定标准：**跑真东西再下结论**；`pytest` 数字、e2e 项数、ruff 结果写进 `docs/LINUX_SERVICE.md` §7 的验证状态表（并同步 CHANGELOG）。

---

## 2. 前端交接

### 2.1 现状：占位控制台做了什么

文件：`netinspect_service/static/index.html`（单文件、内联 CSS/JS、零依赖、无构建链）。它只覆盖 P0 演示：

- **鉴权**：所有请求走 `api(path, opts)`（`fetch` + `credentials: "same-origin"`）；401 → 弹出令牌卡片 → `POST /auth/session` 换 cookie，令牌输入框立刻清空、**不写 localStorage/sessionStorage**；登出 `POST /auth/logout`。
- **状态**：`GET /api/health`（15s 轮询，徽章：在线/版本/能力/任务数）、`GET /api/system/gateways`、`GET /api/reports`。
- **任务**：唯一入口是 `connectivity`，表单字段 `devfile`(设备清单路径) + `smoke`(SSH 冒烟)；**轮询** `GET /api/tasks/{id}` 每 700ms 取 `events.slice(loggedCount)` 做增量渲染（SSE 端点存在但占位页未接），`kind === "device"` 事件用 `payload` 渲一行表格；取消按钮调 `/cancel`。
- **表格列**：IP/主机、类型、Ping、TCP 22、SSH、耗时、结果、证据/错误；配色 `.ok` 绿 / `.warn` 琥珀 / `.bad` 红（结果词 `通过`→ok，`不可达`→bad，其余 warn）。
- **导出**：任务 `state === "ok"` 后出现 HTML/CSV/XLSX 按钮 → `POST /api/reports/export` → 拿到 `name` 后拼 `/api/reports/<name>` 下载链接；失败只显示 `detail`。
- **设计令牌**（CSS 变量，正式版沿用）：`--navy #0b1f3a`、`--accent #2563eb`、`--bg #f1f5f9`、`--fg #0f172a`、`--muted #64748b`、`--line #dbe3ef`、`--green #16a34a`、`--amber #d97706`、`--red #dc2626`。

### 2.2 正式 Web 控制台要做什么

- 按契约 **§9.1 十个工作区**做页面/路由映射，按 §9.2 令牌与 §9.3「既定 UX 决策（勿推翻）」实现；状态文案、严重度配色照 **§7 词表**，错误提示照 **§7.5**（连不上设备必须翻译成中文指导，不许直接把异常文本糊上去）。
- 能力入口覆盖契约 §4 全表（含未实现的也要有禁用态/说明，别静默消失）。
- 交互优先接 **SSE** `GET /api/tasks/{id}/events`（`EventSource`，同源自动带 cookie；断线重连需容忍，因为结束会主动断流），轮询作为降级。
- 导出保持**同步 POST** 拿 `name`，再用 `/api/reports/{name}` 下载；文件名必须来自服务端返回，前端不要自己拼时间戳。
- 任何密码/令牌：**不进 URL、不进 console、不进 localStorage**；表单密码只 POST 到 `/api/profiles`，回显只显示 `******`。
- 大列表（设备、报告、事件流）要有上限/虚拟化，事件流本身服务端只保留最近 1000 条，`GET /api/tasks/{id}` 只回最近 50 条。
- 构建链可选：如果要加打包工具，**产物必须仍是 `netinspect_service/static/` 下的静态文件**，且 daemon 零额外运行时依赖（不要引 Node 运行时进服务端）。

### 2.3 前端已知缺口（按优先级）

| 优先级 | 缺口 | 说明 |
|---|---|---|
| P1 | 只接了 `connectivity` 一种能力 | `inspect_single/inspect_batch/backup/baseline` 已有 API 无 UI |
| P1 | 未接 SSE | 现用 700ms 轮询，事件多时浪费；SSE 端已具备 |
| P1 | 流量测试 UI 未有 | 等后端 traffic runner 落地后照 §4/§3.7 接 |
| P1 | profiles / presets 无 UI | API 齐了（含保存/删除） |
| P2 | 报告页无预览/筛选 | 只有下载链接 |
| P2 | 任务历史无跨重启视图 | 任务态只在内存，重启即清空（设计如此，别假设持久化） |
| P2 | 无 CSRF token | 目前靠 `SameSite=Strict` cookie；若要开放跨站嵌入必须补 |
| P2 | 移动端/窄屏未适配 | 占位页固定 1100px 栅格 |

### 2.4 前端开发与自测

```bash
# 起服务（回环自动生成 token，见 stdout）
python -m netinspect_service.api --port 8377 --token-file /tmp/netinspect.token
# 浏览器：http://127.0.0.1:8377/?token=<令牌>   （自动换 cookie 并清 URL）
# 或直接打开 http://127.0.0.1:8377/ 在页面输入令牌

# 回归门禁
pytest -q tests/test_service.py
ruff check .
```

自测清单（最小验收）：
1. 无 cookie 访问 `/api/health` → 401，页面出现令牌卡片而不是空白报错。
2. 登录后刷新页面 → 仍在线（cookie 生效），页面源码/存储里搜不到令牌。
3. 起 `connectivity` 任务（设备清单用 `devices.txt` 示例）→ 事件逐条出现、表格行递增、可取消。
4. 任务 ok 后导出三种格式：`connectivity` 只允许 CSV，点 HTML/XLSX 应得到明确错误提示而不是崩掉 UI。
5. 最近报告列表点下载能落文件；`../` 之类文件名被服务端 400 拒绝，前端不自行拼路径。

---

## 3. 前后端联调锚点（改任一侧必须先看）

| 主题 | 锚点 |
|---|---|
| 契约全文 | `docs/INTERFACE_CONTRACT.md`（§4 能力表、§5 任务生命周期、§7 状态词表、§8 安全红线、§9 前端设计、§11 变更约定） |
| 报告导出错误码与格式限制 | `netinspect_service/api.py` `reports_export` + `tasks.py` `op_export_report` |
| 事件结构 | `netinspect_service/tasks.py` `TaskEvent.to_dict()` |
| 脱敏键 | `tasks.py` `_REDACT_KEYS = {password, pwd, secret, token}` |
| 令牌与 cookie | `api.py` `create_app` 鉴权中间件、`_TokenRedactingFilter` |
| 引擎接缝 | `netinspect_service/engine.py` `HeadlessEngine` |
| 部署与验证记录 | `docs/LINUX_SERVICE.md`（§6 客户端用法、§7 验证状态） |
| 变更史 | `CHANGELOG.md` |

**联调约定**：契约先行；后端只增字段不删字段；前端只认契约字段与错误码，不猜测内部结构；任一侧发现契约与代码不一致，**回来修文档/代码并在 CHANGELOG 记录**，不要各写一份。
