# 前后端交接书 / Frontend & Backend Handoff

> 适用版本：v6.6.0（`netinspectd` Linux 服务化形态 + 正式 Web 控制台）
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
| 前端 | `netinspect_service/static/`（index.html + styles.css + js/） | **正式 Web 控制台已落地**（零构建链、零外部依赖、离线可用）：契约 §9.1 的 10 个工作区全部接上 `/api/*`，SSE 优先 | 补齐后端只读缺口：备份文件列表/下载、环路判据列表、环路报告导出（当前均为禁用态说明） |
| 桌面 | `net_inspect_v6.py` + `v5/` | 功能完整、Windows 打包（`*.spec`） | 不动；只当行为参照，改它必须同步 CHANGELOG |
| Agent 接入 | `docs/HANDOFF_AGENT_INTEGRATION.md` | 仅规格书，**尚未实现** | 按该文档三阶段推进：CLI 自描述 → MCP → LLM 端点 |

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

### 2.1 现状：正式 Web 控制台（已落地）

文件布局：`static/index.html`（外壳）+ `static/styles.css` + `static/js/{core,app,ui,icons,space}.js` + `static/js/views/*.js`（10 个工作区各一个）+ `static/assets/`（背景图）。原生 ES Module，**零构建链、零 CDN/外部字体依赖**，离线可用；`api.py` 只多了一个 `StaticFiles` 挂载 `/static`，**daemon 零额外运行时依赖**。

- **鉴权**：所有请求走 `core.js` 的 `api`（`fetch` + `credentials: "same-origin"`）；401 → 弹出令牌卡片 → `POST /auth/session` 换 HttpOnly cookie，令牌输入框立刻清空、**不写 localStorage/sessionStorage**；登出 `POST /auth/logout`。令牌只出现在这一次请求体里。
- **状态**：`GET /api/health` + `GET /api/{profiles,presets,reports,tasks}` 一次聚合成 `store`；`GET /api/system/gateways`、`GET /api/templates` 按需取。
- **任务**：统一入口 `JobRun` → `POST /api/tasks` 拿 `task_id`；事件流**优先 SSE** `EventSource(/api/tasks/{id}/events)`，另起 900ms 轮询兜底（任务结束服务端主动断流属正常）。`core.js` 把服务端 `{kind: task|device|log|done}` 归一成界面词表，视图层不直接读服务端事件结构。
- **十个工作区**：总览 / 单机巡检 / 批量巡检 / 配置备份 / 测试中心 / 流量测试 / 安全核查 / 主动探测 / 环路告警 / 连接档案，与契约 §9.1 一一对应。
- **设备清单**：一律只提交**路径**（`devices: {path}`），由服务端解析 txt/xlsx；设备条目与口令都不进浏览器（契约 §3.1 / §8）。
- **导出**：`POST /api/reports/export` 拿服务端返回的 `name`，再走 `GET /api/reports/{name}` 下载；前端不拼时间戳、不拼路径。`connectivity` 只允许 CSV（点 HTML/XLSX 得到服务端中文错误提示，不崩 UI）。
- **视觉**：深色玻璃「瓷砖房间里的白色教堂」风格（背景图在 `static/assets/`）。契约 §9.2 的浅色令牌是**建议**不是硬约束；§9.3 的既定 UX 决策（环路默认故障视图优先、告警可下钻、逐行实时状态、宁可疑勿武断）已遵守。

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
| P1 | 备份文件无列表/下载接口 | 备份只落在服务端目录，控制台逐条显示路径；要列表/下载需新增只读端点（当前是禁用态说明） |
| P1 | 环路判据列表接口缺失 | 控制台已用固定的 D1~D13 清单（v5 `RULE_CATALOG`）兜底并可勾选；服务端按引擎能力过滤未知 id，但引擎降级（如 V4 规则表缺 D8/D9）时前端清单不会自动变 |
| P1 | 环路结果不支持导出 | `op_export_report` 只支持 `inspect_*`（html/csv/xlsx）与 `connectivity`（csv） |
| P1 | 离线两期报告分析无服务端运行器 | 只有 `ring_online`；桌面版的 `analyze_reports` 未上服务端（工作区内已按禁用态说明） |
| P2 | 报告页无预览/筛选 | 只有下载链接（HTML/CSV 可在弹层看文本） |
| P2 | 任务历史无跨重启视图 | 任务态只在内存，重启即清空（设计如此，别假设持久化） |
| P2 | 无 CSRF token | 目前靠 `SameSite=Strict` cookie；若要开放跨站嵌入必须补 |
| P2 | 移动端/窄屏未适配 | 布局按桌面 1440 设计，窄屏只做了精简降级 |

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

> `api.py` 已把 `static/` 挂到 `/static`（鉴权中间件只守 `/api/*`，静态资源与页面外壳放行）；
> `index.html` 里的资源路径是绝对路径 `/static/...`，改动时不要退回相对路径。

自测清单（最小验收）：
1. 无 cookie 访问 `/api/health` → 401，页面出现令牌卡片而不是空白报错。
2. 登录后刷新页面 → 仍在线（cookie 生效），页面源码/存储里搜不到令牌。
3. 起 `connectivity` 任务（设备清单用 `devices.txt` 示例）→ 事件逐条出现、表格行递增、可取消。
4. 任务 ok 后导出三种格式：`connectivity` 只允许 CSV，点 HTML/XLSX 应得到明确错误提示而不是崩掉 UI。
5. 最近报告列表点下载能落文件；`../` 之类文件名被服务端 400 拒绝，前端不自行拼路径。
6. 十个工作区逐个点一遍：页面不出现「页面加载失败」，浏览器 console 无报错；总览的任务能力表应列出 `/api/health` 的 `task_kinds` 全量。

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
