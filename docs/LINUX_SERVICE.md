# Linux 服务化架构 / netinspectd

**版本基线**：v6.5.0（2026-12-27）
**读者**：Linux 部署者、CLI/Web 客户端使用者、前端设计者
**上游文档**：数据模型、状态词表、错误约定、安全红线的**单一事实来源**是
[INTERFACE_CONTRACT.md](INTERFACE_CONTRACT.md)；本文只讲**部署形态、传输层与进程模型**，不重复数据契约。

---

## 1. 架构决策（Decision Record）

| 平台 | 形态 | 理由 |
|---|---|---|
| **Linux** | **常驻服务（daemon）+ 三种客户端**：CLI、Web 控制台、GUI（现有 Tkinter V6，独立运行） | 服务器场景需要无头常驻、cron 定时巡检、远程浏览器访问、多客户端共享任务视图 |
| **Windows** | **保持单 exe**（V6 Tkinter 内嵌引擎），不加载服务包 | 单机交互场景，单 exe 最简；服务化收益低、打包复杂度上升 |

```
                 ┌─────────────────────────────────────────────┐
                 │  Linux 主机                                  │
                 │                                             │
  浏览器 ──HTTP──▶│  netinspectd（守护进程，默认 127.0.0.1:8377）│
                 │   ├─ FastAPI：/api/*（任务 + SSE 进度流）     │──▶ 被巡检设备
  CLI ───HTTP───▶│   ├─ 任务管理器（线程池，启动/取消/事件）      │    （SSH，只读）
   │             │   ├─ 无头引擎适配器 → v5 引擎（100% 复用）    │
   │  --local    │   └─ 占位 Web 控制台（static/index.html）    │
   └────────────▶│                                             │
                 │  GUI：python net_inspect_v6.py（独立运行，    │
                 │       与 daemon 互不依赖；注意勿同时对同一台    │
                 │       设备跑 GUI 批量与 daemon 任务）          │
                 └─────────────────────────────────────────────┘
```

**关键设计**：

1. **零业务逻辑复制**——服务层只做编排。SSH 壳执行、关分页、提示符识别提前
   收工、通道 `finally` 必关、老设备算法降级、异常检测、基线比对，全部经
   `netinspect_service/engine.py` 的薄适配复用 v5 引擎原函数（经源码核实：
   `_ssh_connect`/`_parse_device_excel` 不用 self；`_run_commands_via_shell`
   只依赖 `self.stop_event`，适配对象即提供该属性）。
2. **CLI 双模式**——默认连 daemon；`--local` 进程内直接执行（无 daemon 也能
   用于 cron/首次上手）。两模式走同一套 runner 代码。
3. **任务模型统一**——daemon 与 GUI 共用同一状态机与事件词表（契约 §5）：
   任务级 `pending→running→ok|failed|cancelled`，设备级终态在事件与结果里。
4. **安全默认值**——只绑 127.0.0.1；**全部 `/api/*` 强制 token 鉴权**（含 SSE 与
   `/api/health`，回环地址也启用、没有关闭开关）；监听非回环地址且未提供 token 时
   拒绝启动；token 优先级 `NETINSPECT_TOKEN` > `--token` > 自动生成（stdout 仅打印
   一次，可选 `--token-file` 写 0600 文件）；口令只经 POST body、落盘即 vault token、
   GET 一律 `******`、任务 params/事件自动脱敏；CLI 口令只认 `--password-env`。

## 2. 组件清单

| 组件 | 位置 | 说明 |
|---|---|---|
| 守护进程 | `netinspect_service/api.py`（入口 `netinspectd`） | FastAPI + uvicorn；`--host/--port/--reload/--token/--token-file`；token 鉴权中间件 + 访问日志脱敏 |
| 任务管理 | `netinspect_service/tasks.py` | TaskManager/TaskState/TaskEvent + P0/P1 runner（连通性/巡检/备份/基线/流量/安全/主动探测/环路在线两轮采样）+ 本地操作 |
| 引擎适配 | `netinspect_service/engine.py` | HeadlessEngine：v5 引擎懒加载 + 解绑调用 |
| CLI | `netinspect_service/cli.py`（入口 `netinspect-cli`） | 标准库 urllib；`--url/--token/--local/--json/--follow`；token 只走 `Authorization` 头 |
| 占位 Web 控制台 | `netinspect_service/static/index.html` | 仅验证 API 连通与任务流；token 换 HttpOnly cookie（不写浏览器存储）；**正式界面按契约另行设计** |
| systemd 单元 | `packaging/netinspectd.service` | 示例：专用用户、Restart=on-failure、localhost |
| 测试 | `tests/test_service.py` | 管理器/运行器/红线/CLI/API 冒烟（无 fastapi 自动跳过） |

## 3. 能力分期

| 期 | 能力 | 状态 |
|---|---|---|
| **P0（已落地）** | 连通性测试、单机巡检、批量巡检、配置备份、配置基线；本地操作：网关/模板/档案 CRUD/预设 CRUD/报告列表/健康检查 | ✅ |
| **P1（已落地·第一项）** | **token 鉴权**：全部 `/api/*`（含 SSE）强制校验；`NETINSPECT_TOKEN` > `--token` > 自动生成；`--host 0.0.0.0` 无 token 拒绝启动；CLI/Web 控制台配套 | ✅ |
| **P1（已落地·第二项）** | **报告导出 API**：`POST /api/reports/export`（巡检 html/csv/xlsx、连通性 csv，经 `engine.py` 适配层复用引擎 `generate_*_report`，零业务逻辑复制）+ `GET /api/reports/{name}` 白名单校验/附件下载；CLI `export`、占位 Web 控制台导出按钮与下载链接 | ✅ |
| **P1（已落地·第三项）** | **流量测试（发送/接收）**：新增任务类型 `traffic_send` / `traffic_recv`（不新增 HTTP 路由，复用 `POST /api/tasks`，token 鉴权与 SSE 进度自动覆盖），经 `engine.base` 复用 v5 `TrafficGenerator`/`Stats`/`TCPServer`，零复制发包/收包实现。**发送侧统计口径：只统计发包**（v5 发生器只发不收），`recv_packets`/`loss_packets` 恒为 `null`（不编数字），收包/丢包看接收侧任务或对端；`rate=0` 不限速时结果带 `unlimited_rate: true`（契约 §8.5 要求警示）。接收侧 `connections` 固定 0（TCPServer 未暴露累计连接数，note 如实说明）。端口被占用、raw socket 无权限（Linux 上 icmp/tcp-syn 需 root 或 `CAP_NET_RAW`）→ 任务 `failed` + 中文提示，daemon 不崩；参数校验统一 `ValueError` → `failed`。CLI `traffic-send`/`traffic-recv`、占位 Web 控制台「流量测试」卡片（rate=0 警示、继续用 cookie 会话） | ✅ |
| **P1（已落地·第四项）** | **安全核查**：新增任务类型 `security_check`（不新增 HTTP 路由，复用 `POST /api/tasks`，kind=`security_check`；token 鉴权、SSE 进度流与取消端点自动覆盖）。DeviceEntry[] → 逐台逐项**只读**核查（DHCP snooping / DAI / DNS / 端口隔离 / 端口安全）+ 修复建议：下发命令只来自 v5 `SECURITY_CHECKS`（全部 display/show 查询，**只读不推配置**），判定经 `engine.py` 懒加载透传 v5 `judge_security_item`——判定逻辑/命令表零复制；支持 `items` 子集（未知项 → 中文参数错误）与 `port`（默认 22）；命令表外的设备类型（如 linux）整台跳过不建连接；单台连接失败不中断其他设备；取消在设备边界与核查项之间检查、已完成结果保留；设备级状态由最差项决定（fail→异常 / warn→警告 / 其余→通过）。CLI `security` 子命令（每台每项 ✅/⚠️/❌/➖ + 建议）。占位 Web 控制台卡片因改动量超本轮约定暂缺 | ✅ |
| **P1（已落地·第五项）** | **主动探测**：新增任务类型 `probe`（不新增 HTTP 路由，复用 `POST /api/tasks`，kind=`probe`；token 鉴权、SSE 进度流与取消端点自动覆盖）。单次探测（一次任务一次探测，不循环设备）：`icmp` / `dns` / `dhcp` / `arp` / `vlan`（大小写不敏感），探测逻辑 100% 透传 v5 `icmp_ping`/`dns_probe`/`dhcp_probe`/`arp_probe`/`vlan_probe`（经 `engine.py` 懒加载），服务层零复制。统一输出形状 `{"type", "status"(ok/warn/fail/na), "summary"(一句中文结论), "data", "evidence", "duration_ms"}`（见 §4.4）。权限/平台：dhcp/dns 等探测在 Linux 非 root（raw socket/广播发送被拒，`PermissionError`）→ 任务 `failed` + 中文提示「需要 root 或 CAP_NET_RAW / Windows 以管理员身份运行」，daemon 不崩不挂起。取消（✂）：阻塞探测调用前检查 `stop_event`、调用返回后再检查——取消后 `cancelled`、阶段事件保留；`dhcp_probe` 单次最长 30s 无法中途打断（仅调用前检查）。CLI `probe` 子命令（结论 + 结构化数据 + evidence）。占位 Web 控制台探测卡片本轮跳过（改动量约定），后续补 | ✅ |
| **P1（已落地·第六项）** | **环路告警·在线两轮采样**：新增任务类型 `ring_online`（不新增 HTTP 路由，复用 `POST /api/tasks`，kind=`ring_online`；token 鉴权、SSE 进度流与取消端点自动覆盖）。同一批设备跑两轮相同命令集（缺省取 v5 `ring_panel.RING_COMMANDS`，默认间隔 30 分钟），解析/判定 100% 经 `engine.py` 懒加载透传 v5 `ring_parsers.parse_device_sample` / `ring_analyze.analyze_samples`（规则/解析零复制；`ring_panel` 顶层 import tkinter，无头环境导入失败时回退用 ast 从源码读 `RING_COMMANDS` 字面量）。**采样间隔按实际耗时记录并展示**（契约 §4：result 带 `interval_seconds`/`interval_text`，不写死 30 分钟）。采样串行（不实现 workers）；命令集为空的设备类型（如 linux）跳过并记 warning；单台异常只记设备级错误不中断任务；`commands`（列表/字典，缺省按设备类型）、`interval_seconds`（0..86400，默认 1800，0=立即第二轮；`interval_minutes` 别名）、`rules`/`criteria` 判据勾选（缺省 `ring_default_enabled()`，未知 id 忽略并计入 warnings，全部无效 → ValueError）、`device_class`（core/aggregation/access）；等待阶段 ≤1s 分片 sleep、片间检查取消并 emit 剩余秒数进度；取消 → `cancelled` + 结果带部分信息。result 不含 samples1/samples2 全量（体积控制）。CLI `ring` 子命令（`--ring-devfile` 必需 / `--interval-seconds` / `--rules` / `--device-class`；SSH 固定 22）。占位 Web 控制台环路卡片本轮跳过（改动量约定），后续补 | ✅ |
| **P1（已落地·第七项）** | **known_hosts 管理 + SSH 严格主机密钥校验**（不新增 HTTP 路由；CLI 子命令为本地操作，不需要 daemon/token）。`engine.py` 新增 `known_hosts_path()`（环境变量 `NETINSPECT_KNOWN_HOSTS` 非空则用，否则 `~/.ssh/known_hosts`）/ `known_hosts_list()`（paramiko `HostKeys` 解析 → `{"host"（原样，含 hashed \|1\|...）, "keytype", "bits"（key.get_bits()）, "fingerprint"}`，指纹为 **MD5 格式**（`get_fingerprint()` 默认，冒号分隔 hex）；文件不存在 → `[]`；**整文件解析失败（损坏）→ ValueError 中文、CLI 退出码 1，不静默返回空列表**）/ `known_hosts_forget(host)`（按行改写：首字段逗号分割后精确匹配、忽略大小写；注释/空行/其它主机行保留；hashed `\|1\|` 条目无法按主机名匹配 → 原样保留并计入 `ignored_hashed`；原子写＝同目录 tmp + `os.replace`、权限尽量 0600；返回 `{"path","removed","ignored_hashed","existed"}`；host 空/仅空白/含空白 → ValueError「主机名不能为空」）。`ssh_connect` 新增 `strict_hostkey` 参数并**默认开启**：连接前确保 known_hosts 存在（目录 0700、文件 0600 空文件）→ `load_host_keys(path)` 后按现有逻辑连接（v5 AutoAddPolicy 配合已 load 的 host_keys：陌生主机接受并自动学习，连接成功后 `save_host_keys(path)` **把新密钥落盘**；已记录主机密钥变化 → paramiko `BadHostKeyException` 转译为中文 ValueError，含 `netinspect-cli known-hosts forget <host>` 处置指引）；其它异常行为与现状一致。**关闭方式**：环境变量 `NETINSPECT_HOSTKEY_STRICT` 显式设为 `0`/`false`/`no`/`off`（忽略大小写）或显式传 `strict_hostkey=False`；现有各 runner 不改签名即自动享受严格模式。CLI `known-hosts` 子命令：默认表格列出（主机/类型/位数/指纹；空文件提示「known_hosts 为空」并显示路径）、`--forget <host>`（打印删除条数，`ignored_hashed>0` 时附提示）、`--json`、`--path`；出错中文 + 退出码 1 | ✅ |
| P1（其余规划） | 占位 Web 控制台主动探测/环路卡片（安全核查卡片已落地） | 📋 |
| P2（规划） | 环路离线分析 API 化、GUI 连接 daemon（共享任务视图）、定时任务（cron 表达式内置；探测的「定时」同属 P2） | 📋 |

任务类型名（`POST /api/tasks` 的 `kind`）：`connectivity` / `inspect_single` /
`inspect_batch` / `backup` / `baseline` / `traffic_send` / `traffic_recv` / `security_check` / `probe` / `ring_online`。
参数与结果结构见契约 §3/§4、本文 §4.2 与 `tests/test_service.py` 的用例（活文档）。

## 4. API 速查

完整端点表见 `api.py` 模块 docstring 与运行时 `/docs`（FastAPI 自动文档）。
概览：

**鉴权**：所有 `/api/*`（含 `/api/health` 与 SSE `/api/tasks/{id}/events`）必须携带
token；未带或错误一律返回 `401` + JSON
`{"error": "unauthorized", "detail": "缺少或无效的访问令牌"}`（比较使用
`hmac.compare_digest` 常量时间）。客户端传递方式：

- CLI / curl：`Authorization: Bearer <token>`（也支持 `X-API-Token: <token>`）；
- 浏览器：`POST /auth/session`（JSON `{"token": "..."}`）或 `GET /?token=<token>`
  换取 HttpOnly 会话 cookie（`netinspect_token`，SameSite=Strict；cookie 内是派生
  会话标识而非主 token），之后 fetch/EventSource 自动带 cookie。

```
POST /auth/session                  浏览器用 token 换 HttpOnly cookie（JSON body）
POST /auth/logout                   清除会话 cookie
GET  /api/health                    健康检查（版本/能力/任务数）
GET  /api/system/gateways           网关探测
GET  /api/templates[?vendor=]       内置方案库
GET|POST /api/profiles  DELETE /api/profiles/{name}
GET|POST /api/presets   DELETE /api/presets/{name}
GET  /api/reports                   最近报告
POST /api/reports/export            导出报告 {task_id, format} → {name,format,size,task_id,download}
GET  /api/reports/{name}            下载报告（白名单 + Content-Disposition: attachment）
POST /api/tasks                     启动任务 {kind, params}
GET  /api/tasks                     任务列表
GET  /api/tasks/{id}                详情（params 脱敏 + 结果 + 最近事件）
GET  /api/tasks/{id}/events         SSE 进度流（从头回放 + 实时）
POST /api/tasks/{id}/cancel         取消
GET  /                              占位 Web 控制台（`/?token=<token>` 换 cookie 并 303 清理 URL）
```

SSE 事件词表与契约 §5.2 一致：`{"kind": "task|device|log|done", "state": …,
"device": …, "detail": …, "payload": …, "ts": …}`，`data: <json>` 行格式。

### 4.1 报告导出 / 下载

**`POST /api/reports/export`**（token 鉴权；请求体 JSON）：

```json
{"task_id": "t0001-ab12cd", "format": "html"}
```

- 成功返回 `200`：
  `{"name": "report_YYYYmmdd_HHMMSS.html", "format": "html", "size": 1961,
  "task_id": "t0001-ab12cd", "download": "/api/reports/report_YYYYmmdd_HHMMSS.html"}`；
  文件落在 `engine.report_dir`（`reports/`，契约 §6）。
- `inspect_single` / `inspect_batch` 支持 `html` / `csv` / `xlsx`：经
  `engine.py` 适配层复用引擎 `generate_html_report` / `generate_csv_report` /
  `generate_excel_report`（零业务逻辑复制；CSV 带 BOM 与固定表头，HTML 自包含且
  输出已转义 `& < >`，xlsx 含 Summary/Details 两表且告警行浅橙高亮）。
- `connectivity` 仅支持 `csv`（契约 §3 #6）：`utf-8-sig` + 表头
  `host,type,ping,tcp22,ssh,elapsed,result,detail`（与 GUI
  `export_connectivity` 一致）。
- 命名与重名规则：巡检 `report_YYYYmmdd_HHMMSS.{html,csv,xlsx}`、连通性
  `connectivity_YYYYmmdd_HHMMSS.csv`；同一秒内重名时**追加 `_1`、`_2`…**（例如
  `report_20261227_120000_1.html`），绝不覆盖已有文件。
- 错误统一为 JSON `{"error": "...", "detail": "..."}`：

| 场景 | 状态码 | error |
|---|---|---|
| 任务不存在 | `404` | `task_not_found` |
| 任务未完成 / 失败 / 已取消 | `409` | `task_not_ready` |
| `format` 非 `html/csv/xlsx` | `400` | `invalid_format` |
| 任务类型不支持导出 | `400` | `unsupported_task_kind` |
| `connectivity` 非 csv | `400` | `unsupported_format` |
| `openpyxl` 缺失导致 xlsx 失败 | `500` | `missing_dependency`（明确提示安装，非裸 traceback，不残留半成品） |

**`GET /api/reports/{name}`**（token 鉴权）：

- `name` 白名单 `[A-Za-z0-9._-]+`；含 `/`、`\`、`..` 或空名 → `400`
  `invalid_report_name`；文件不存在 → `404` `report_not_found`。
- 成功 `200` 返回文件内容，`Content-Disposition: attachment; filename="<name>"`
  且 Content-Type 按扩展名（`.html` / `.csv` / `.xlsx`）。
- 示例：

```bash
curl -H "Authorization: Bearer $NETINSPECT_TOKEN" -H "Content-Type: application/json" \
  -d '{"task_id":"t0001-ab12cd","format":"html"}' \
  http://127.0.0.1:8377/api/reports/export
curl -OJ -H "Authorization: Bearer $NETINSPECT_TOKEN" \
  http://127.0.0.1:8377/api/reports/report_20261227_120000.html
```

`GET /api/reports` 保持原有字段（`name/bytes/mtime/mtime_str`）向后兼容，并补充
`size`（与导出响应一致）。

### 4.2 流量测试任务（P1 第三项；契约 §4 #8/#9）

不新增路由——`traffic_send` / `traffic_recv` 只是 `POST /api/tasks` 的两个新
`kind`（token 鉴权、SSE 进度流、取消端点自动覆盖；未知 `kind` 仍 400）。
发包/收包实现 100% 复用 v5 `TrafficGenerator`/`Stats`/`TCPServer`（经
`engine.base`），服务层只做编排。

**`traffic_send`（发送压测）** `params`：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `protocol` | str | 是 | `udp` / `icmp` / `tcp` / `tcp-syn`（大小写不敏感，也接受 `tcp_syn` / `TCP SYN`，归一映射到 v5 的 `UDP/ICMP/TCP/TCP SYN`）；其它值 → 参数错误 |
| `target` | str | 是 | IP 或主机名；主机名经 `socket.gethostbyname` 解析，解析失败 → 参数错误（不抛 traceback） |
| `port` | int/str | udp/tcp/tcp-syn 必填 | `80` / `"80,443"` / `"100-200"` 等写法交 v5 `parse_ports` 解析；`icmp` 忽略 |
| `rate` | int | 否（默认 100） | 每线程每秒发包数；`0` = 不限速（结果带 `unlimited_rate: true`；契约 §8.5 警示） |
| `duration` | int | 是 | 秒，`1..60`（超出/非法 → 参数错误，不静默截断） |
| `concurrency` | int | 否（默认 1） | `1..16` |
| `packet_size` | int | 否（默认 64） | `1..65507` |

结果（`task.result`）示例：

```json
{
  "protocol": "tcp-syn", "target": "192.0.2.1", "port": "80,443",
  "rate": 100, "duration": 10.02, "concurrency": 1, "packet_size": 64,
  "stats": {"sent_packets": 1003, "sent_bytes": 64192,
            "recv_packets": null, "loss_packets": null,
            "avg_pps": 100.1, "avg_bps": 6406.4},
  "unlimited_rate": false,
  "note": "发送侧只统计发包（TrafficGenerator 只发不收）；recv_packets/loss_packets 为 null，收包/丢包请看接收侧任务（traffic_recv）或对端统计"
}
```

**统计口径（发送侧）**：只发不收——`recv_packets`/`loss_packets` 恒为 `null`
（没有的数据不编数字），收包/丢包看接收侧任务或对端；`duration` 是实际运行
秒数（float，2 位）；`protocol` 为归一后的小写规范值（如 `tcp-syn`），
`target` 为实际发往的 IP，`port` 原样回显（icmp 为 `null`）。

**`traffic_recv`（接收监听）** `params`：`port`（必填，`1..65535`）、
`duration`（必填，`1..60`）。在 `0.0.0.0:port` 监听，结果：

```json
{
  "port": 8080, "duration": 30.01, "connections": 0,
  "note": "TCPServer 未暴露累计连接数字段（client_threads 仅反映当前存活连接线程），connections 固定为 0；收包统计按应用层净荷字节计",
  "stats": {"recv_packets": 1520, "recv_bytes": 978432,
            "avg_pps": 50.6, "avg_bps": 32584.3}
}
```

错误语义：端口被占用（v5 `TCPServer.start()` 对 bind 失败只记日志不抛异常，
服务层检测后转译为）→ 任务 `failed` + 中文提示（含端口/占用），不裸 traceback；
`icmp`/`tcp-syn` 在 Linux 上 raw socket 无权限（`PermissionError`，非 root）→
任务 `failed` + 中文提示（需要 root 或 `CAP_NET_RAW`），daemon 不崩、其它任务
不受影响。两个 kind 均支持取消（`stop_event` 小步轮询 → v5 `stop()`，`finally`
无条件调用，取消/异常/权限错误都不留发包/监听线程）；参数校验错误统一
`ValueError` → 现有 `TaskManager` 的 `failed` 语义（中文错误信息）。

### 4.3 安全核查任务（P1 第四项；契约 §4 #10）

不新增路由——`security_check` 只是 `POST /api/tasks` 的一个新 `kind`
（token 鉴权、SSE 进度流、取消端点自动覆盖；未知 `kind` 仍 400）。
契约 §9.1 的 `/security` 是前端路由建议，本服务不为其新增 HTTP 端点。
**只读红线**：下发命令只能来自 v5 `SECURITY_CHECKS` 表（全部 display/show
查询，单台 5 项约 11 条、每条超时 25s），严禁任何配置命令/写操作；判定
交 v5 `judge_security_item`（经 `engine.py` 懒加载透传），服务层零复制
判定逻辑/命令表，**不推配置**、只给修复建议。

**`security_check`（安全核查）** `params`：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `devices` | list/dict | 是 | DeviceEntry 列表或 `{path: 清单文件}`（同其它任务，口令自动脱敏） |
| `items` | list | 否 | 核查项子集：`dhcp_snooping` / `dai` / `dns` / `vlan_isolate` / `port_security`；缺省全部 5 项；未知项 → 参数错误（中文，任务 `failed`） |
| `port` | int | 否 | SSH 端口，默认 22（`1..65535`，非法 → 参数错误） |

结果（`task.result`）示例：

```json
{
  "rows": [{
    "host": "192.0.2.1", "devtype": "huawei", "status": "异常",
    "items": [{"key": "dhcp_snooping", "label": "DHCP Snooping（防私接路由器抢答）",
                "status": "fail", "detail": ["…证据摘要行…"], "advice": "…修复建议…"}],
    "summary": {"ok": 4, "warn": 0, "fail": 1, "na": 0}
  }],
  "summary": {"ok": 4, "warn": 0, "fail": 1, "na": 0}
}
```

- 设备级 `status` 由该台最差项决定：有 `fail` → **异常**；有 `warn` → **警告**；
  其余 → **通过**（全 na 时「无法判断」的事实由 `summary.na` 体现）。
- 归一后不在 v5 命令表的设备类型（如 `linux`）→ 整台 **跳过**（不建连接，
  各项记 `na` + 中文说明「此设备类型暂不支持」）。
- 单台 SSH 连接失败 → 该行 **失败** + `error`（`friendly_error` 翻译），
  **不中断其他设备**；个别设备失败属正常业务结果（任务级仍 `ok`）。
- 项级 `status` ∈ `ok`/`warn`/`fail`/`na`（v5 判定，如空输出 → `na`）；
  `detail` 为证据摘要行（`_head_lines` 压缩），`advice` 为修复建议文案。
- 取消（✂）：`stop_event` 在每台设备循环头与每个核查项之间检查，取消后
  任务 `cancelled`、**已完成的结果行保留**（不强杀 SSH，与 GUI 行为一致）。
- 参数校验错误统一 `ValueError` → 任务 `failed` + 中文错误信息（不裸 traceback）。

### 4.4 主动探测任务（P1 第五项；契约 §4 #11）

不新增路由——`probe` 只是 `POST /api/tasks` 的一个新 `kind`（token 鉴权、
SSE 进度流、取消端点自动覆盖；未知 `kind` 仍 400）。契约 §9.1 的 `/probes`
是前端路由建议，本服务不为其新增 HTTP 端点。探测实现 100% 透传 v5
`icmp_ping` / `dns_probe` / `dhcp_probe` / `arp_probe` / `vlan_probe`
（经 `engine.py` 懒加载），服务层只做参数校验、状态归一与事件编排，零复制。
一次任务 = 一次单次探测（不循环设备）。

**`probe`（主动探测）** `params`：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `type` | str | 是 | `icmp` / `dns` / `dhcp` / `arp` / `vlan`（大小写不敏感）；其它值 → 参数错误 |
| `target` | str | icmp/vlan 必填 | IP 或域名（icmp 交系统 ping，支持域名） |
| `count` | int | 否 | icmp/vlan 发包个数，`1..20`，默认 4 |
| `timeout` | float | 否 | 见下；越界/非法 → 参数错误，不静默截断 |
| `dns_server` | str | dns 必填 | DNS 服务器 IPv4（非法 → 参数错误） |
| `domain` | str | 否 | dns 查询域名，默认 `www.baidu.com` |
| `expected_ip` | str | 否 | dns 预期解析 IP（用于发现重定向/劫持） |
| `ip` | str | arp 必填 | arp 目标 IP |
| `repeat` | int | 否 | arp 采样轮数，`1..10`，默认 3 |

`timeout` 范围与默认值：icmp/vlan/arp `0.2..10` 秒（默认 2.0）；dns
`0.2..30` 秒（默认 5.0）；dhcp `1..30` 秒（默认 6.0）。

**统一输出形状**（`task.result`，所有 type 一致）：

```json
{"type": "dns", "status": "ok", "summary": "一句中文结论",
 "data": {"…": "按类型的结构化字段"}, "evidence": ["文本行…"], "duration_ms": 123}
```

- `status` ∈ `ok` / `warn` / `fail` / `na`；`summary` 为一句中文结论；
  `evidence` 为证据文本行（时延/应答/MAC 等）；`duration_ms` 为实际耗时。
- `data` 按类型：
  - **icmp/vlan**：`{"target", "count", "timeout", "reachable", "rtts_ms", "avg_rtt_ms", "err"}`——
    `reachable→ok` 否则 `fail`；`rtts_ms` 为空列表时 `avg_rtt_ms` 为 `null`；
  - **dns**：`{"dns_server", "domain", "expected_ip", "timeout", "answers", "rtt_ms", "err"}`——
    `status` 直接用 v5 判定（ok/warn/fail/na；warn=解析 IP 与预期不符，疑似重定向）；
  - **dhcp**：`{"timeout", "servers"}`——按应答服务器个数判状态：0 个 → `fail`、
    1 个 → `ok`、>1 个 → `warn`（疑似私接路由器/非法 DHCP）；v5 返回的 `err`
    （如绑定 UDP 68 失败）非空 → `fail` + 中文说明进 `summary`/`evidence`；
  - **arp**：`{"ip", "repeat", "timeout", "macs", "err"}`——`status` 直接用 v5
    判定（ok=单一稳定 MAC / warn=多 MAC 或跨网段无法判断 / fail=不可达）。
- v5 探测函数抛出的任何异常都被捕获 → 任务 `failed` + 中文提示（不让任务线程崩）。

**权限/平台**：`dhcp_probe`（广播 + UDP 68）与 `dns_probe` 等探测在 Linux
非 root 时 raw socket/广播发送可能抛 `PermissionError` → 任务 `failed` +
中文提示「需要 root 或 CAP_NET_RAW 权限；Windows 需要以管理员身份运行」，
daemon 不崩、不挂起、其它任务不受影响；Windows 下同理给友好提示。
`icmp`/`vlan` 走系统 ping（v5 设计取舍，无需特权），`arp` 走系统命令 +
本机 ARP 表，均无权限要求。

**取消（✂）**：`icmp`/`vlan` 多包 ping、`arp` 多轮采样是阻塞调用
（`count*timeout` / `repeat*(timeout+0.25)` 秒级），runner 在调用前与调用
返回后各检查一次 `task.stop_event`——取消后任务 `cancelled`、已产生的阶段
事件（running 等）保留。`dhcp_probe` 单次最长 30s 无法中途打断，只能在
调用前检查（已注明）。

示例：

```bash
curl -H "Authorization: Bearer $NETINSPECT_TOKEN" -H "Content-Type: application/json" \
  -d '{"kind":"probe","params":{"type":"icmp","target":"192.0.2.1","count":4}}' \
  http://127.0.0.1:8377/api/tasks
```

## 5. 部署

### 5.1 手动运行（开发/试用）

```bash
# 前提：Python ≥ 3.10；Debian/Ubuntu 需 apt install python3-tk
#（引擎模块 import tkinter 需要；无头服务器不需要 X 显示）
python3 -m venv /opt/netinspect/venv
/opt/netinspect/venv/bin/pip install -e ".[service]"     # 在仓库根目录

# 方式 A（推荐）：环境变量提供 token（优先级最高，不进 shell history/ps）
export NETINSPECT_TOKEN='<强随机令牌>'
/opt/netinspect/venv/bin/netinspectd --port 8377

# 方式 B：命令行提供 token（会进 shell history/ps，仅开发调试）
/opt/netinspect/venv/bin/netinspectd --port 8377 --token '<令牌>'

# 方式 C：不提供 token（仅回环地址允许）→ 自动生成随机 token 并打印到 stdout 一次；
# 可加 --token-file 把 token 写入权限 0600 的文件
/opt/netinspect/venv/bin/netinspectd --port 8377 \
    --token-file /opt/netinspect/netinspectd.token
# → http://127.0.0.1:8377（Web 控制台） · /docs（API 文档）
```

token 来源优先级固定为：环境变量 `NETINSPECT_TOKEN` > `--token` > 自动生成。
自动生成的 token 只在 stdout 打印一次（不写入日志/错误信息）；回环地址也始终启用
鉴权。网络监听（`--host 0.0.0.0` 或任何非回环地址）必须显式提供 token，否则拒绝
启动并返回非零退出码。

### 5.2 systemd（生产）

```bash
sudo useradd -r -s /usr/sbin/nologin netinspect
sudo cp -r /path/to/network_A /opt/netinspect
sudo chown -R netinspect:netinspect /opt/netinspect
sudo -u netinspect /opt/netinspect/venv/bin/pip install -e "/opt/netinspect[service]"
sudo cp packaging/netinspectd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netinspectd
journalctl -u netinspectd -f
```

生产建议用权限 0600 的 `EnvironmentFile`（如
`/etc/netinspect/netinspectd.env`，内容为 `NETINSPECT_TOKEN=<令牌>`）注入 token，
并在 systemd 单元里加 `EnvironmentFile=/etc/netinspect/netinspectd.env`；若使用回环
地址自动生成，令牌只在首次启动时打印到 journal 一次。

### 5.3 数据目录

与引擎单一事实来源一致（契约 §6）：源码运行时数据文件落在仓库目录
（`v5/profiles.json`、`v5/presets.json`、`baselines/`、`backups/`、`reports/`），
该目录必须对运行用户可写。systemd 单元里的 `WorkingDirectory` 即仓库根。

### 5.4 网络暴露

**默认只监听 127.0.0.1，且鉴权始终启用**（不是“仅暴露到网络才鉴权”的开关）：

- 全部 `/api/*`（含 SSE 与 `/api/health`）强制 token 鉴权，未带/错误 → `401` JSON；
- token 来源优先级：`NETINSPECT_TOKEN` > `--token` > 自动生成（仅回环地址）；
  自动生成的 token 只在 stdout 打印一次，`--token-file` 写 0600 文件；
- `--host 0.0.0.0`（及任何非回环地址）且未提供 token → **拒绝启动（非零退出）**；
- CLI 用 `NETINSPECT_TOKEN` 或 `--token`，放在 `Authorization: Bearer` 头里；
  Web 控制台用 `/?token=<令牌>`（或登录框 POST `/auth/session`）换 HttpOnly cookie，
  EventSource 也依赖该 cookie；
- **token 不得进入任何日志、访问日志、错误信息或任务事件**：uvicorn 访问日志挂了
  脱敏过滤器，把 URL 查询串中的 `token=...` 替换为 `token=***`；启动/错误信息也不
  输出已提供的 token（仅自动生成时按设计在 stdout 打印一次）；
- 契约 §8 红线继续适用：连接口令只走请求体、不进 URL/日志；暴露到网络时仍建议
  配合防火墙/反向代理（HTTPS）等纵深防护。

## 6. 客户端使用

### 6.1 CLI

```bash
netinspect-cli status                       # 服务健康
NETINSPECT_TOKEN='<令牌>' netinspect-cli status
netinspect-cli --token '<令牌>' status      # 优先级：NETINSPECT_TOKEN > --token
netinspect-cli gateways                     # 本机网关
netinspect-cli templates --vendor huawei    # 内置方案
netinspect-cli run connectivity --devices devices.txt --follow
netinspect-cli run batch --devices devices.txt --concurrency 5 --follow
netinspect-cli run single --host 192.0.2.1 --devtype huawei --user admin \
    --password-env DEV_PASS --commands "display version,display cpu-usage"
netinspect-cli run backup --devices devices.txt
netinspect-cli run baseline --devices devices.txt --save
netinspect-cli tasks / task <id> / cancel <id>
netinspect-cli traffic-send --protocol tcp --target 192.0.2.1 --port 80,443 --duration 10
netinspect-cli traffic-recv --port 8080 --duration 30
netinspect-cli security --devices devices.txt                     # 安全核查（只读，缺省全 5 项）
netinspect-cli security --host 192.0.2.1 --user admin --password-env DEV_PASS \
    --items dhcp_snooping,dai                                      # 单机 + 核查项子集
netinspect-cli probe icmp --target 192.0.2.1                      # 主动探测（kind=probe）
netinspect-cli probe dns --dns-server 192.0.2.53 --domain www.baidu.com --expected-ip 93.184.216.34
netinspect-cli probe dhcp / probe arp --ip 192.0.2.1 / probe vlan --target 192.0.2.2
netinspect-cli known-hosts                                # known_hosts 列表（本地操作，不连 daemon、不需要 token）
netinspect-cli known-hosts --forget 192.0.2.1             # 删除指定主机记录（hashed 条目无法按主机名匹配）
NETINSPECT_KNOWN_HOSTS=/opt/netinspect/kh netinspect-cli known-hosts --json
NETINSPECT_HOSTKEY_STRICT=0 netinspect-cli --local run connectivity --devices devices.txt   # 关闭严格主机密钥校验
netinspect-cli export --task t0001-ab12cd --format html
netinspect-cli export --task t0001-ab12cd --format csv --out ./report.csv
netinspect-cli --json export --task t0001-ab12cd --format xlsx --out ./reports/
netinspect-cli --json run connectivity --devices devices.txt   # 脚本集成
netinspect-cli --local run connectivity --devices devices.txt  # 无 daemon
```

`export` 调用 `POST /api/reports/export`：`--task` 必填（须已成功完成），
`--format` 取 `html/csv/xlsx`（connectivity 仅 `csv`），`--out` 可选——给文件路径
会同时经 `GET /api/reports/{name}` 下载保存，给已存在目录则按服务端文件名落盘；
失败返回非零退出码（1 业务失败 / 2 参数错误），`--json` 输出 JSON（下载成功时多
一个 `saved` 字段，脚本集成用）。help 见 `netinspect-cli export --help`。

退出码：`0` 成功 / `1` 任务失败或取消 / `2` 参数错误。cron 示例（每天 06:30
批量巡检并落报告）：`30 6 * * * /opt/netinspect/venv/bin/netinspect-cli --local run batch --devices /opt/netinspect/devices.txt`。
HTTP 模式下 token 只放进 `Authorization: Bearer` 请求头，不会出现在命令行输出、
错误信息或进度事件中；`--local` 模式不连 daemon，不需要 token。

### 6.2 Web 控制台

浏览器打开 `http://<host>:8377/` 后在页面输入访问令牌登录；也可以直接打开
`http://<host>:8377/?token=<令牌>`——服务端校验后设置 HttpOnly 会话 cookie 并
303 重定向到 `/` 清理地址栏。令牌不写入
localStorage/sessionStorage，页面后续 fetch 与 EventSource 均通过 cookie 鉴权。
当前为**占位页面**（验证 API 连通、任务启动/
进度/取消/结果渲染的最小实现；任务成功后显示 HTML/CSV/XLSX 导出按钮，最近报告
列表提供下载链接，均复用 HttpOnly cookie 会话、不写浏览器存储）；正式界面由前端设计者按
[INTERFACE_CONTRACT.md](INTERFACE_CONTRACT.md) 设计，复用同一组 API。

### 6.3 GUI（Tkinter V6）

`python net_inspect_v6.py`，与 Windows 单 exe 行为一致（独立运行，不连 daemon）。
注意：GUI 与 daemon 同时运行时，**不要对同一批设备并发发起任务**（设备侧 VTY
会话有限；历史故障案例见 CHANGELOG 5.2.1）。

## 7. 验证状态

| 项 | 状态 |
|---|---|
| 全量 pytest（Windows，Python 3.14，service extra 缺失） | ✅ 361 项：345 通过 / 16 跳过 / 0 失败（2026-12-27，合并上游后重跑） |
| WSL Debian 13 / Python 3.13：全量 pytest（xvfb，装 `.[dev,service]`） | ✅ 361 项全通过、0 跳过、0 失败（2026-12-27，含报告导出 13 项、Linux 适配与环路回归新用例） |
| WSL 端到端 token 鉴权（`netinspectd` 真进程） | ✅ 逐项实测（2026-12-27）：无 token `/api/health` 401、错 token 401、正确 Bearer 200、`X-API-Token` 200、无 token `POST /api/tasks` 401；SSE 无 token 401 / 带 token 200；`GET /` 200；`/?token=` 303 + 下发 HttpOnly cookie 后 `/api/health` 200；访问日志与 token 查询串脱敏（`token=***`），日志中 grep token 明文 0 命中；`--host 0.0.0.0` 无 token 退出码 2；回环无 token 自动生成（43 字符）仅 stdout 一次且可用；`--token-file` 权限 600 内容一致 |
| WSL 端到端：daemon 启动 → health/网关 → CLI 启动连通性任务 → SSE 进度 → 结果落盘 → 占位页面可访问 → 档案明文不落盘 | ✅ 逐项实测（2026-12-27）：health `{ok:true,version:6.5.0,5 能力}`；网关 `172.25.x.1`（WSL NAT 网关）；`POST /api/profiles` → `{"saved":"E2E","kind":"file"}` 且 `v5/profiles.json` 中 grep 明文口令 0 命中、返回视图脱敏为 `******`；`POST /api/tasks connectivity` → 任务 ok、设备级 `端口不通`（read-only 事实）；SSE 回放 4 条事件；`GET /` 200（8548 B）；`netinspect-cli status/gateways/--local run` 均正常；未知 `kind` 返回 400 |
| 报告导出 API（P1 第二项，Windows 实测） | ✅ 全量 pytest 361 项（2026-12-27 合并上游后重跑）：`.venv-build` 无 fastapi 时 345 通过 / 16 跳过 / 0 失败；WSL xvfb + fastapi/httpx 下 361 项全通过 / 0 跳过。新增 13 个用例覆盖：三格式导出落盘（CSV BOM+固定表头、HTML 转义、xlsx Summary/Details 两表与告警浅橙高亮）、任务不存在 404 / 未完成/失败/取消 409 / 非法 format 400 / connectivity 非 csv 400、下载 200+`Content-Disposition`+按扩展名 Content-Type / `../` 与 `a/b` 与空名 400 / 不存在 404 / 无 token 401、同秒重名追加 `_1/_2` 不覆盖、openpyxl 缺失 JSON 明确报错无 traceback、CLI `export`（含 `--out` 下载与 `--json`）；ruff All checks passed |
| 流量测试 API（P1 第三项，Windows 实测） | ✅ 全量 pytest 372 项（2026-12-28，`.venv-build` Python 3.11）：355 通过 / 17 跳过 / 0 失败（17 跳过均为缺 fastapi 的 API 用例，含新增 1 个 traffic API 用例；WSL 装 `.[dev,service]` 后应全跑）。新增 11 个用例实测：TCP 回环 recv+send（接收侧 `recv_packets>0` 且 `recv_bytes>0`；发送侧 `sent_packets>0`、`recv_packets`/`loss_packets` 为 `null`）、UDP 回环发送 `sent_packets>0`、`rate=0` → `unlimited_rate: true`、取消 30s `traffic_recv`（`cancelled`、约 1s 内结束、端口随后可重新监听）、参数校验 13+5 项（缺 target / duration=0/61/非整数 / protocol=smtp / concurrency=0/17 / packet_size 越界 / 端口非法 / 缺端口 → 均 `failed` + 中文错误、无 traceback）、monkeypatch `TrafficGenerator.start` 抛 `PermissionError` → `failed` 且错误含 root/CAP_NET_RAW 提示、后续任务不受影响、TCPServer bind 失败（端口占用）→ `failed` + 「占用」提示、TCP 打无监听端口仍 `ok`（不编数字）；CLI `--local` 实测：udp 1s 发 299 包/19136 字节（平均 298 pps）、`TCP_SYN` 归一为 `tcp-syn` 发 99 包、非法协议退出码 1；ruff All checks passed |
| 安全核查（P1 第四项，Windows 实测） | ✅ 全量 pytest 381 项（2026-12-28，`.venv-build` Python 3.11）：364 通过 / 17 跳过 / 0 失败（17 跳过均为缺 fastapi 的 API 用例；WSL 装 `.[dev,service]` 后应全跑）。新增 9 个用例实测：正常路径（DHCP snooping 关闭→`fail`、开启且绑定表有条目→`ok`、空输出→`na`，设备级=最差项「异常/警告/通过」）、**只读白名单**（runner 收到的 cmds 全部来自 v5 `SECURITY_CHECKS` 对应厂商表且以 display/show 开头，2 台×5 项共 10 次 run_commands）、linux 类型整台跳过不建连接不下发命令、单台 SSH 失败不中断其他设备、中途取消 `cancelled` 且尽快结束/已完成部分保留、`items` 子集按 SECURITY_ORDER 排序、未知 items/非法 port → `failed` + 中文错误、CLI `security` 解析；ruff All checks passed |
| 主动探测（P1 第五项，Windows 实测） | ✅ 已验收（2026-12-28 正常终端复跑全量：Windows 396 项 379 通过 / 17 跳过 / 0 失败，WSL xvfb 396 项全通过；下列 ⚠️ 为派单沙箱当时的记录）。⚠️ 沙箱当时：全量 pytest 388 项：317 通过 / 17 跳过 / **0 失败** / 54 setup 错误——54 个错误全部为「当前 DSH 沙箱环境无法创建/枚举 `tmp_path` 临时目录（WinError 5 拒绝访问）」，属环境问题且含大量既有用例（最小 `tmp_path` 用例同样报错；权限修复脚本因审批通道不可用未能执行），正常终端/WSL 环境应全跑。probe 的 7 个新用例**不依赖 tmp_path**（探测用例全程不写文件，数据目录用固定相对路径），本环境实测 7/7 通过：5 种 type 正常路径（status/summary/data 形状、默认参数透传、大小写不敏感）、dhcp 服务器个数 0/1/>1→fail/ok/warn 与 err→fail、参数校验 21 项（未知 type/缺 target/count 越界/timeout 越界/非数字/repeat 越界/dns_server 非法 IPv4 → `failed` + 中文、无 traceback、不触发探测）、假引擎 `PermissionError` → `failed` + 「root/CAP_NET_RAW/管理员」提示且后续任务不受影响、阻塞探测中取消 → `cancelled` + 阶段事件保留 + 结果保留、启动前取消 → 不执行探测、CLI `probe` 解析；另用独立脚本（不经 pytest fixture）复跑全部场景通过；ruff All checks passed。残留：本会话沙箱创建的 `pytest-tmp-*` 临时目录因 ACL 无法删除（待人工清理） |
| 环路告警·在线两轮采样（P1 第六项，Windows 实测） | ✅ 全量 pytest 396 项（2026-12-28，`.venv-build` Python 3.11）：379 通过 / 17 跳过 / 0 失败；WSL xvfb：396 项全通过 / 0 跳过。新增 8 个用例覆盖：两轮采样经假引擎（`parse_device_sample`/`analyze_samples` 透传、`interval_seconds` 为实际耗时而非请求值）、`commands` 列表/字典两种形式与缺省命令集、`interval_seconds` 范围与 `interval_minutes` 别名、`rules`/`criteria` 勾选与全无效 → `failed` 中文、linux 类型跳过记 warning、单台 SSH 失败不中断、取消（等待阶段尽快结束 + `cancelled` + 部分结果）、CLI `ring` 解析；`engine.py` 5 个 `ring_*` 透传全部函数内 import（`ring_panel` import tkinter 失败时 ast 回退读 `RING_COMMANDS`）；ruff All checks passed；CLI `ring --ring-devfile /tmp/nope.txt` 实跑：中文错误 + 退出码 1，`ring --help` 正常 |
| known_hosts 管理 + SSH 严格主机密钥校验（P1 第七项，Windows/WSL 实测） | ✅ 全量 pytest 405 项（2026-12-28）：Windows 388 通过 / 17 跳过 / 0 失败；WSL xvfb 405 全通过 / 0 跳过。新增 9 用例（列表解析/删除保留注释与其它主机/hashed 计数/空主机名报错/BadHostKeyException 转译中文/`NETINSPECT_HOSTKEY_STRICT=0` 关闭严格模式/paramiko 落盘读回）；ruff All checks passed；WSL 实跑 `HeadlessEngine().known_hosts_list()/forget()` 冒烟通过（注释行保留、删除计数 1），CLI `known-hosts` 表格列出主机/类型/位数/指纹（派单沙箱当时 tmp_path setup 错误为环境问题，正常终端已全跑） |
| ruff（`ruff check .`，门禁 E9/F/B 已随上游合入） | ✅ All checks passed（`netinspect_service/api.py` 8 处 B904 已补 `from exc` / `from None`） |
| systemd 真机部署 | ⏳ 待 Linux 环境验证（单元文件为示例模板） |
| P1 能力（token 鉴权 + 报告导出 API + 流量测试 + 安全核查 + 主动探测 + 环路在线两轮采样 + known_hosts 管理） | ✅ 均已落地（其余 P1：占位 Web 控制台安全核查卡片 ✅，主动探测/环路卡片 📋） |

> 本文档与代码不一致时，以代码为准并回来修文档（与契约 §11 同一约定）。
