# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/) 与
[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式。

> 3.x 及更早版本早于本 CHANGELOG 建立，详见 git 提交历史与 Releases 页。

## [6.6.0] - 2026-12-28

### Added (console 包)

- **Web 控制台独立打包（`NetworkInspectionConsole.spec` + `netinspect_console.py`）**：
  双击即用的 onedir 包 `Network Inspection Console 6.6`，内含正式 Web 控制台静态资源
  （`netinspect_service/static/**`）与 v5 引擎；启动 `127.0.0.1:8377`、写入 `token.txt`、
  自动用浏览器打开带 token 的地址（服务端换成 HttpOnly cookie）；已运行时再次双击
  复用既有实例直接开浏览器。实测 `/api/health` 6.6.0、`/`、`/static/js/app.js`、
  背景图、`/api/system/gateways` 全部 200。

### Fixed

- **打包形态改为 onedir（发布资产换成 zip）**：onefile 的 PyInstaller bootloader 在
  给 `%TEMP%\_MEIxxxx` 套自定义 DACL 时会失败（`[PYI-xxxx:ERROR] Could not create
  temporary directory!`，退出码 -1），已确认与业务代码无关（最小 hello 也复现，
  PyInstaller 6.22.2）。新增 `NetworkInspectionV6-onedir.spec`，产物为
  `dist/Network Inspection Studio 6.6/`（exe + `_internal/`），已实测能正常打开 GUI；
  README 打包说明改为 onedir 优先。


### Added

- **Agent 接入交接书（`docs/HANDOFF_AGENT_INTEGRATION.md`）**：面向后续执行方
  （本地 LLM / 开发者）的规格书，把「让 agent 驱动本软件」拆成三阶段——① CLI 自描述
  （`--schema` / `capabilities` + 根目录 `AGENTS.md`）② MCP server（stdio，
  工具压到 4–5 个，走 `tasks.py` 已有的 10 个 runner）③ LLM 对话端点（走契约
  §11 变更约定）。文档含：代码锚点、10 个任务类型的参数/结果实证表、事件词表、
  agent 场景专用红线（口令不给 agent、破坏性工具两段式确认、服务端硬上限）、
  每阶段的落点与测试点、验收门禁与「不要做的事」清单。本文只描述方案，
  **本轮未实现任何代码**。
- **known_hosts 管理 + SSH 严格主机密钥校验（netinspect_service，P1 第七项）**：
  不新增 HTTP 路由；CLI 子命令为本地操作（不需要 daemon/token）。
  `engine.py` 新增 `known_hosts_path()`（环境变量 `NETINSPECT_KNOWN_HOSTS`
  非空则用，否则 `~/.ssh/known_hosts`）、`known_hosts_list()`（paramiko
  `HostKeys` 解析 → `{"host"（原样，含 hashed |1|...）, "keytype", "bits",
  "fingerprint"}`，指纹为 MD5 格式；文件不存在 → `[]`；整文件解析失败 →
  ValueError 中文、CLI 退出码 1，不静默返回空列表）、`known_hosts_forget(host)`
  （按行改写：首字段逗号分割后精确匹配、忽略大小写；注释/空行/其它主机行保留；
  hashed `|1|` 条目原样保留并计入 `ignored_hashed`；原子写＝同目录 tmp +
  `os.replace`、权限尽量 0600；host 空/仅空白/含空白 → ValueError「主机名
  不能为空」）。`ssh_connect` 新增 `strict_hostkey` 参数并**默认开启**：
  连接前确保 known_hosts 存在（目录 0700、文件 0600 空文件）→ `load_host_keys`
  后按现有逻辑连接（v5 AutoAddPolicy 配合已 load 的 host_keys：陌生主机接受
  并自动学习，连接成功后 `save_host_keys` 把新密钥落盘；已记录主机密钥变化 →
  `BadHostKeyException` 转译为中文 ValueError，含 `netinspect-cli known-hosts
  forget <host>` 处置指引）；其它异常行为与现状一致。关闭方式：环境变量
  `NETINSPECT_HOSTKEY_STRICT` 显式 `0`/`false`/`no`/`off` 或显式
  `strict_hostkey=False`；现有各 runner 不改签名即自动享受严格模式。
  CLI 新增 `known-hosts` 子命令（默认表格列出主机/类型/位数/指纹，空文件提示
  「known_hosts 为空」+ 路径；`--forget <host>` / `--json` / `--path`；出错中文
  + 退出码 1）。`tests/test_service.py` 增补 9 个用例（不依赖 tmp_path fixture、
  paramiko 缺失自动跳过；含假 client BadHostKeyException 转译、
  `NETINSPECT_HOSTKEY_STRICT=0` 旧行为、paramiko HostKeys 真实落盘读回）。
- **环路告警·在线两轮采样（netinspectd，P1 第六项）**：新增任务类型
  `ring_online`（不新增 HTTP 路由，复用 `POST /api/tasks`，token 鉴权与 SSE
  进度/取消端点自动覆盖）。同一批设备跑两轮相同命令集（默认间隔 30 分钟，
  **按实际耗时记录并展示**，契约 §4 #12）：解析/判定 100% 经 `engine.py`
  懒加载透传 v5 `ring_panel.RING_COMMANDS` / `ring_parsers.parse_device_sample`
  / `ring_analyze.analyze_samples`——规则/解析零复制；`ring_panel` 顶层
  import tkinter，无头环境导入失败时回退用 ast 从源码读 `RING_COMMANDS`
  字面量（不执行模块代码）。采样串行（不实现 workers）；命令集为空的设备
  类型（如 linux）跳过并记 warning；单台异常只记设备级错误不中断任务；
  params 支持 `commands`（列表/字典，缺省按设备类型）、`interval_seconds`
  （0..86400，默认 1800，0=立即第二轮；`interval_minutes` 别名）、
  `rules`/`criteria` 判据勾选（缺省 `ring_default_enabled()`，未知 id 忽略
  并计入 warnings、全部无效 → ValueError 中文）、`device_class`
  （core/aggregation/access，非法 → ValueError 中文）；等待阶段 ≤1s 分片
  sleep、片间检查取消并 emit 剩余秒数进度，取消 → `cancelled`；result 带
  `interval_seconds`/`interval_text`/`summary`/`alerts`/`faults`/`devices`，
  不含 samples1/samples2 全量（体积控制）。CLI `ring` 子命令
  （`--ring-devfile` 必需 / `--interval-seconds` / `--rules` /
  `--device-class`；SSH 固定 22 端口）。

### Changed

- **正式 Web 控制台落地（`netinspect_service/static/`：占位页 → 十个工作区）**：
  单文件占位页替换为完整控制台：新增 `static/index.html`（外壳）、
  `static/styles.css`（深色玻璃「瓷砖房间里的白色教堂」风格，背景图
  `static/assets/liminal-nave-cathedral-full.jpg`）、`static/js/` 下
  `core.js`（API 客户端 / 令牌门 / 任务事件归一）、`app.js`（外壳、路由、
  命令面板）、`ui.js`（组件库）、`icons.js`、`space.js`，以及
  `views/` 下十个工作区（总览、单机巡检、批量巡检、配置备份、测试中心、
  流量测试、安全核查、主动探测、环路告警、连接档案）。原生 ES Module，
  **零构建链、零 CDN/外部字体依赖，离线可用**；旧占位页保留为
  `static/placeholder.html`。
  - **后端只做最小增量**：`api.py` 增加 `StaticFiles` 挂载 `/static`
    （此前只回 `index.html`，CSS/JS/图片根本加载不到）；**未新增、未改动
    任何契约端点**，鉴权中间件仍只守 `/api/*`。
  - **令牌**：只经 `POST /auth/session` 换 HttpOnly cookie；不进 URL、
    不进 localStorage/sessionStorage、不进 console（契约 §8）。
  - **任务流**：SSE 优先（`EventSource`）+ 900ms 轮询兜底；`core.js` 把
    服务端 `{kind: task|device|log|done}` 归一成界面词表，视图层只认归一
    后的事件，不直接耦合服务端事件结构。
  - **设备清单**：只提交路径、由服务端解析（txt/xlsx）；口令只在表单里
    POST 给服务端，档案列表回显恒为 `******`。
  - **未实现能力按禁用态呈现**：备份文件列表/下载、环路结果导出、离线两期
    报告分析——工作区内都有明确说明，不静默消失。
  - **环路判据可勾选**（契约 §9.3）：控制台内置 v5 `ring_rules.RULE_CATALOG`
    的 D1~D13 清单（含信号名与跨设备标记），默认「基础项全开、D8/D9 默认关」，
    勾选结果随 `rules` 参数提交；服务端按引擎实际能力过滤，未知 id 忽略并计入
    warnings，不会中断分析。
  - 验证：`pytest`（404 过 / 1 跳，`PYTHONUTF8=1`）与 `ruff check .`
    全绿；真实 daemon（127.0.0.1:8377）上十个工作区逐个渲染无报错，
    `connectivity` 任务逐行出结果并成功导出 CSV。

## [6.5.0] - 2026-12-27

### Added

- **Linux 服务化形态（netinspectd）**：架构决策——Linux 用常驻服务（daemon）+
  三种客户端（CLI / Web 控制台 / 现有 Tkinter GUI 独立运行）；**Windows 保持
  单 exe，不加载服务包**。详见 `docs/LINUX_SERVICE.md`。
  - `netinspect_service/` 服务包：`engine.py` 无头引擎适配器（经核实 v5 引擎
    关键方法对 self 依赖极小，SSH 壳执行/关分页/提示符识别/通道释放/老设备
    算法降级/异常检测**全部复用、零业务逻辑复制**）；`tasks.py` 任务管理器
    （启动/取消/进度事件/脱敏视图）；`api.py` FastAPI 端点（任务 + SSE 进度流
    + 档案/预设/模板/报告/网关）；`cli.py` 命令行客户端（`--url` 连守护进程或
    `--local` 进程内执行，口令只认 `--password-env`）；`static/index.html`
    占位 Web 控制台（正式界面按接口契约另行设计）。
  - P0 能力落地：连通性测试 / 单机巡检 / 批量巡检 / 配置备份 / 配置基线；
    P1 规划：流量测试 / 安全核查 / 主动探测 / 环路在线采样 / 报告导出。
  - **P1 第一项 token 鉴权落地（netinspectd）**：全部 `/api/*`（含 SSE 与
    `/api/health`）强制校验 token，未带/错误返回 401 JSON，比较使用
    `hmac.compare_digest`；token 来源优先级 环境变量 `NETINSPECT_TOKEN` >
    `--token` > 自动生成（`secrets.token_urlsafe`，stdout 仅打印一次，可选
    `--token-file` 写 0600 文件）；回环地址同样启用鉴权且无关闭开关；
    `--host 0.0.0.0`（及任何非回环地址）未提供 token 时拒绝启动（非零退出）；
    CLI 支持 `--token` / `NETINSPECT_TOKEN`（token 只走 `Authorization` 头）；
    占位 Web 控制台支持登录框与 `/?token=` 换 HttpOnly cookie；token 不进日志、
    访问日志、错误信息或任务事件（uvicorn 访问日志查询串脱敏 `token=***`）。
    测试补齐无/错/正确 token、SSE 401、CLI 带 token、0.0.0.0 拒绝启动、
    token 不泄漏断言；`docs/LINUX_SERVICE.md` §3/§4/§5.1/§5.4/§6 同步更新。
  - **P1 报告导出 API 落地（netinspectd）**：新增 `POST /api/reports/export`
    （请求 `{task_id, format}`；`inspect_single`/`inspect_batch` 支持
    html/csv/xlsx，经 `engine.py` 适配层复用引擎 `generate_*_report` 零业务逻辑
    复制；`connectivity` 仅 csv）、`GET /api/reports/{name}` 白名单校验
    `[A-Za-z0-9._-]+` + `Content-Disposition: attachment` 下载；报告落
    `reports/`（复用 `engine.report_dir`），命名严格按契约 §6，同秒重名追加
    `_1/_2` 不覆盖；错误语义 404/409/400/500（`openpyxl` 缺失返回明确 JSON、无
    traceback 且不残留半成品）；`netinspect-cli export --task ... --format ...
    [--out ...]`；占位 Web 控制台任务导出按钮与报告下载链接（继续用 cookie
    会话、不写 localStorage）；`docs/LINUX_SERVICE.md` §3/§4/§6/§7 同步更新，
    `tests/test_service.py` 增补落盘格式/错误语义/下载校验/重名/缺依赖用例。
  - **P1 第三项 流量测试落地（netinspectd）**：新增任务类型 `traffic_send` /
    `traffic_recv`（不新增 HTTP 路由，复用 `POST /api/tasks`，token 鉴权与 SSE
    进度自动覆盖），经 `engine.base` 复用 v5 `TrafficGenerator`/`Stats`/`TCPServer`，
    **零复制发包/收包实现**；发送侧统计口径为**只统计发包**（v5 发生器只发不收），
    `recv_packets`/`loss_packets` 恒 `null` 不编数字，收包/丢包看接收侧任务或对端；
    `rate=0` 不限速结果带 `unlimited_rate: true`（契约 §8.5 警示）；接收侧
    `connections` 固定 0（TCPServer 未暴露累计连接数，note 如实说明）；端口被占用、
    raw socket 无权限（Linux 上 icmp/tcp-syn 需 root/CAP_NET_RAW）→ 任务 `failed` +
    中文提示，daemon 不崩；参数校验（协议/目标/端口/速率/时长/并发/包长）统一
    `ValueError` → `failed`，取消靠 `stop_event` 小步轮询 + `finally` 无条件 `stop()`；
    CLI 新增 `traffic-send` / `traffic-recv` 子命令（提交后轮询到结束，`--json`
    可用、失败非零退出码、支持 `--local`）；占位 Web 控制台新增「流量测试」卡片
    （发送/接收模式、rate=0 警示，继续用 HttpOnly cookie 会话、不写 localStorage）；
    `docs/LINUX_SERVICE.md` §3/§4（新增 §4.2）/§6/§7 同步更新，`tests/test_service.py`
    增补 11 个用例（TCP/UDP 回环收发、取消、参数校验、权限降级、bind 失败、
    API 全流程——无 fastapi 环境自动跳过）。
  - **P1 第四项 安全核查落地（netinspectd）**：新增任务类型 `security_check`
    （不新增 HTTP 路由，复用 `POST /api/tasks`，token 鉴权与 SSE 进度/取消端点
    自动覆盖）：DeviceEntry[] → 逐台逐项**只读**核查（DHCP snooping / DAI / DNS /
    端口隔离 / 端口安全）+ 修复建议。下发命令只来自 v5 `SECURITY_CHECKS` 表
    （全部 display/show 查询，**严禁配置下发**），判定经 `engine.py` 懒加载透传
    v5 `judge_security_item`——判定逻辑/命令表**零复制**；支持 `items` 子集
    （未知项 → 中文参数错误）与 `port`（默认 22）；归一后不在命令表的设备类型
    （如 linux）整台跳过不建连接；单台 SSH 失败不中断其他设备；取消在设备边界
    与核查项之间检查，已完成结果保留；设备级状态由最差项决定（fail→异常 /
    warn→警告 / 其余→通过）。CLI 新增 `security` 子命令（`--devices` 或
    `--host`+`--password-env`，输出每台每项 ✅/⚠️/❌/➖ 与建议，支持 `--local`）；
    `docs/LINUX_SERVICE.md` §3/§4（新增 §4.3）/§6/§7 同步更新，`tests/test_service.py`
    增补 9 个用例（正常路径 fail/ok/na、只读白名单、linux 跳过、失败不中断、
    取消保留部分、items 子集/未知项、CLI 解析）。占位 Web 控制台安全核查卡片
    因改动量超本轮约定（>30 行）暂缺，后续补。
  - **P1 第五项 主动探测落地（netinspectd）**：新增任务类型 `probe`（不新增
    HTTP 路由，复用 `POST /api/tasks`，kind=`probe`；token 鉴权与 SSE 进度/
    取消端点自动覆盖）：单次探测（一次任务一次探测，不循环设备），类型
    `icmp` / `dns` / `dhcp` / `arp` / `vlan`（大小写不敏感），探测逻辑 100%
    透传 v5 `icmp_ping`/`dns_probe`/`dhcp_probe`/`arp_probe`/`vlan_probe`
    （经 `engine.py` 懒加载），**零复制探测实现**；统一输出形状
    `{"type", "status"(ok/warn/fail/na), "summary"(一句中文结论), "data",
    "evidence", "duration_ms"}`（icmp/vlan 可达→ok 否则 fail、dns 用 v5
    status、dhcp 按应答服务器个数 0/1/>1→fail/ok/warn、arp 用 v5 status）；
    参数校验（type/target/count/timeout/repeat/dns_server 等）统一
    `ValueError` → `failed` + 中文错误，不静默截断；权限/平台降级——
    dhcp/dns 等探测在 Linux 非 root（raw socket/广播 `PermissionError`）或
    Windows 非管理员 → `failed` + 中文提示「需要 root 或 CAP_NET_RAW /
    以管理员身份运行」，daemon 不崩不挂起；取消（✂）在阻塞探测调用前后
    检查 `stop_event`，取消后 `cancelled`、阶段事件保留（dhcp_probe 单次
    最长 30s 无法中途打断，仅调用前检查，docs 已注明）；CLI 新增 `probe`
    子命令（`probe icmp --target ...` 等，输出结论 + 结构化数据 + evidence，
    支持 `--local`/`--json`）；`docs/LINUX_SERVICE.md` §3/§4（新增 §4.4）/§6/§7
    同步更新，`tests/test_service.py` 增补 7 个用例（假引擎注入不真发网络包：
    5 种 type 正常路径、dhcp 服务器个数状态、参数校验 21 项、PermissionError
    权限降级、阻塞中取消、启动前取消、CLI 解析）。占位 Web 控制台探测卡片
    本轮跳过（改动量约定），后续补；探测的「定时」不做（P2）。
  - `packaging/netinspectd.service` systemd 单元示例。
  - pyproject：新增 `service` extra（fastapi/uvicorn/httpx，仅 Linux 部署需要）、
    入口点 `netinspectd` / `netinspect-cli`；CI 两平台安装 `.[dev,service]`。
  - 测试：`tests/test_service.py` —— 任务管理器生命周期/取消、三运行器
    （FakeEngine 编排，不碰真实网络）、profiles 明文不落盘红线、CLI 解析、
    API 冒烟（无 fastapi 环境自动跳过）。

### Fixed

- `netinspect_service/api.py` 移除 `from __future__ import annotations`：注解被延迟成
  字符串后，FastAPI 无法解析函数内定义的请求体模型，把请求体误判为 query 参数，
  导致 `POST /api/tasks`、`POST /api/profiles` 等**全部返回 422**（仅 `.[service]`
  环境可见，Windows 无 fastapi 时被跳过）。

### Changed

- 版本升至 6.5.0；打包产物名 `Network Inspection Studio 6.5`。

## [6.4.0] - 2026-12-20

### Added

- **Linux（信创环境）支持**：巡检引擎与 Studio 外壳在 Linux（实体机 / WSL2）下可用：
  - 网关探测：非 Windows 走 `ip -4 route show default`（原仅 PowerShell/Windows）；
  - `icmp_ping`：Linux 用 `-c/-W` + UTF-8 解析，不可达判定识别 `100% packet loss`
    / `100% 丢包`；
  - `_local_mac`：Linux 用 `uuid.getnode()`；`_arp_lookup`：Linux 优先
    `ip neigh show`（lladdr），缺失时退回 `arp -an`；
  - 打开文件/目录：`os.startfile` → 跨平台 `_open_path`（startfile / open /
    xdg-open / gio），覆盖 v6 外壳、环路告警面板与独立分析器；
  - 凭据保险箱：非 Windows 由「base64 明文」升级为 **Fernet 密钥文件加密**
    （依赖 `cryptography`；密钥 `~/.config/network_inspection_studio/vault.key`，
    0600）；未安装 `cryptography` 时降级为明文并在 UI 标注；
  - UI 字体自动探测：无微软雅黑时回退 Noto Sans CJK / 文泉驿等系统字体；
  - profiles.json 在非 Windows 平台自动收紧为 0600 权限。
- **CI 新增 ubuntu-latest pytest 任务**：xvfb 无头 + python3-tk 跑全量测试。
- 测试：`tests/test_platform_compat.py`、`tests/test_linux_support.py`、
  `tests/test_ring_rules_regressions.py`。

### Fixed

- 修复潜在崩溃：`subprocess.CREATE_NO_WINDOW` 属性在 Linux 上不存在，网关探测
  函数在 Linux 被调用时会抛 `AttributeError`（现按平台条件取值）。
- **D12 电源规则**：正常电源数归零（双电源全挂/状态字段丢失）时不再静默，
  判据 B 兜底报告冗余丢失告警。
- **D4 广播风暴分组**：`broadcast_group_tolerance_pct: 0` 不再被静默改回默认 20。
- **凭据安全**：Windows 上 DPAPI 加密失败改为显式报错（`RuntimeError`），拒绝
  静默降级为明文；保险箱令牌解不开时（损坏 / 跨设备迁移）UI 弹窗提示并置空
  该档案口令，不再当空密码静默使用。
- 两处单文件引擎 docstring 非法转义序列（SyntaxWarning）修复。

### Changed

- ruff 门禁从 E9/F 收紧到 E9/F/B（bugbear）；两个遗留单文件引擎暂列豁免清单。
- 新增 `.gitattributes` 固化 LF 换行，避免 CRLF/LF 翻转产生整文件 diff。
- pyproject classifier 与 README 平台徽标更新为 Windows / Linux；版本升至
  6.4.0，打包产物名 `Network Inspection Studio 6.4`。

## [6.3.0] - 2026-10-31

### Added

- **内置巡检方案库**：单机巡检页命令区新增「内置方案」下拉（含载入按钮），6 套场景化
  命令模板一键载入当前厂商，与既有用户 Presets（presets.json）互补：
  - **硬件健康**：光模块诊断(DOM)/电源/风扇/温度/活跃告警（华为 CE&S、思科、H3C、锐捷）
  - **链路与拓扑**：STP/LLDP-CDP 邻居/MAC·ARP/链路聚合/接口错包
  - **路由协议**：路由表/OSPF·BGP 邻居/VRRP·HSRP 状态
  - **安全基线**：SSH/在线用户/ACL/SNMP 团体字/HTTP 暴露面/登录失败（等保自查）
  - **服务与DHCP**：地址池/租约/Snooping 统计
  - **Linux 深度巡检**：失败服务/inode/内核 OOM/连接数/僵尸进程/定时任务
- 支持用户自定义扩展：exe/.py 同目录放 `inspect_templates.json`（`{"templates":
  {方案名: {"desc","commands": {厂商: {标题: 命令}}}}}`），同名方案整体覆盖内置，
  损坏文件静默回退内置默认。
- 测试：`tests/test_inspect_templates.py` 7 项（内置方案完整性、厂商命令风格校验、
  用户覆盖/损坏回退）。

### Fixed

- 修复测试环境缺 PyYAML 时 rules.yaml 相关用例误报（补装依赖，非代码缺陷）。

## [6.2.0] - 2026-10-20

### Added

- **测试中心**：新增工作区，包含两个独立测试：
  - **连通性测试**：ICMP、TCP 22、SSH 登录、可选冒烟命令，结果可导出 CSV；
  - **配置基线**：读取 running-config 与 `baselines/` 对比，标记新基线/一致/已变更/失败，可保存新基线。
- `netinspect_tests.py`：测试逻辑与纯函数（基线文件名、差异统计、配置哈希）。
- 测试：基线比较、文件名安全、哈希稳定性。
- 工作区数量增至 10，`Ctrl+1…9 / 0` 切换。

### Tests

- 286 项 pytest 通过（新增连通性/基线纯函数测试）。

### Security

- `baselines/` 加入 `.gitignore`；基线含完整配置，按敏感数据处理。

## [6.1.0] - 2026-10-20

### Added

- **凭据保险箱**：连接档案口令改用 Windows DPAPI（当前用户）加密落盘，旧明文自动迁移；
  `profiles.json` 不再保存明文口令。
- **一键巡检**：总览页新增「一键巡检」，加载设备清单、全选设备并启动批量巡检。
- **报告中心**：总览列出最近报告，双击打开；新增「打开报告目录」和「刷新」。
- **V6 中文层**：更多批量/备份/探测控件、表头翻译。
- 新增 `netinspect_secrets.py` 与凭据加密测试。

### Changed

- 版本升至 6.1.0；打包产物 `Network Inspection Studio 6.1`。

### Tests

- 283 项 pytest 通过（新增 DPAPI 往返、profiles 加密落盘测试）。

## [6.0.0] - 2026-10-20

**Studio 重构：** 在不改动 V5 巡检引擎的前提下，重做 UI 外壳与工作区导航。

### Added

- V6 启动器 `net_inspect_v6.py`：深蓝顶栏、左侧工作区导航、页面标题条、总览仪表板
- 9 个工作区：总览 / 单机巡检 / 批量巡检 / 配置备份 / 流量测试 / 安全核查 / 主动探测 / 环路告警 / 连接档案
- `Ctrl+1…9` 切换工作区；`Ctrl+Enter` 启动当前单机/批量/备份页；`Esc` 停止
- 总览统计：连接档案、最近报告、配置备份、命令预设
- 常用控件中文翻译层（导航、按钮、表头、页签）
- 双语用户指南 `docs/USER_GUIDE.md` / `docs/USER_GUIDE.zh-CN.md`
- `NetworkInspectionV6.spec` 与打 tag 自动发布 Release 的构建流程

### Changed

- 用户数据目录统一到启动器旁：`profiles.json`、`presets.json`、`backups/`、`reports/`
- README / README.zh-CN 更新为 V6 入口与文档链接
- 版本升至 6.0.0

### Security

- 移除仓库内的历史压缩包与未脱敏示例；截图全部替换为合成演示数据
- 示例 IP/MAC 改为文档地址（192.0.2.0/24、198.51.100.0/24）与虚构 MAC
- `.gitignore` 增加 `profiles.json`、`presets.json`、`巡检工具迭代.zip`

### Tests

- 281 项 pytest 通过；新增 V6 shell 冒烟测试（9 个工作区、导航与版本）

## [5.2.2] - 2026-09-18

### Changed
- **采样速度提升约 6 倍（单条命令 3.5s → 0.6s）**：原来判断"一条命令读完了"只能死等
  3 秒静默 —— 11 条命令就是 35 秒/台，用户实测"太慢了"。现在从登录 banner 里认出
  设备提示符（`<SW-1>` / `[SW-1]`），每读到输出末尾就是提示符时**立刻收工**；
  认不出提示符（个别老设备）自动退回原来的静默判定，行为不变。
  实测：2 条只读命令 7~8 秒 → **3.2 秒**；12 台 × 11 命令的一轮从 ~70 秒降到 ~15 秒。

### Tests
- 275 项（+5）：新增 `tests/test_ring_prompt_speedup.py` —— banner 提示符识别（华为
  `<...>` / 系统视图 `[...]` / 空输入 / 表里形似提示符的行不误判）、看到提示符提前
  收工（<0.5s 且通道关闭）、无提示符时退回静默判定。

## [5.2.1] - 2026-09-18

### Fixed
- **连接通道不释放（真实故障）**：`_run_commands_via_shell` 的 `channel.close()` 原来只写在
  成功路径上 —— 一旦命令报错 / 超时 / 被用户「停止」，通道就不释放，设备侧 VTY 会话被一直占着
  （实测挂了 3 小时），后续再连同一台设备就被回 `Unable to open channel`。
  现在改为 `finally` 必关，并给通道加 `settimeout(2.0)` 兜底防线程卡死。
- **瞬时故障不再一次就放弃**：面板 `_ssh_run` 对「通道被拒 / 被掐 / 超时」这类瞬时故障
  **换一条新连接自动重试一次**（间隔 2.5 秒）；认证失败等确定性错误不重试（避免无谓撞库）。

### Changed
- 连接类报错**翻译成中文指导**：`Unable to open channel` → 提示"密码是对的，是设备侧会话被占满，
  请确认只开了一个巡检工具 / 等 30 秒再试"；认证失败 / 超时 / 端口拒绝各有对应说明。
- 面板「两轮间隔」默认值 5 → **1 分钟**（方便用小设备表快速测试，需要精确差分时自行调大）。

### Tests
- 270 项（+5）：新增 `tests/test_ring_panel_retry.py` —— 瞬时故障重试一次成功 /
  连续瞬时故障给友好文案 / 认证失败不重试 / 四类文案映射 / 瞬时判定。

### Notes
- 排查结论：用户侧「0/37 台有数据」的根因是**同时开了两个工具实例**（新版 + 旧版）互抢设备会话，
  叠加上述连接不释放。请只保留一个实例运行。

## [5.2.0] - 2026-09-18

面向"不会数通的人"的**故障定位**能力：告警不再是一堆散点，而是**故障 + 故障设备 + 处理步骤**。

### Added

- **故障事件层 `ring_events.py`**：把逐条技术告警聚合成"一个故障"
  - 故障卡（人话）：故障设备 / 现象 / 判断 / **怎么处理（3 步内，含"先拔哪个口"）**
  - 根因打分：同设备同 MAC 多端口(★★★) · 跨设备同 MAC(★★★) · 设备自检环路日志(★★★) ·
    多口同速率广播(★★) · MAC 漂移(★) → 排出"最可能的故障点"，第一条标「先处理这个」
  - 归并：同一设备的 风暴 + 环路日志 + MAC 证据 → **一个**故障；单端口轻微广播 → 合并为一条"终端级"
- **D13 同设备 MAC 多端口冲突**：同一 MAC（同 VLAN）出现在同设备 ≥2 个非聚合端口
  → **单轮即可判定**，直接点名"哪两个口之间被环接了"（环路最直接、最好处理的证据）
- **D4 环路组聚合**：同设备上速率相近（±20%）的越阈端口合成**一条**"环路组"告警，
  并自动区分"真环路（多口同速率）"与"终端噪声（单口小广播）"
- **D7 日志结构化**：从 `hwMflpVlanLoopPeriodicTrap` / `MAC/4/MAC_MOVE` 等行抽取 **MAC / VLAN / 端口 / 事件**
- **页签双视图**：Ring Alert 默认「**故障视图**」（给操作员），可一键切「告警明细」（给技术）
- **采样体检**：逐条命令记录 字节数/行数/是否返回报错 → 一眼区分「命令没拿到数据」与「没发现环路」
- **大表模式**：`_run_commands_via_shell(..., silence_rounds=)`；页签可传更大静默窗口与超时，避免大表被截断
- 告警新增字段：`mac` / `vlan` / `ports` / `peer` / `fault_hint`

### Changed

- HTML 报告置顶新增「🚨 故障清单」（人话卡片），技术明细表保留在下方
- 状态栏：`共 N 条告警 → M 个故障（严重 X）`

### Tests

- 265 项（+13）：D13 正/负例与聚合口排除、D4 分组、D7 抽取、故障聚合/打分/文本与 HTML 渲染
- `V4 = V5 去掉 D8/D9`（11 条规则），阉割边界与"物理隔离"约定不变

## [5.1.2] - 2026-09-17

清掉最后一个已知问题，至此「已知问题」清单为**空**。

### Fixed

- `analyze_reports()` 在报告路径打错 / 文件被挪走时会把 `FileNotFoundError` 整个抛给调用方，
  与同函数对「解析不出设备」的处理风格不一致。现在降级为 `warnings`（GUI 只需展示提示，不必弹异常）；
  第二期报告读不到时同样降级，并退回单轮模式

### Tests

- 原 characterization 用例改为验证修复后的行为；用例总数 252 项，全绿

## [5.1.1] - 2026-09-17

三个「不报错但结果错」的静默缺陷（由新增测试发现并修复）。

### Fixed

- **`rules.yaml` 里改阈值完全不生效**：文件用 `thresholds:` 嵌套写法，而引擎 `_th()` 只读**顶层键** →
  一律回退内置默认值（用户按文档调阈值实为无效，例：广播风暴阈值调到 100000 仍按 1000 判）。
  现在顶层优先、其次读 `thresholds` 子键（两种写法都生效）
- **`parse_huawei_temperature` 取到的「温度」是槽位号**：固定宽度槽位表里第一个 -20~120 的数字被当成温度
  → D11 温度告警永远拿 1~N 度比较，**真实过温静默漏报**。现在按表头定位 `Temperature(C)` 列取值
  （字符位置切片 → 词序号 → 启发式 三级降级）
- **首次运行自动释放 `rules.yaml` 后没有回读** → 本次调用缺 `signals`，D7 日志关键字静默失效
  （新装 exe 或删掉 rules.yaml 后才会遇到）。现在写出后立刻解析回读

### Tests

- 两个原 xfail 用例（温度列取值、释放后回读）转为正式断言；阈值用例从「锁定缺陷」改为「验证生效」
- 测试总数 250 → 253

## [5.1.0] - 2026-09-17

工程化改造 + 修一个影响环路告警可用性的真 bug。

### Added

- `LICENSE`（MIT）
- `pyproject.toml`：PEP 621 元数据 + 命令入口 `net-inspect` + ruff/pytest 配置，
  现在可以 `pip install -e .`；依赖锁定 `paramiko>=3.5,<4`（老设备 ssh-rsa 的硬要求）
- `tests/`：pytest 测试套件（判据引擎 12 条规则正负例、解析层华为两种排版、
  编排层两轮差分、`v5/` 镜像文件一致性）
- GitHub Actions：`.github/workflows/ci.yml`（Windows 跑 pytest、Linux 跑 ruff）、
  `.github/workflows/build.yml`（打 tag 或手动触发 → V3 与 V5 两个 exe artifact）
- 本 CHANGELOG；README 增加徽章与「开发与测试」章节

### Fixed

- **环路告警页签「A. 在线两轮采样」连不上任何设备**：调用宿主的 SSH 帮助函数时漏传 `client`
  参数（`_ssh_connect()` 是**就地连接、返回 `None`**），导致每台设备都抛异常、两轮采样全是空数据；
  而结果提示不管几轮都写「单轮时看不出…」，用户会以为「只跑了一轮」
- 结果提示按「单轮快照 / 两轮差分」分开；新增采样数据统计（第 1 轮 / 第 2 轮各几台有数据）；
  失败原因（连接超时 / 认证失败 / 命令不被该平台支持）直接列进弹窗

### Changed

- 主程序新增 `main()` 入口与 `__version__`；`__main__` 守卫改为调用 `main()`

## [5.0.0] - 2026-09-17

### Added

- **环路告警页签（Ring Alert）**：12 条判据 —— MAC 漂移 / STP 拓扑变化 / 根桥变更 / 广播与组播风暴 /
  接口误码增长 / 链路震荡 / 厂家日志关键字 / BPDU 收发异常 / 跨设备关联 / 光衰 / 温度 / 电源状态；
  支持**在线两轮采样**（工具自己连设备跑两遍做差分）与**离线报告分析**（1~2 份巡检 CSV）
- V5（个人版，含全部功能）与 V3（基础版）两个入口

## [3.4.0] - 2026-09-08

### Changed

- 153 个函数补齐中文 docstring（教学 / 交接版），AST 对比验证零逻辑改动

## [3.3.0] - 2026-09-02

### Added

- 主动探测页签：ICMP 连通性 / DNS 解析与重定向 / DHCP 私接检测 / ARP 欺骗与跨网段判定 / VLAN 隔离检查

## [3.2.0] - 2026-09-02

### Added

- 安全配置核查页签：DHCP snooping / DAI / DNS / VLAN 隔离 / 端口安全（只查询配置，不下发）

## [3.1.0] - 2026-08-31

### Added

- 流量测试页签（UDP / ICMP / TCP / TCP SYN，内置接收端，实时 PPS 与带宽）
- 攻击日志检测（SQLi / XSS / 路径穿越 / 命令注入 / WebShell / SSH 爆破，按行类型门控防误报）
- IP 情报查询（ip-api，含机房 / 代理特征标记）

## [3.0.0] - 2026-08-31

### Added

- 单机 / 批量 SSH 巡检（华为 / 新华三 / 锐捷 / 思科 / Linux），异常严重性着色与跳转
- 按设备异常统计、设备清单 txt + Excel 双格式、导出报告

[5.1.0]: https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases/tag/v5.1.0
[5.0.0]: https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases/tag/v5.0
