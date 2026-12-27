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
4. **安全默认值**——只绑 127.0.0.1；口令只经 POST body、落盘即 vault token、
   GET 一律 `******`、任务 params/事件自动脱敏；CLI 口令只认 `--password-env`。

## 2. 组件清单

| 组件 | 位置 | 说明 |
|---|---|---|
| 守护进程 | `netinspect_service/api.py`（入口 `netinspectd`） | FastAPI + uvicorn；`--host/--port/--reload` |
| 任务管理 | `netinspect_service/tasks.py` | TaskManager/TaskState/TaskEvent + 5 个 P0 runner + 本地操作 |
| 引擎适配 | `netinspect_service/engine.py` | HeadlessEngine：v5 引擎懒加载 + 解绑调用 |
| CLI | `netinspect_service/cli.py`（入口 `netinspect-cli`） | 标准库 urllib；`--url/--local/--json/--follow` |
| 占位 Web 控制台 | `netinspect_service/static/index.html` | 仅验证 API 连通与任务流；**正式界面按契约另行设计** |
| systemd 单元 | `packaging/netinspectd.service` | 示例：专用用户、Restart=on-failure、localhost |
| 测试 | `tests/test_service.py` | 管理器/运行器/红线/CLI/API 冒烟（无 fastapi 自动跳过） |

## 3. 能力分期

| 期 | 能力 | 状态 |
|---|---|---|
| **P0（已落地）** | 连通性测试、单机巡检、批量巡检、配置备份、配置基线；本地操作：网关/模板/档案 CRUD/预设 CRUD/报告列表/健康检查 | ✅ |
| P1（规划） | 流量测试（发送/接收）、安全核查、主动探测、环路在线两轮采样、报告导出 API、**token 鉴权**（暴露网络前必须）、known_hosts 管理 | 📋 |
| P2（规划） | 环路离线分析 API 化、GUI 连接 daemon（共享任务视图）、定时任务（cron 表达式内置） | 📋 |

任务类型名（`POST /api/tasks` 的 `kind`）：`connectivity` / `inspect_single` /
`inspect_batch` / `backup` / `baseline`。参数与结果结构见契约 §3/§4 与
`tests/test_service.py` 的用例（活文档）。

## 4. API 速查

完整端点表见 `api.py` 模块 docstring 与运行时 `/docs`（FastAPI 自动文档）。
概览：

```
GET  /api/health                    健康检查（版本/能力/任务数）
GET  /api/system/gateways           网关探测
GET  /api/templates[?vendor=]       内置方案库
GET|POST /api/profiles  DELETE /api/profiles/{name}
GET|POST /api/presets   DELETE /api/presets/{name}
GET  /api/reports                   最近报告
POST /api/tasks                     启动任务 {kind, params}
GET  /api/tasks                     任务列表
GET  /api/tasks/{id}                详情（params 脱敏 + 结果 + 最近事件）
GET  /api/tasks/{id}/events         SSE 进度流（从头回放 + 实时）
POST /api/tasks/{id}/cancel         取消
GET  /                              占位 Web 控制台
```

SSE 事件词表与契约 §5.2 一致：`{"kind": "task|device|log|done", "state": …,
"device": …, "detail": …, "payload": …, "ts": …}`，`data: <json>` 行格式。

## 5. 部署

### 5.1 手动运行（开发/试用）

```bash
# 前提：Python ≥ 3.10；Debian/Ubuntu 需 apt install python3-tk
#（引擎模块 import tkinter 需要；无头服务器不需要 X 显示）
python3 -m venv /opt/netinspect/venv
/opt/netinspect/venv/bin/pip install -e ".[service]"     # 在仓库根目录
/opt/netinspect/venv/bin/netinspectd --port 8377
# → http://127.0.0.1:8377（Web 控制台） · /docs（API 文档）
```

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

### 5.3 数据目录

与引擎单一事实来源一致（契约 §6）：源码运行时数据文件落在仓库目录
（`v5/profiles.json`、`v5/presets.json`、`baselines/`、`backups/`、`reports/`），
该目录必须对运行用户可写。systemd 单元里的 `WorkingDirectory` 即仓库根。

### 5.4 网络暴露

**默认只监听 127.0.0.1**。骨架阶段**没有鉴权**——`--host 0.0.0.0` 时启动会打印
警告；暴露到网络/容器端口映射前，必须先加 token 认证或反代鉴权（P1 能力），
并遵守契约 §8 全部红线（尤其：口令不进 URL/日志）。

## 6. 客户端使用

### 6.1 CLI

```bash
netinspect-cli status                       # 服务健康
netinspect-cli gateways                     # 本机网关
netinspect-cli templates --vendor huawei    # 内置方案
netinspect-cli run connectivity --devices devices.txt --follow
netinspect-cli run batch --devices devices.txt --concurrency 5 --follow
netinspect-cli run single --host 192.0.2.1 --devtype huawei --user admin \
    --password-env DEV_PASS --commands "display version,display cpu-usage"
netinspect-cli run backup --devices devices.txt
netinspect-cli run baseline --devices devices.txt --save
netinspect-cli tasks / task <id> / cancel <id>
netinspect-cli --json run connectivity --devices devices.txt   # 脚本集成
netinspect-cli --local run connectivity --devices devices.txt  # 无 daemon
```

退出码：`0` 成功 / `1` 任务失败或取消 / `2` 参数错误。cron 示例（每天 06:30
批量巡检并落报告）：`30 6 * * * /opt/netinspect/venv/bin/netinspect-cli --local run batch --devices /opt/netinspect/devices.txt`。

### 6.2 Web 控制台

浏览器打开 `http://<host>:8377/`。当前为**占位页面**（验证 API 连通、任务启动/
进度/取消/结果渲染的最小实现）；正式界面由前端设计者按
[INTERFACE_CONTRACT.md](INTERFACE_CONTRACT.md) 设计，复用同一组 API。

### 6.3 GUI（Tkinter V6）

`python net_inspect_v6.py`，与 Windows 单 exe 行为一致（独立运行，不连 daemon）。
注意：GUI 与 daemon 同时运行时，**不要对同一批设备并发发起任务**（设备侧 VTY
会话有限；历史故障案例见 CHANGELOG 5.2.1）。

## 7. 验证状态

| 项 | 状态 |
|---|---|
| Windows 全量 pytest（含服务包纯逻辑测试；API 冒烟无 fastapi 自动跳过） | ✅ 331 项：326 通过 / 5 跳过 / 0 失败（2026-12-27，Python 3.14） |
| WSL Debian 13 / Python 3.13：全量 pytest（xvfb，装 `.[dev,service]`） | ✅ 331 项全通过、0 跳过（含 5 项 FastAPI 冒烟，2026-12-27） |
| WSL 端到端：daemon 启动 → health/网关 → CLI 启动连通性任务 → SSE 进度 → 结果落盘 → 占位页面可访问 → 档案明文不落盘 | ✅ 逐项实测（2026-12-27）：health `{ok:true,version:6.5.0,5 能力}`；网关 `172.25.48.1`；`POST /api/profiles` → `{"saved":"E2E","kind":"file"}` 且 `v5/profiles.json` 中 grep 明文口令 0 命中、返回视图脱敏为 `******`；`POST /api/tasks connectivity` → 任务 ok、设备级 `端口不通`（read-only 事实）；SSE 回放 4 条事件；`GET /` 200（8548 B）；`netinspect-cli status/gateways/--local run` 均正常；未知 `kind` 返回 400 |
| ruff（`netinspect_service/`、`tests/test_service.py`） | ✅ All checks passed（仓库其余 27 条 F541/F841/F401 为历史遗留文件，未新增） |
| systemd 真机部署 | ⏳ 待 Linux 环境验证（单元文件为示例模板） |
| P1 能力（流量/安全/探测/环路/鉴权） | 📋 未实现 |

> 本文档与代码不一致时，以代码为准并回来修文档（与契约 §11 同一约定）。
