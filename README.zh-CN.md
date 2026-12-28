<div align="center">

![CI](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/ci.yml/badge.svg)

<img src="app_icon.ico" width="96" alt="Network Inspection Studio" />

# 网络巡检工作台 · Network Inspection Studio

**面向网络设备与服务器的 SSH 自动化巡检工具** —— 多厂商巡检、异常标红、配置备份、基线对比、流量测试、安全审计、主动探测与**环路/健康告警**；可作为 **Windows / Linux 桌面应用**使用，也可以作为**无头 Linux 服务**（`netinspectd` 守护进程 + `netinspect-cli` + Web 控制台）运行。<br/>
<sub>[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**使用指南**](docs/USER_GUIDE.zh-CN.md)</sub>

<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/ci?style=for-the-badge&label=CI&color=5E81AC&logo=githubactions&logoColor=white" alt="CI" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/build?style=for-the-badge&label=Build%20EXE&color=5E81AC&logo=githubactions&logoColor=white" alt="Build EXE" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases"><img src="https://img.shields.io/github/v/release/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition?style=for-the-badge&color=5E81AC&label=Download" alt="Download" /></a>
<a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-5E81AC?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
<img src="https://img.shields.io/badge/platform-Windows%20%2F%20Linux-81A1C1?style=for-the-badge&logo=linux&logoColor=white" alt="Platform: Windows / Linux" />
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-8FBCBB?style=for-the-badge" alt="License: MIT" /></a>

</div>

> 给网维 / 现场工程师用的 SSH 巡检工作台：一台电脑 + 一份设备清单，就能把多厂商巡检、配置备份、流量测试、环路告警一次跑完 —— 桌面端支持 **Windows 和 Linux**，也可以放在 **Linux 服务器上以服务形态无头运行**。

<p align="center">
  <img src="assets/console-6.6-dashboard.jpg" width="960" alt="网络巡检工作台 6.6 · Web 控制台指挥舱" />
</p>

---

## 🆕 6.6.0 有什么新东西

- **正式 Web 控制台** —— 单文件占位页换成完整的十个工作区控制台（指挥舱、单机巡检、批量巡检、配置备份、测试中心、流量测试、安全核查、主动探测、环路告警、连接档案），原生 ES Module，**零构建链、零 CDN/外部字体，离线可用**；后端只增加 `/static` 挂载，未新增、未改动任何契约端点。
- **P1 全部落地** —— `traffic_send` / `traffic_recv`、`security_check`、`probe`、`ring_online` 都走既有 `POST /api/tasks` + SSE 进度/取消（不新增 HTTP 路由）；`netinspect-cli known-hosts` 提供 known_hosts 管理与 SSH 严格主机密钥校验（默认开启，`NETINSPECT_HOSTKEY_STRICT=0` 关闭）。
- **Agent 接入交接书** —— `docs/HANDOFF_AGENT_INTEGRATION.md`：CLI 自描述 → MCP server → LLM 端点三阶段方案（仅设计，本轮未实现代码）。
- **Linux 服务化形态 `netinspectd`** —— 守护进程 + `netinspect-cli` + Web 控制台 + REST/SSE API，适合无头 Linux 主机；Windows 侧仍是单个 exe，不加载服务包。
- **全部 `/api/*` 强制 token 鉴权**（含 SSE 和 `/api/health`）—— `hmac.compare_digest` 比较；token 来源 `NETINSPECT_TOKEN` > `--token` > 自动生成（只打印一次，或用 `--token-file` 写 0600 文件）；非回环绑定且没给 token 会拒绝启动；token 不进日志、事件、错误信息与 URL（访问日志 `token=***`）。
- **报告导出 API** —— `POST /api/reports/export`（单机/批量巡检支持 `html` / `csv` / `xlsx`，连通性只支持 `csv`）+ `GET /api/reports/{name}` 下载；直接复用引擎的报告生成逻辑，不另写一套。
- **当前已可用的任务类型**：`connectivity`、`inspect_single`、`inspect_batch`、`backup`、`baseline`、`traffic_send`、`traffic_recv`、`security_check`、`probe`、`ring_online`。
- **Linux 桌面支持（6.4.0）** —— 网关探测、ICMP、ARP/MAC 查询、跨平台打开文件、CJK 字体回退，凭据保险箱从 base64 升级为 **Fernet 密钥文件**（`~/.config/network_inspection_studio/vault.key`，0600）；`profiles.json` 在非 Windows 自动收紧为 0600。
- 6.2 以来还有：测试中心（连通性 + 配置基线）、凭据保险箱、一键巡检、报告中心、10 个工作区的 Studio 外壳、内置巡检方案库（6.3.0）。
- 完整历史见 [CHANGELOG](CHANGELOG.md)。

---

## ⬇️ 下载与安装

| 方式 | 怎么装 |
|---|---|
| **Windows 桌面 exe**（推荐） | [Releases](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases) — 单文件 exe，免安装、无需 Python |
| 源码运行桌面端（Windows / Linux） | `pip install -e ".[excel,yaml]"` → `net-inspect`（或 `python net_inspect_v6.py`） |
| **Linux 服务化形态** | `pip install -e ".[excel,yaml,service]"` → `netinspectd` / `netinspect-cli`（Debian/Ubuntu 还需 `apt install python3-tk`；引擎会 import tkinter，无头运行不需要 X 显示） |
| 旧版 V5 GUI | `python v5/net_inspect_gui_v5.py` |

### 📖 文档

- [使用指南（中文）](docs/USER_GUIDE.zh-CN.md) · [User guide (English)](docs/USER_GUIDE.md)
- [CHANGELOG](CHANGELOG.md)
- [Linux 服务化架构](docs/LINUX_SERVICE.md) —— `netinspectd` 守护进程、CLI、Web 控制台、API 速查与验证状态
- [前后端接口契约](docs/INTERFACE_CONTRACT.md) —— API / 模型 / 错误语义的事实来源
- [前后端交接书](docs/HANDOFF_FRONTEND_BACKEND.md) —— 代码在哪、怎么加新能力、已知缺口

---

## 🚀 快速开始

**桌面端：** 把设备清单放在程序同目录 —— `devices.xlsx`（推荐，五列）或 `devices.txt` —— 直接启动。双击 exe，或源码 `python net_inspect_v6.py`。

**Linux 服务化形态（无头）：**

```bash
python -m pip install -e ".[excel,yaml,service]"

# 在回环地址起服务；不给 token 会自动生成并只打印一次，也可以自己指定
export NETINSPECT_TOKEN='<你的令牌>'              # 或 --token ... / --token-file 路径（0600）
netinspectd --host 127.0.0.1 --port 8377
# → http://127.0.0.1:8377（Web 控制台） · /docs（API 文档）

# 用 CLI 指挥它
export NETINSPECT_TOKEN='<你的令牌>'
netinspect-cli status
netinspect-cli gateways
netinspect-cli templates --vendor huawei
netinspect-cli run connectivity --devices devices.txt --follow
netinspect-cli run batch --devices devices.txt --concurrency 5 --follow
netinspect-cli run single --host 192.0.2.1 --devtype huawei --user admin \
    --password-env DEV_PASS --commands "display version,display cpu-usage"
netinspect-cli run backup --devices devices.txt
netinspect-cli run baseline --devices devices.txt --save
netinspect-cli export --task t0001-ab12cd --format html
netinspect-cli export --task t0001-ab12cd --format csv --out ./report.csv
netinspect-cli --json run connectivity --devices devices.txt   # 脚本集成
netinspect-cli --local run connectivity --devices devices.txt  # 不起 daemon、不需要 token
```

- 生产 systemd 单元示例：[`packaging/netinspectd.service`](packaging/netinspectd.service)
- CLI 退出码：`0` 成功 · `1` 任务失败或取消 · `2` 参数错误
- `--local` 直接在进程内跑，不连 daemon；HTTP 模式 token 只放在 `Authorization: Bearer` 请求头

> **隐私提示：** 设备清单、`profiles.json`、`baselines/`、`backups/`、`reports/` 以及导出的 HTML/CSV 都含敏感运维数据，
> 不要提交到公开仓库；本仓库截图使用虚构数据。

---

## ✨ 功能

| | 功能 |
| :-- | :-- |
| 🔎 | **多厂商巡检** —— 华为 / H3C / 思科 / 锐捷 / Linux 一次跑完 |
| 🔴 | **异常标红** —— CPU / 内存 / 磁盘 / 接口超阈值高亮 |
| 💾 | **配置备份** —— 批量备份 `running-config` / `current-configuration` |
| 🚦 | **流量测试** —— UDP / ICMP / TCP / TCP-SYN 发生器 + 内置 TCP 接收端 |
| 🛡️ | **安全审计** —— DHCP Snooping / DAI / DNS / 端口隔离 / 端口安全 只读核查 |
| 📡 | **主动探测** —— ICMP / DNS / DHCP / ARP / VLAN 探测，现场排障用 |
| 🔁 | **环路告警** —— 两轮采样差分、原始证据行、置信度与处置建议 |
| 🚨 | **故障视图** —— 把零散告警收敛成「几条故障」，逐条给出处理动作 |
| 📄 | **报告导出** —— HTML / CSV / XLSX，故障清单置顶、明细在下 |
| 🧩 | **内置方案库** —— 6 套场景化命令模板 + 用户 `inspect_templates.json` |
| 🖥️ | **Linux 服务化形态** —— `netinspectd` 守护进程、CLI、Web 控制台、token 鉴权、报告 API |

---

## 🖥️ Linux 服务化形态（`netinspectd`）

| 能力 | `kind` | 状态 |
|---|---|---|
| 连通性测试（ICMP / TCP 22 / SSH 登录） | `connectivity` | ✅ 可用 |
| 单机巡检 | `inspect_single` | ✅ 可用 |
| 批量巡检 | `inspect_batch` | ✅ 可用 |
| 配置备份 | `backup` | ✅ 可用 |
| 配置基线对比 | `baseline` | ✅ 可用 |
| 报告导出（`html` / `csv` / `xlsx`） | —（`POST /api/reports/export`） | ✅ 可用 |
| 流量测试（发送 / 接收） | `traffic` | 🚧 待做 |
| 安全审计 / 主动探测 / 环路采样 | — | 🚧 待做 |

服务端通过薄薄的无头适配层（`netinspect_service/engine.py`）复用同一套 V5 引擎 —— SSH 交互、关分页、提示符识别、旧算法回退和异常规则都是共享的，不重复实现。详见 [docs/LINUX_SERVICE.md](docs/LINUX_SERVICE.md) 与 [docs/INTERFACE_CONTRACT.md](docs/INTERFACE_CONTRACT.md)。

---

## 🧰 桌面 Studio

| 区域 | 做什么 |
|---|---|
| **工作区** | 10 个任务工作区，替代平铺标签页；`Ctrl+1…9 / 0` 切页 |
| **总览** | 一键巡检、最近报告（报告中心）、健康概览 |
| **单机巡检** | 对单台设备按可编辑命令集巡检；含内置方案下拉 |
| **批量巡检** | 多设备并行（并发 1–10），实时状态、异常统计，HTML/CSV 导出 |
| **配置备份** | 备份到 `backups/<类型>/<IP>/<IP>_<时间>.cfg`；Linux 设备跳过 |
| **测试中心** | 连通性测试 + 配置基线对比 |
| **连接档案** | 常用连接；口令存凭据保险箱（Windows 用 DPAPI，Linux 用 Fernet 密钥文件） |
| **流量测试** | UDP / ICMP / TCP / TCP-SYN 发生器 + 内置接收端。⚠ `rate=0` 表示不限速（单线程约 97k pps），**不要在 localhost 用 0** |
| **安全测试** | DHCP Snooping / DAI / DNS / 端口隔离 / 端口安全 只读核查 |
| **主动测试** | ICMP / DNS / DHCP / ARP / VLAN 探测 |
| **环路告警** | 环路 / 硬件健康告警（见下） |

**内置方案库（6.3.0）**：硬件健康（光模块 DOM / 电源 / 风扇 / 温度）、链路与拓扑（STP / LLDP-CDP / MAC-ARP / 链路聚合 / 接口错包）、路由协议（路由表 / OSPF / BGP / VRRP-HSRP）、安全基线（SSH / 在线用户 / ACL / SNMP / HTTP / 登录失败）、服务与 DHCP、Linux 深度巡检。可在 exe/源码同目录放 `inspect_templates.json` 自定义扩展（同名方案整体覆盖内置）。

---

## 🔁 环路告警与故障视图

环路告警结果**默认显示「故障视图」**：不再是上百条零散告警，而是**收敛后的几条故障**，每条回答「看到了什么 / 判断是什么 / 该怎么处理」，并标出置信度和「先处理这条」的排序。想逐条核对原始证据时再切到「告警明细」。

| 编号 | 检查项 | 判据 | 数据来源 |
|---|---|---|---|
| D1 | MAC 漂移 | 同 MAC + 同 VLAN 在两轮之间换了端口 | `display mac-address` |
| D2 | STP 拓扑变化 | 拓扑变化次数/分钟 超阈值 | `display stp` |
| D3 | 根桥变化 | 根桥 ID / 根端口 发生变化 | `display stp` |
| D4 | 广播 / 组播风暴 | 广播 + 组播包速率 超阈值 | `display interface` |
| D5 | 接口错包增长 | CRC / input error 每分钟增量 超阈值 | `display interface [brief]` |
| D6 | 链路抖动 | 每小时 up/down 次数 超阈值 | `display interface` |
| D7 | 厂商日志关键字 | 日志事件名映射 | `display logbuffer` / `display alarm active` |
| D10 | 光模块劣化 | 收光功率过低 / 两轮掉 >3 dB / 模块告警 | `display interface` |
| D11 | 温度 | 超阈值或上升过快 | `display temperature` |
| D12 | 电源 / 部件 | 有部件非 `Normal`；正常数在减少 | `display device` |
| D13 | 同设备 MAC 多端口 | 同 MAC + 同 VLAN 出现在 ≥2 个非聚合端口 | `display mac-address` |
| D8 * | BPDU 异常 | BPDU 速率异常；收到自身桥 ID = 自环 | `display stp interface` |
| D9 * | 跨设备关联 | 同 MAC 同时出现在两台设备；TC 一起跳变 | 多设备对比 |

\* 深度检查，默认关闭。所有差分类检查都需要两轮采样（默认间隔 30 分钟）—— 单次快照看不出「还在涨」；单轮模式只覆盖关键字和绝对值类检查。

**规则集中在一个文件**：程序同目录的 `rules.yaml`（首次运行自动生成）—— 阈值 + 正则日志关键字，改完点「重新载入规则」，不用重打包。日志关键字写完整事件名（如 `MSTP/4/PORT_STATE_DISCARDING`），不要写零碎单词。

**已知局限**：单轮看不出增长；不支持的采集命令记为能力说明、不误报；华为解析器已完整实现，其它厂商拿到真实输出后再补；光功率在模块未知时以设备自报阈值为准。

---

## 📑 设备清单格式

**`devices.txt`**

```
# 格式：IP:用户名:密码:[类型]:"命令1,命令2,..."
# 类型可省略（linux/cisco/huawei/h3c/ruijie），默认 cisco；支持 # 注释行
192.0.2.1:admin:yourpass:cisco:"show version,show ip int brief"
192.0.2.2:root:yourpass:linux:"hostnamectl --static,uname -r"
192.0.2.3:admin:yourpass:huawei:"display version,display ip int brief"
```

**`devices.xlsx`**（推荐）—— 五列，第 1 行是表头：`IP | 用户名 | 密码 | 类型 | 命令（逗号或换行分隔）`。两个文件同时存在时，**优先读 xlsx**。

---

## 📏 异常检测阈值

| 设备类型 | 指标 | 阈值 | 来源 |
|---|---|---|---|
| Linux | CPU Load (5min) | > 4.0 | `uptime` |
| Linux | 磁盘使用率 | > 80% | `df -h` |
| Cisco / 锐捷 | CPU Utilization | > 80% | `show processes cpu sorted` |
| 华为 / H3C | CPU Usage | > 80% | `display cpu-usage` |
| 华为 / H3C | Memory Usage | > 80% | `display memory-usage` |

改 `v5/net_inspect_gui_v5.py` 里的 `ANOMALY_RULES` 表；环路告警阈值在 `rules.yaml`。

---

## ❓ 常见问题

**Q：老设备连不上（`no acceptable host key` / 算法不匹配）？**
老型号只支持 `ssh-rsa` 主机密钥和 sha1 kex。工具启动时会把这几种算法加回偏好列表，但**必须锁 `paramiko>=3.5,<4`** —— paramiko 4/5 把 `ssh-rsa` 实现整段删了。

**Q：网络设备输出被分页截断？**
工具会自动下发关分页命令：思科/锐捷 `terminal length 0`，华为/H3C `screen-length 0 temporary`。

**Q：报告 / 配置存哪了？**
桌面端存在程序（exe）同目录：`profiles.json` / `presets.json` / `backups/` / `reports/`（已修掉早期写到 `%TEMP%\_MEIxxxx` 的问题）。服务形态的数据目录跟随守护进程工作目录，见 [docs/LINUX_SERVICE.md](docs/LINUX_SERVICE.md) §5.3。

**Q：Web 控制台可以暴露到 localhost 之外吗？**
可以，但 `--host 0.0.0.0`（任何非回环绑定）**必须**给 token，否则守护进程拒绝启动。跨不可信网络请在前面套 TLS。

**Q：怎么重打包 exe / 跑测试？**
见 [开发与测试](#-开发与测试)。

---

## 📁 项目结构

```
network_A/
├── net_inspect_v6.py            # Studio 桌面应用（V6，Tkinter）
├── netinspect_service/          # Linux 服务化形态
│   ├── api.py                   # FastAPI 应用：REST + SSE、token 鉴权（netinspectd）
│   ├── tasks.py                 # 任务管理：运行 / 取消 / 进度事件
│   ├── engine.py                # V5 引擎的无头适配层
│   ├── cli.py                   # netinspect-cli（HTTP 客户端或 --local）
│   └── static/index.html        # 占位 Web 控制台
├── netinspect_secrets.py        # 凭据保险箱（DPAPI / Fernet）
├── netinspect_tests.py          # 连通性测试 + 配置基线逻辑
├── ring_panel.py                # 环路告警页（UI + 采样 + 离线分析）
├── ring_analyze.py              # 编排：解析 → 检查 → 聚合/导出
├── ring_rules.py                # 检查引擎（纯函数）
├── ring_parsers.py              # 各厂商输出解析器
├── v5/                          # V5 引擎 + 旧版 GUI（自包含，服务端复用）
├── rules.yaml                   # 环路阈值 + 日志关键字
├── tests/                       # pytest 测试集（服务、环路引擎、平台兼容等）
├── tools/                       # 开发辅助（如 ring_ui_smoke.py）
├── v4/, 巡检工具迭代/            # 旧版本快照，仅作参考
├── docs/                        # 使用指南、接口契约、Linux 服务化、交接书
├── packaging/netinspectd.service
├── examples/linux_inspect_cli.py
├── assets/                      # 截图
├── NetworkInspectionV6.spec     # PyInstaller spec（Studio，onefile）
├── NetworkInspectionV6-onedir.spec  # PyInstaller spec（Studio，onedir，推荐发布形态）
└── pyproject.toml
```

---

## 🛠️ 开发与测试

```bash
# 安装开发 + 服务依赖（pytest / ruff / openpyxl / PyYAML / fastapi / uvicorn / httpx）
python -m pip install -e ".[dev,service]"

# 跑测试
python -m pytest -q

# 静态检查（E9/F/B 门禁）
ruff check .

# 打包（Windows，推荐：onedir -> dist/Network Inspection Studio 6.6/）
python -m PyInstaller --clean --noconfirm NetworkInspectionV6-onedir.spec
# onefile 单 exe（部分机器上 bootloader 创建 %TEMP%\_MEIxxxx 失败会起不来）
python -m PyInstaller --clean --noconfirm NetworkInspectionV6.spec
cd v5 && python -m PyInstaller --clean --noconfirm NetworkInspectionV5.spec   # 旧版 V5
```

- CI：[`.github/workflows/ci.yml`](.github/workflows/ci.yml) —— pytest 在 Windows 与 Linux（xvfb + python3-tk）各跑一遍，ruff `E9/F/B` 门禁；[`.github/workflows/build.yml`](.github/workflows/build.yml) —— 打 tag 或手动触发 → V6 + V5 两个 exe artifact
- 版本号在**三处**（`pyproject.toml`、`net_inspect_v6.py::__version__`、`netinspect_service/__init__.py::__version__`），必须保持一致
- `tests/test_service.py` 覆盖任务管理生命周期、各类 runner（`FakeEngine`，不碰真实网络）、CLI 解析与 token 处理、守护进程 token 策略、API 鉴权 / SSE / 会话 cookie、报告导出（缺 fastapi 时自动跳过）

---

## 📄 许可与免责

个人 / 学习用途工具。**仅在你有权限访问的设备上使用** —— 巡检命令全部是只读查询，但运行前请确认已获授权。许可：**MIT**（[LICENSE](LICENSE)）。

**第三方组件**：`paramiko` / `openpyxl` / `PyYAML` / `cryptography`（非 Windows）/ 可选 `fastapi` + `uvicorn`，版权与许可归各自作者。工具对设备只发只读查询命令，不下发任何配置。

---

<div align="center">
<sub>MIT License · © 2026 Yata-Datacom · 网络巡检工作台</sub>
</div>
