<div align="center">

<img src="app_icon.ico" width="96" alt="网络巡检工作台" />

# 网络巡检工作台

**基于 SSH 的自动化网络设备 / 服务器巡检工具**：多厂商巡检、异常标红、配置备份、流量测试、安全核查、主动探测，以及**环路 / 健康告警**（环路特征、光衰、温度、电源）<br/>
<sub>[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**使用指南**](docs/USER_GUIDE.zh-CN.md)</sub>

<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/ci?style=for-the-badge&label=CI&color=5E81AC&logo=githubactions&logoColor=white" alt="CI" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/build?style=for-the-badge&label=Build%20EXE&color=5E81AC&logo=githubactions&logoColor=white" alt="Build EXE" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases"><img src="https://img.shields.io/github/v/release/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition?style=for-the-badge&color=5E81AC&label=Download" alt="Download" /></a>
<a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-5E81AC?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
<img src="https://img.shields.io/badge/platform-Windows%20%2F%20Linux-81A1C1?style=for-the-badge&logo=windows11&logoColor=white" alt="Platform: Windows / Linux" />
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-8FBCBB?style=for-the-badge" alt="License: MIT" /></a>

</div>

> 给网络运维与驻场工程师的 SSH 巡检工作台：一台 Windows 电脑、一份设备清单，就能把多厂商巡检、配置备份、流量测试和环路告警一次跑完。

<p align="center">
  <img src="assets/studio-v6-dashboard.png" width="920" alt="Network Inspection Studio 6.0" />
</p>

---

## ⬇️ 下载

**⬇️ 下载：** [Releases](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases) —— Windows 单文件 exe，免安装、无需 Python。

> 🆕 **v6.3.0 — 内置巡检方案库**：单机巡检页命令编辑区新增「内置方案」下拉，6 套场景模板一键载入——
> **硬件健康**（光模块 DOM/电源/风扇/温度）、**链路与拓扑**（STP/LLDP/MAC/聚合口）、**路由协议**（OSPF/BGP/VRRP-HSRP）、
> **安全基线**（SSH/ACL/SNMP/登录失败）、**服务与DHCP**、**Linux 深度巡检**（失败服务/inode/OOM/连接数）。
> 在 exe 同目录放 `inspect_templates.json` 即可自定义（同名方案覆盖内置）。

**v6.2.0** · [CHANGELOG](CHANGELOG.md) · [使用指南](docs/USER_GUIDE.zh-CN.md) · [开发与测试](#开发与测试--development--tests)

### 📖 文档

- [使用指南（中文）](docs/USER_GUIDE.zh-CN.md)
- [User guide (English)](docs/USER_GUIDE.md)
- [CHANGELOG](CHANGELOG.md)
- [前后端接口契约](docs/INTERFACE_CONTRACT.md) — 前端设计/集成必读（数据模型、能力清单、任务语义、安全红线）
- [Linux 服务化架构](docs/LINUX_SERVICE.md) — netinspectd 守护进程 / CLI / Web 控制台（仅 Linux 部署）

---

## 🧭 版本线

| 版本 | 定位 | 功能 |
|---|---|---|
| **V6** `net_inspect_v6.py` | **Studio（推荐）** | 深色顶栏 + 左侧工作区导航 + 总览；复用完整 V5 引擎 |
| **V5** `v5/net_inspect_gui_v5.py` | Legacy 全功能 | 巡检 + 配置备份 + 流量测试 + 安全核查 + 主动探测 + **环路告警（12 条判据，含跨设备关联）** |
| **V3** `net_inspect_gui.py` | Legacy 基础 | 同 V5 但环路判据为 10 条（无 BPDU 自环 / 跨设备关联）※ 主干源码，持续演进 |
| **V2** | 同事版 | 巡检 + 配置备份（无流量测试等重功能）；**源码不在本仓库** |

> V4（同事版 + 环路告警的裁剪版）为内部交付版本，不在本仓库公开。

---

## 🚨 故障视图（v5.2.0 新增 · 面向"不会数通的人"）

Ring Alert 页签的结果**默认显示「故障视图」**：不再是上百条散点告警，而是**几个故障**，
每个故障都直接回答操作员最关心的四件事：

```
❗ 故障 1｜二层环路（网络里有一根线接成了圈）   ← 先处理这个
──────────────────────────────────────────────
故障设备：192.0.2.10      置信度：高
涉及告警：4 条（D13×1、D4×1、D7×2）

【现象】
  · 涉及端口 10 个：XGE0/0/2、XGE0/0/3 …
  · 广播量最高约 7244 pps（正常应低于 1000）
  · 源头 MAC：0200-0000-0001   涉及 VLAN：1000
【判断】
  同一个 MAC 同时出现在这些端口上 → 这些端口之间被线路环接了。
【怎么处理】
  先拔掉 **XGE0/0/3** 的网线，等 1 分钟看广播量有没有降下来
  若没降，继续依次拔 XGE0/0/4、0/0/5 …
  降下来的那一根就是环路的接入点；顺着它找另一端（多半私接了台小交换机）
```

- **聚合**：同一设备的「多端口同速率广播 + 环路日志 + 同 MAC 多端口」→ 合成**一个**故障
- **根因打分**：同设备同 MAC 多端口(★★★) · 跨设备同 MAC(★★★) · 设备自检环路日志(★★★) ·
  多口同速率(★★) · MAC 漂移(★) → 排出"最可能的故障点"，第一条标「先处理这个」
- **单端口轻微广播**不会升级成故障，统一并入一条「终端广播异常（大概率不是环路）」
- 需要技术细节时，右上角切到「**告警明细**」看逐条证据（原表格视图不变）
- 导出的 HTML 报告同样**故障清单置顶 + 明细在下**

**新判据 D13｜同设备 MAC 多端口冲突**：同一 MAC（同 VLAN）出现在同一设备的 ≥2 个非聚合端口
→ 单轮即可判定，直接给出"哪两个口之间被环接了"（D4 也从“逐口各报”改为“环路组聚合”）。

**采样体检**：每次采样会逐条记录命令的字节数/行数/是否报错，用来区分
「命令没拿到数据（设备不支持/大表被截断）」与「拿到了但没发现环路」；页签提供**大表模式**（更大的静默窗口与超时）。

---

## 🆕 6.2 新变化

- **测试中心（新增）**：ICMP + TCP 22 + SSH 登录 + 可选冒烟命令；配置基线差异检查。
- **凭据保险箱**：连接档案口令使用 Windows DPAPI（当前用户）加密保存，不再明文落盘。
- **一键巡检**：在总览页加载设备清单后，直接启动全量批量巡检。
- **报告中心**：总览列出最近报告，双击打开，或一键打开报告目录。
- **Studio 外壳**：深蓝顶栏、左侧工作区导航、页面标题条和总览仪表板。
- **按任务拆分工作区**，不再是一排扁平页签；`Ctrl+1…9 / 0` 切换。
- **中文导航**和常用控件翻译，底层继续复用 V5 引擎。
- **V6 启动器** `net_inspect_v6.py`；V5 界面保留为 legacy 回退。
- 仓库采用干净历史，截图与示例全部使用合成数据。

## 🚀 快速开始

| 方式 | 做法 |
|------|------|
| 独立 exe（推荐） | 到 [Releases](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases) 下载，双击即用，无需装 Python |
| 源码运行 | `pip install "paramiko>=3.5,<4" openpyxl pyyaml` → `python net_inspect_v6.py` |
| 安装入口 | `pip install -e ".[excel,yaml]"` → `net-inspect` |
| 旧版 V5 | `python v5/net_inspect_gui_v5.py` |

设备清单放在程序同目录：`devices.xlsx`（推荐，五列）或 `devices.txt`，放好就能开跑。

> **隐私提醒：** 设备清单、`profiles.json`、`backups/`、`reports/` 和导出的 HTML/CSV 都包含敏感运维数据。
> 不要提交到公开仓库；本仓库截图全部使用合成演示数据。

## ✨ 特点

| | 特点 |
| :-- | :-- |
| 🔎 | **多厂商巡检** —— 华为 / H3C / Cisco / 锐捷 / Linux 一套流程跑通 |
| 🔴 | **异常标红** —— CPU / 内存 / 磁盘 / 接口超阈值自动标红 |
| 💾 | **配置备份** —— 批量备份 `running-config` / `current-configuration` |
| 🚦 | **流量测试** *(V5)* —— UDP / ICMP / TCP / TCP-SYN 压测 + 内置 TCP 接收端 |
| 🛡️ | **安全核查** *(V5)* —— DHCP snooping / DAI / DNS / 端口隔离 / 端口安全 只读核查 |
| 📡 | **主动探测** *(V5)* —— ICMP / DNS / DHCP / ARP / VLAN 探测，用于现场故障定位 |
| 🔁 | **环路告警** *(V5)* —— 两轮采样差分 + 原始证据行 + 置信度 + 建议动作 |
| 🚨 | **故障视图** *(v5.2.0)* —— 把上百条散点告警收敛成几个故障，直接给出处置步骤 |
| 📄 | **报告导出** —— HTML / CSV 报告，故障清单置顶 + 明细在下 |

## 📋 功能列表

| # | 功能 | 说明 |
|---|------|------|
| 1 | 单机巡检 | 连接单台设备，命令集可编辑 |
| 2 | 批量巡检 | 并行多设备 + 异常检测 + HTML/CSV 报告导出 |
| 3 | 配置备份 | 备份 `running-config` / `current-configuration` |
| 4 | 连接信息 | `profiles.json` 管理常用连接 |
| 5 | 异常检测 | CPU / 内存 / 磁盘超阈值自动标红 |
| 6 | 紧凑输出 | 仅保留关键指标行 |
| 7 | 快速巡检 | 仅核心命令（cpu/mem/alarm/device/stack） |
| 8 | 状态列 | 批量巡检实时 Running / OK / FAILED |
| 9 | Ping 预检 | SSH 前预检，不可达直接跳过 |
| 10 | 输出搜索 | 关键词高亮 + ↑↓ 跳转 + 匹配计数 |
| 11 | 异常跳转 | 「⚠ 上一异常 / 下一异常」直接跳，不用从头翻 |
| 12 | 预设方案 | 保存/加载自定义命令集 |
| 13 | 流量测试 *(V5)* | UDP / ICMP / TCP / TCP-SYN 压测 + 内置 TCP 接收端 |
| 14 | 安全核查 *(V5)* | DHCP snooping / DAI / DNS / 端口隔离 / 端口安全 只读核查 |
| 15 | 主动探测 *(V5)* | ICMP / DNS / DHCP / ARP / VLAN 探测，用于现场故障定位 |
| 16 | **环路告警** *(V5)* | **环路特征 + 硬件健康告警，见下节** |

## 🔁 环路告警页签（V5 新增）

把「环路 / 异常告警」做成巡检工具的一个页签：每条告警都带**原始证据行** + 置信度 +
建议动作 —— 宁可报“可疑”让人工判断，也不武断下结论。

**两种用法**

| 模式 | 说明 |
|------|------|
| **A. 在线两轮采样**（主力） | 工具自己连设备跑两遍（间隔可设，默认 30 分钟），**对两轮结果做差分**：只有这样才能看出“正在变化” |
| **B. 离线分析报告** | 选 1~2 份巡检导出的报告 CSV 分析；适合事后复盘、或没有设备访问权限时 |

**为什么必须两轮**：CRC 等计数器是**历史累计值**（可能是几年前留下的），单看一次快照
无法判断“是否还在恶化”。差分类判据（MAC 漂移、CRC 增长、广播速率、链路震荡、TC 增量）
**必须两轮**。单轮只能出关键字类（日志事件）和绝对值类（光功率越界、温度、组件状态）。

**检测项**

| 编号 | 名称 | 判据要点 | 数据来源 |
|---|---|---|---|
| D1 | MAC 漂移 | 同一 MAC+VLAN 两轮间换了端口 | `display mac-address` |
| D2 | STP 拓扑变化 | 每分钟 TC 增量超阈值（接入 5 / 汇聚 15 / 核心 30） | `display stp` |
| D3 | 根桥变更 | 根桥 ID / 根端口变化 | `display stp` |
| D4 | 广播/组播风暴 | 广播+组播包速率超阈值 | `display interface` |
| D5 | 接口误码增长 | CRC / 输入错误每分钟增量超阈值 | `display interface [brief]` |
| D6 | 链路震荡 | 每小时 up/down 次数超阈值 | `display interface` |
| D7 | 厂家日志关键字 | 日志事件名映射 | `display logbuffer` / `display alarm active` |
| D10 | 光衰 | 收光功率过低 / 两轮下降 > 3 dB / 模块自报越界 | `display interface`（Rx/Tx Power 行） |
| D11 | 温度 | 超阈值或快速升温 | `display temperature` |
| D12 | 电源 / 组件 | 任一组件状态非 `Normal`；正常数减少（冗余丢失） | `display device` |
| D8 * | BPDU 异常 | BPDU 速率异常；收到本机 Bridge ID 的 BPDU = **自环特征** | `display stp interface` |
| D9 * | 跨设备关联 | **同一 MAC 同时出现在两台设备**；多台设备同一窗口 TC 同时跳增 | 多设备比对 |

\* 深度检测项，默认不勾选。

**改规则只改一个文件**：程序同目录的 `rules.yaml`（首次运行自动生成）——阈值 + 日志关键字。
改完点页签里的「重新加载规则」即时生效，**不用重新打包**。

> ⚠️ 关键字是**正则**（大小写不敏感）。**不要用裸词**：`Alarm` 会命中健康设备日志里的
> `alarmID=0x…`（实测误报 256 次）。要写**完整事件名**，如 `MSTP/4/PORT_STATE_DISCARDING`、
> `MAC/4/MAC_MOVE`。
>
> 找事件名的方法：抓一段日志，用正则 `%%\d+([A-Za-z0-9_]+)/(\d)/([A-Za-z0-9_()\-]+)` 统计。
> 量大但每个健康设备都有的（如用户侧上下线）属噪声，不要收。

**结果区**：告警表红=高危 / 橙=一般 / 黄=提示；双击看完整证据 + 建议；
「⚠ 上一异常 / 下一异常」快速跳转；支持级别筛选 + 关键字搜索；导出 HTML/CSV 可自选路径。

**已知限制**
1. 单轮看不出“正在增长”，要判断是否恶化必须两轮。
2. 设备可能不支持某些命令（例如某些 BRAS 上 `display transceiver` / `display temperature`
   会报 `Unrecognized command`）→ 程序记入「检测能力提示」，**不会误报告警**。
3. 日志关键字会命中例行事件（链路 up/down 等），所以必须看证据行判断，别只看红点。
4. 光功率优先采用设备自报的告警门限；模块型号未知时只信趋势。
5. 解析器目前**完整实现华为**；其他厂商命令能跑但会记入「检测能力提示」，拿到真实输出后可扩展。

## ⌨️ 快捷键

| 快捷键 | 作用 |
|--------|------|
| **Enter** | Single Host 输入框内按 → 启动单机巡检 |
| **Ctrl+Enter** | 根据当前标签页启动对应操作 |
| **Esc** | 停止所有正在执行的任务 |

## 🔍 输出区搜索

在输出区上方搜索栏输入关键词：所有匹配**黄色**高亮；**Enter** / **↓** 下一个，
**↑** 上一个；当前项**橙色**；右侧显示匹配数量（如 `15 match(es)`）。

## 📏 异常检测规则

| 设备类型 | 检测指标 | 阈值 | 来源 |
|----------|---------|------|------|
| Linux | CPU Load (5min) | > 4.0 | `uptime` |
| Linux | 磁盘使用率 | > 80% | `df -h` |
| Cisco | CPU 5sec Utilization | > 80% | `show processes cpu sorted` |
| Huawei | CPU Usage | > 80% | `display cpu-usage` |
| Huawei | Memory Usage | > 80% | `display memory-usage` |

## 📑 设备列表格式

**`devices.txt`**（向后兼容）
```
# 格式: IP:用户名:密码:[类型]:"命令1,命令2,..."
# 类型可选 (linux/cisco/huawei/h3c/ruijie)，默认 cisco；支持 # 注释行
192.0.2.1:admin:yourpass:cisco:"show version,show ip int brief"
192.0.2.2:root:yourpass:linux:"hostnamectl --static,uname -r"
192.0.2.3:admin:yourpass:huawei:"display version,display ip int brief"
```

**`devices.xlsx`**（推荐，方便复制粘贴）——五列，第 1 行表头：

| A | B | C | D | E |
|---|---|---|---|---|
| IP | 用户名 | 密码 | 类型 | 命令（逗号或换行分隔）|

> 同目录同时存在两种文件时，**优先读 xlsx**。批量页有「→ Excel」按钮可把
> 现有 txt 一键转成带样式的 xlsx。

## 🗂️ 标签页说明

| 页签 | 说明 |
|---|---|
| **Single Host** | 单机巡检：异常检测 / 紧凑输出 / 快速巡检 / Ping 预检 均可勾选 |
| **Batch Inspection** | 批量巡检：并发 1~10（默认 3）；Status 列 `---` → `Running...` → `OK` / `UNREACHABLE` / `FAILED` / `WARNING`；异常统计按设备分组显示 |
| **Config Backup** | 备份配置到 `backups/<类型>/<IP>/<IP>_<时间>.cfg`；Linux 设备不参与 |
| **Profiles** | 连接信息管理，Save 后单机页下拉框可用 |
| **Traffic Test** *(V5)* | UDP / ICMP / TCP / TCP-SYN 压测 + 内置接收端。⚠ `rate=0` 为不限速全速发（实测单线程约 9.7 万包/秒），**别在本机/环回开 0** |
| **Security Test** *(V5)* | 只读核查：DHCP snooping / DAI / DNS / 端口隔离 / 端口安全，给修复建议，不下发任何配置 |
| **Active Test** *(V5)* | ICMP / DNS / DHCP / ARP / VLAN 主动探测，用于现场定位间歇性故障 |
| **Ring Alert** *(V5)* | 环路 / 健康告警（见上节） |

## ❓ 常见问题

**Q: 华为设备报 "SSH session not active"？**
已修复，Cisco/Huawei 使用 `invoke_shell()` 交互式通道。

**Q: 网络设备输出被截断/分页？**
自动发送禁用分页命令：Cisco/Ruijie `terminal length 0`，Huawei/H3C `screen-length 0 temporary`。

**Q: 老设备连不上（`no acceptable host key` / 算法不匹配）？**
老型号只提供 `ssh-rsa` host key 与 sha1 kex。本工具已在启动时把这些算法加回偏好列表；
**打包/运行请用 paramiko 3.5.x**（paramiko 4/5 已彻底移除 `ssh-rsa` 实现，加回偏好也无效）。

**Q: 批量巡检速度慢？**
把并发数调到 5~10（批量页）。

**Q: 报告/配置怎么找不到了？**
程序把 `profiles.json` / `presets.json` / `backups/` / `reports/` 写在**程序（exe）同目录**——
打包成单文件 exe 时，`__file__` 指向临时解包目录，早期版本曾因此落在 `%TEMP%\_MEIxxxx`（重启即丢），已修复。

**Q: 环路告警「A. 在线两轮采样」跑完没告警，怎么区分"真没问题"和"根本没连上"？**
看结果页的**状态栏**，它会写「数据：第1轮 x/y 台有数据；第2轮 x/y 台有数据」——
两轮都跑到了、且都有数据，说明采样本身正常（没告警 = 两轮之间没有变化，是好事）。
若某一轮是 `0 台有数据`，弹窗会直接列出失败原因（连接超时 / 认证失败 / 命令不被该平台支持）。
单轮快照与两轮差分的提示文案是**分开**的，不会再出现"明明跑了两轮却说单轮"的误导。

> 修复记录（2026-09-17）：早期版本调用巡检工具的 SSH 帮助函数时**漏传 `client` 参数**
> （把"就地连接、返回 None"的 `_ssh_connect` 当成返回连接对象用），导致**每台设备都连接
> 失败**、两轮均为空数据，并且无论几轮都提示"单轮时看不出…"。现改为：
> `_create_ssh_client()` → `_ssh_connect(client, host, 22, user, pwd, timeout=…)` →
> `_run_commands_via_shell(client, devtype, {标题: 命令})`（关分页与老设备算法降级由后者内部处理）。

**Q: 如何修改异常阈值？**
改 `net_inspect_gui.py` 里的 `ANOMALY_RULES`；环路告警的阈值改 `rules.yaml`（不用重打包）。

**Q: 如何重新打包 exe？**
```bash
# V5（个人版）
../.venv-build/Scripts/python -m PyInstaller --clean --noconfirm NetworkInspectionV5.spec
# 旧版（V3）
pyinstaller --noconfirm NetworkInspectionV3.spec
```
打包前先关掉正在运行的 exe（文件被占用会失败）。

## 📁 项目结构

```
network_A/
├── net_inspect_gui.py          # V3 主程序（主干源码）
├── ring_panel.py               # 环路告警页签（界面 + 在线两轮采样 + 离线分析）
├── ring_analyze.py             # 编排层：解析 → 跑判据 → 汇总/导出
├── ring_rules.py               # 判据引擎（12 条规则，纯函数，厂商无关）
├── ring_parsers.py             # 解析层：各厂商命令输出 → 结构化数据
├── rules.yaml                  # 阈值 + 日志关键字（可自行扩展）
├── test_ring_rules.py          # 判据引擎回归测试
├── v5/                         # V5 个人版（自包含：主程序 + 上述模块 + README）
├── 启动巡检工具.bat             # 源码启动脚本
├── NetworkInspectionV3.spec    # 打包配置
└── 环路检测-规则清单.md          # 判据规格书（命令 / 阈值 / 误报场景）
```

---

## 📄 许可与免责声明

本工具供个人 / 教学用途：请只在你**已获授权**的设备上使用；所有巡检命令都是只读查询，
但**运行前请务必确认授权**。许可证为 **MIT**（见 [LICENSE](LICENSE)）。

**第三方组件：** 运行依赖 `paramiko` / `openpyxl` / `PyYAML`（见 `pyproject.toml`），
各自版权与许可归其作者所有；对设备执行的命令均为只读查询，工具不下发任何配置。

---

<a id="开发与测试--development--tests"></a>

## 🛠️ 开发与测试

```bash
# 安装（含开发依赖：pytest / ruff / openpyxl / PyYAML）
python -m pip install -e ".[dev]"

# 跑测试（判据引擎 12 条规则、解析层、编排层两轮差分、v5 镜像一致性）
python -m pytest -q

# 静态检查
ruff check .

# 打包 exe（Windows；V5 需要在 v5/ 目录里执行）
python -m PyInstaller --clean --noconfirm NetworkInspectionV3.spec
cd v5 && python -m PyInstaller --clean --noconfirm NetworkInspectionV5.spec
```

- 装好后也可用命令入口启动：`net-inspect`
- ⚠️ **依赖必须锁 `paramiko>=3.5,<4`**：老设备只支持 `ssh-rsa`，paramiko 4/5 已移除该实现
- 环路告警的阈值/关键字改 `rules.yaml`（不用重打包）；检测逻辑在 `ring_rules.py`
- CI：`.github/workflows/ci.yml`（Windows / Linux 各跑一遍 pytest，Linux 走 xvfb 无头；ruff 门禁 `E9/F/B`）；
  `.github/workflows/build.yml`（打 tag 或手动触发 → V3/V5 两个 exe artifact）
- 版本号在 `pyproject.toml` 与 `net_inspect_gui.__version__` **两处**，必须保持一致

---

<div align="center">
<sub>MIT License · © 2026 Yata-Datacom · 网络巡检工作台</sub>
</div>
