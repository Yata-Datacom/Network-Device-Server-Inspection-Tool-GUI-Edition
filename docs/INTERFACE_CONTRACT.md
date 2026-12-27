# 前后端接口契约 / Frontend–Backend Interface Contract

**项目**：Network Inspection Studio（SSH 网络设备/服务器巡检工具）
**版本基线**：v6.4.0（2026-12-27）
**读者**：前端设计者（人类或 AI，如 MiniMax）与后端集成者
**语言**：中文（字段名/代码标识符保留英文）

> 这份文档回答一个问题：**前端应该照着什么来设计，才能和现有后端严丝合缝地集成？**
> 它与前端形态无关——无论做 Web 界面（HTTP/WebSocket 调后端能力）还是重做
> Tkinter 桌面界面，下面的数据模型、能力清单、任务语义、错误约定都直接适用。
>
> 设计原则：**契约稳定、实现解耦**。前后端之间靠这份文档约定的数据结构与
> 能力签名对接，各自独立演进；契约变更走 §11 的变更约定，不允许悄悄改字段。

---

## 目录

1. [系统架构速览](#1-系统架构速览)
2. [核心概念与设备类型](#2-核心概念与设备类型)
3. [数据模型契约](#3-数据模型契约)
4. [能力清单（Capability Map）](#4-能力清单capability-map)
5. [任务生命周期、进度与取消](#5-任务生命周期进度与取消)
6. [文件与目录约定](#6-文件与目录约定)
7. [错误与状态词表](#7-错误与状态词表)
8. [安全红线（前端必须遵守）](#8-安全红线前端必须遵守)
9. [前端设计建议](#9-前端设计建议)
10. [集成验收清单](#10-集成验收清单)
11. [契约变更约定](#11-契约变更约定)
12. [附录 A：代码锚点](#附录-a代码锚点) · [附录 B：环境与版本](#附录-b环境与版本)

---

## 1. 系统架构速览

```
┌────────────────────────────────────────────────────────────┐
│  前端（待设计）：Web UI 或 桌面 UI 重做                       │
│  —— 只通过 §4 的能力 + §3 的数据模型与后端交互 ——              │
├────────────────────────────────────────────────────────────┤
│  UI 外壳  net_inspect_v6.py（V6 Studio：10 个工作区/总览）    │
├────────────────────────────────────────────────────────────┤
│  巡检引擎  v5/net_inspect_gui_v5.py（V5：SSH/巡检/备份/       │
│            流量/安全核查/主动探测/报告/异常检测）               │
│  测试中心  netinspect_tests.py（连通性 + 配置基线）            │
│  环路引擎  ring_rules / ring_parsers / ring_analyze /         │
│            ring_events / ring_panel（判据/解析/编排/故障卡）   │
│  凭据保险箱 netinspect_secrets.py（DPAPI / Fernet / 明文降级） │
├────────────────────────────────────────────────────────────┤
│  数据文件（全部落在程序旁 BASE_DIR）：profiles.json、           │
│  presets.json、rules.yaml、devices.txt/xlsx、baselines/、     │
│  backups/、reports/（见 §6）                                  │
└────────────────────────────────────────────────────────────┘
```

关键技术事实（影响前端设计）：

- **单机工具，无服务端**。所有能力在运行它的那台机器上执行；做成 Web 前端时，
  需要一个本地服务层（如 FastAPI）把 §4 的能力包装成端点——服务层是薄包装，
  不复制业务逻辑。
- **SSH 客户端 = paramiko，版本锁死 `>=3.5,<4`**（老设备只有 ssh-rsa/sha1，
  paramiko 4/5 已移除）。前端无关，但集成者不要升级依赖。
- **执行模型 = 工作线程 + 队列 + 主线程轮询（100ms）**。所有耗时操作都在后台
  线程跑，通过队列发进度事件；取消靠 `threading.Event`（stop_event）。
  Web 化时映射为：任务表 + SSE/WebSocket 进度流（见 §5）。
- **跨平台**：Windows 为主，Linux 自 v6.4.0 起支持（网关探测/ping/MAC/ARP/
  凭据保险箱均有平台分支）。前端不要假设任何 Windows 专有行为。

## 2. 核心概念与设备类型

| 概念 | 含义 |
|---|---|
| 设备（Device） | 一台被巡检的网络设备/服务器，由 IP + 凭据 + 类型 + 命令集描述 |
| 设备类型（devtype） | `huawei` / `h3c` / `ruijie` / `cisco` / `linux`（内部 key，小写）；输入别名由 `normalize_devtype()` 归一 |
| 命令预设（Preset） | 一组「标题 → 命令」的命名集合，存 `presets.json` |
| 内置方案（Template） | 6 套场景化命令模板 × 5 厂商（硬件健康/链路与拓扑/路由协议/安全基线/服务与DHCP/Linux深度巡检），可被同目录 `inspect_templates.json` 同名覆盖 |
| 巡检（Inspection） | 登录设备 → 逐条执行命令 → 收集输出 → 异常检测 |
| 异常告警（Anomaly） | 指标超阈值（CPU/内存/磁盘…），见 `AnomalyAlert` |
| 环路告警（Ring Alert） | D1~D13 判据（MAC 漂移/广播风暴/CRC 增长/光功率…），两轮采样差分是核心 |
| 故障事件（Fault） | 把散点告警聚合成「一个故障」：现象/判断/处理步骤（故障视图，默认展示层） |
| 基线（Baseline） | 设备 running-config 快照，存 `baselines/`，用于变更比对 |
| 报告（Report） | 巡检结果导出：HTML / CSV / Excel；环路结果：HTML / CSV |

## 3. 数据模型契约

> 以下 JSON 结构是前后端交换数据的**唯一事实来源**。字段名即代码中的 key，
> 已对照源码核实（锚点见附录 A）。「必填」指集成层必须提供/保证。

### 3.1 DeviceEntry 设备条目

设备清单（txt/xlsx）解析后的内存结构。源码中是 5 元组
`(host, devtype, user, pwd, cmds)`，集成层建议序列化为对象：

```json
{
  "host": "192.0.2.1",            // 必填，IP 或主机名
  "devtype": "huawei",            // 必填，见 §2 类型表
  "user": "admin",                // 必填
  "password": "…",                // 必填（内存态）；离开内存前必须过 vault.protect()，见 §8
  "commands": ["display version", "display cpu-usage"]   // 命令字符串列表；可为空（用预设/模板补）
}
```

清单文件格式（用户侧输入，前端若做清单管理需兼容）：

- `devices.txt`：`IP:user:password:[type]:"command1,command2,..."`，`#` 注释行，
  type 可缺省（默认 cisco）；
- `devices.xlsx`（推荐）：5 列 `IP | Username | Password | Type | Commands`，
  首行表头；**两文件同时存在时 xlsx 优先**。
- 解析返回 `(devices, error_lines)`：坏行进 error_lines 并忽略，不中断整体加载。

### 3.2 Profile 连接档案（profiles.json）

```json
{
  "name": "核心交换机A",     // 必填，显示名
  "host": "192.0.2.1",      // 必填
  "port": 22,               // 必填，默认 22
  "user": "admin",          // 必填
  "password": "dpapi:1:…",  // 必填，**加密 token**（三种前缀见下），永不是明文
  "devtype": "huawei"       // 必填
}
```

密码 token 三种层级（`netinspect_secrets.protect()` 按平台自动选择）：

| 前缀 | 层级 | 平台 |
|---|---|---|
| `dpapi:1:` | Windows DPAPI（当前用户） | 仅 Windows |
| `file:1:` | Fernet + 本机密钥文件（`~/.config/network_inspection_studio/vault.key`，0600） | 非 Windows（需 `cryptography`） |
| `plain:1:` | base64 降级（**UI 必须标注「明文降级」**） | 前两者都不可用时 |

`unprotect()` 解不开时返回空串 `""`（不抛异常）——前端应把空密码解释为
「需要重新输入」，而不是报错崩溃。

### 3.3 Preset 命令预设（presets.json）

```json
{
  "presets": [
    {
      "name": "日常快检",          // 必填，唯一（重名覆盖）
      "devtype": "huawei",        // 可选，关联厂商（下拉过滤用）
      "cmds": {                   // 必填，标题 → 命令
        "Version": "display version",
        "CPU": "display cpu-usage"
      }
    }
  ]
}
```

### 3.4 InspectionTemplate 内置方案（inspect_templates.json 可选覆盖）

```json
{
  "templates": {
    "硬件健康": {
      "desc": "光模块 DOM / 电源 / 风扇 / 温度 / 活跃告警",
      "commands": {
        "huawei": { "光模块诊断": "display transceiver diagnosis" },
        "cisco":  { "光模块诊断": "show interfaces transceiver" }
      }
    }
  }
}
```

同名方案整体覆盖内置；文件损坏时静默回退内置（前端无需处理错误分支）。

### 3.5 InspectionResult 巡检结果（核心模型）

引擎内部是 5 元组 `(host, devtype, status, cmds_output, alerts_list)`，
集成层序列化为：

```json
{
  "host": "192.0.2.1",
  "devtype": "huawei",
  "status": "OK",                  // 词表见 §7.1
  "cmds_output": [                // 每执行的一条命令
    { "title": "Display Version", "output": "<SW-1> display version\n…" }
  ],
  "alerts": [                     // AnomalyAlert 列表，见 3.6；无异常为 []
  ]
}
```

### 3.6 AnomalyAlert 异常告警

```json
{
  "metric": "CPU Usage",          // 指标名
  "value": 92.0,                 // 实测值（float）
  "threshold": 80,               // 阈值
  "unit": "%",                   // 单位（可为空串）
  "desc": "CPU 利用率超过 80%",   // 人类可读描述（中英双语）
  "severity": "critical",        // critical | warning（见 §7.4）
  "source": "Display CPU Usage"  // 来源命令标题
}
```

当前内置阈值（`ANOMALY_RULES`，只读参考）：Linux 5min 负载 > 4.0（warning）、
Linux 磁盘 > 80%（critical）、Cisco/Huawei CPU > 80%、Huawei 内存 > 80%（均 critical）。

### 3.7 RingSample 环路采样数据（判据引擎输入契约）

`ring_rules.py` 的输入契约（厂商差异已被解析器隔离，**判据引擎完全厂商无关**）：

```json
{
  "device": "192.0.2.1",
  "vendor": "huawei",             // huawei|h3c|ruijie|cisco|linux|unknown
  "device_class": "core",         // core|aggregation|access（决定阈值档）
  "ts": 1789000000,               // 采样时间戳（秒）
  "interfaces": [
    { "name": "GE0/0/1", "bcast": 12345, "mcast": 100, "crc": 12,
      "input_err": 3, "up_down": 0,
      "rx_power": -15.2, "tx_power": -2.1 }
  ],
  "macs": [ { "mac": "aabb.ccdd.eeff", "vlan": 10, "port": "GE0/0/2", "type": "dynamic" } ],
  "stp": { "tc_count": 12, "root_id": "32768.aabb.ccdd.eeff", "root_port": "GE0/0/1",
           "local_bridge_id": "32768.1111.2222.3333", "bpdu_in": 100, "bpdu_out": 120 },
  "power": [ { "id": "PWR1", "status": "Normal" } ],
  "temperatures": [ { "sensor": "Slot1", "value": 45 } ],
  "logs": [ "原始日志行（关键字映射用）" ]
}
```

字段可缺省（解析器拿不到就不填），判据引擎对缺省字段静默跳过、不误报。

### 3.8 RingAlert 环路告警

```json
{
  "rule_id": "D1",                // D1~D13，见《环路检测-规则清单.md》
  "signal": "MAC_FLAPPING",       // 信号名（D7 时为日志事件名）
  "severity": "high",             // high|medium|low（§7.4）
  "confidence": "high",           // high|medium|low
  "device": "192.0.2.10",
  "interface": "XGE0/0/3",        // 可空
  "evidence": "原始证据文本",      // 必填——每条告警必须带证据，宁可疑勿武断
  "delta": 2, "threshold": 1,     // 差分判据的实测增量/阈值（可空）
  "advice": "建议动作"
  // 按规则附加：mac / vlan / ports[] / grouped / port_count 等（前端按存在性渲染）
}
```

### 3.9 Fault 故障事件（故障视图，默认展示层）

`ring_events.build_faults(alerts)` 的输出，按 严重度→分数 排序：

```json
{
  "kind": "loop",                 // loop|loop_cross|storm|storm_single|mild|log|stp|hardware…
  "title": "二层环路（某处被误接成环）",
  "severity": "high", "confidence": "high", "score": 78,   // score 0~100
  "device": "192.0.2.10",         // 主故障设备
  "devices": ["192.0.2.10", "192.0.2.11"],   // 涉及的全部设备
  "macs": ["0200-0000-0001"], "vlans": [1000], "ports": ["XGE0/0/2", "XGE0/0/3"],
  "counts": { "D13": 1, "D4": 1, "D7": 2 },   // 归并进来的告警按规则计数
  "summary": "一句话现象",
  "symptoms": [ "看到的（人话）" ],
  "cause": "判断（根因）",
  "steps": [ "怎么处理（≤3 步，含先拔哪个口）" ],
  "alerts": [ /* 归并进来的 RingAlert 原始列表 */ ]
}
```

第一条故障标「先处理这个」（根因打分最高者）。**前端默认展示故障视图，
技术明细（告警表）作为二级视图**——这是 v5.2.0 起的既定产品决策。

### 3.10 ConnectivityResult 连通性测试结果

```json
{
  "host": "192.0.2.1",
  "type": "huawei",
  "ping": "1ms",                  // "…ms" | "通" | "不通"
  "tcp": "通",                   // 通|不通（TCP 22）
  "ssh": "成功",                  // 成功|失败|未测
  "ms": "1.2s",                  // 总耗时
  "result": "通过",               // 词表见 §7.2
  "detail": "证据/错误（≤160 字符）"
}
```

### 3.11 BaselineResult 配置基线比对结果

```json
{
  "host": "192.0.2.1",
  "type": "huawei",
  "status": "已变更",              // 新基线|一致|已变更|失败|跳过（§7.3）
  "added": 12, "deleted": 3,     // 新增/删除行数（失败/跳过时为空）
  "baseline": "2026-12-01 08:00", // 基线文件时间（无基线为空）
  "detail": "sha256 ab12cd34…"   // 当前配置哈希前 12 位 / 错误信息
}
```

基线文件：`baselines/<host 安全化>.cfg`（`/ \ : * ? 空格` → `_`）。
linux 类型不做基线（status=跳过）。

### 3.12 GatewayOption 网关选项

```json
{ "display": "192.168.1.1  (WLAN)", "ip": "192.168.1.1" }
```

`detect_gateways()` 输出（Windows PowerShell / Linux `ip -4 route`），供流量测试页
自动填充「目标网关」。无默认路由/命令缺失时返回 `[]`（前端显示空态，不报错）。

## 4. 能力清单（Capability Map）

> 每项能力 = 前端可调用的一次「操作」。做成 Web API 时一项能力对应一个端点；
> 桌面重做时直接调对应函数/面板。「代码锚点」是现有实现位置，供集成核对。
> ⏻ = 长任务（后台线程，见 §5）；✂ = 可取消。
>
> **Linux 服务化部署**：本清单的 P0 子集（连通性/单机/批量/备份/基线 + 档案/
> 预设/模板/报告/网关等本地操作）已由 `netinspectd` 暴露为 HTTP 端点（SSE 进度
> 流），见 `docs/LINUX_SERVICE.md`；数据模型与词表仍以本文档为单一事实来源。

| # | 能力 | 输入 | 输出 | 长任务 | 代码锚点 |
|---|---|---|---|---|---|
| 1 | 加载设备清单 | 文件路径 | `DeviceEntry[]` + 忽略行 | | `_parse_device_file` / `_parse_device_excel`（v5） |
| 2 | 单机巡检 | 1 台 DeviceEntry + 命令集（标题→命令） | `InspectionResult` | ⏻✂ | v5 单机流程：`_create_ssh_client`→`_ssh_connect`→`_run_commands_via_shell`→`detect_anomalies` |
| 3 | 批量巡检 | DeviceEntry[] + 并发数(1~10，默认3) + 选项 | `InspectionResult[]` + 逐台状态事件 | ⏻✂ | v5 批量（ThreadPoolExecutor）；选项：异常检测/紧凑输出/快速巡检/ping 预检 |
| 4 | 一键巡检 | 设备清单路径 | 同批量巡检 | ⏻✂ | v6 `quick_inspect`（加载→全选→启动批量） |
| 5 | 配置备份 | DeviceEntry[]（linux 自动排除） | `backups/<类型>/<IP>/<IP>_<时间>.cfg` | ⏻✂ | v5 备份流程 |
| 6 | 连通性测试 | DeviceEntry[] + 可选冒烟命令 | `ConnectivityResult[]`（可导出 CSV） | ⏻✂ | `netinspect_tests.TestCenter`（ICMP+TCP22+SSH） |
| 7 | 配置基线检查 | DeviceEntry[] | `BaselineResult[]`；可「保存为基线」 | ⏻✂ | `netinspect_tests`（`baseline_compare`/`config_hash`） |
| 8 | 流量测试（发送） | 模式 udp/icmp/tcp/tcp-syn + 目标 + 端口 + 速率 + 时长 | 统计（发包/收包/丢包/速率） | ⏻✂ | `TrafficGenerator` + `Stats`（v5） |
| 9 | 流量测试（接收） | 监听端口 | 收到的流量统计 | ⏻✂ | `TCPServer`（v5） |
| 10 | 安全核查 | DeviceEntry[] | 逐项判定（DHCP snooping/DAI/DNS/端口隔离/端口安全）+ 修复建议，**只读不推配置** | ⏻✂ | `judge_security_item` + `SecurityTestPanel`（v5） |
| 11 | 主动探测 | 探测类型 icmp/dns/dhcp/arp/vlan + 参数 | 探测结果（时延/应答/证据） | ⏻✂ | `icmp_ping` / `dns_probe` / `dhcp_probe` / `arp_probe` / `vlan_probe`（v5） |
| 12 | 环路告警·在线两轮采样 | DeviceEntry[] + 命令集 + 采样间隔（默认30分钟） + 勾选判据 | `RingAlert[]` → `Fault[]`（两轮差分） | ⏻✂ | `RingAlertPanel`（ring_panel）→ `analyze_samples` → `build_faults` |
| 13 | 环路告警·离线分析 | 1~2 份报告 CSV 路径 | 同上（单轮=关键字+绝对值类判据） | | `analyze_reports`（ring_analyze） |
| 14 | 导出巡检报告 | `InspectionResult[]` + 格式 html/csv/xlsx + 路径 | 报告文件路径 | | `generate_html_report` / `generate_csv_report` / `generate_excel_report` |
| 15 | 导出环路结果 | 分析结果 + html/csv + 路径 | 报告文件路径 | | `alerts_to_html` / `alerts_to_csv`（ring_analyze） |
| 16 | 档案 CRUD | Profile 对象 | profiles.json 落盘（密码加密） | | v6 `_load_profiles` / `_write_profiles` + vault |
| 17 | 预设 CRUD | Preset 对象 | presets.json 落盘 | | v5 `_load_presets` / `_save_presets` |
| 18 | 载入内置方案 | 方案名 + devtype | 命令集（标题→命令） | | `load_inspect_templates`（v5） |
| 19 | 规则加载/重载 | （无/文件路径） | 阈值+关键字规则表 | | `ring_rules.load_rules` / `default_rules_path`；UI「重新加载规则」 |
| 20 | 网关探测 | （无） | `GatewayOption[]` | | `detect_gateways`（v5，跨平台） |
| 21 | 端口串解析 | 端口字符串（`8080` / `80-90` / `80,443` / `100-1000:50`） | 端口列表 + 描述 | | `parse_ports`（v5） |
| 22 | 报告中心 | （无） | reports/ 最近报告列表；双击打开；打开目录 | | v6 总览页 |
| 23 | 端口连通快查 | host + port | (bool, 耗时/错误) | | `tcp_check`（netinspect_tests） |

**通用 SSH 执行原语**（集成层会反复用到，行为必须保持一致）：

- `_run_commands_via_shell(client, devtype, {标题: 命令}, timeout)` → `{标题: 输出文本}`。
  内部自动处理：关分页（cisco/ruijie `terminal length 0`、huawei/h3c
  `screen-length 0 temporary`）、老设备算法降级重试、**提示符识别提前收工**
  （认出 `<SW-1>` / `[SW-1]` 即结束，不等静默窗口）、通道 `finally` 必关。
- 瞬时故障（通道被拒/被掐/超时）自动**换连接重试一次**；认证失败等确定性错误不重试。

## 5. 任务生命周期、进度与取消

### 5.1 状态机

```
pending → running → ok | failed | unreachable | warning | cancelled
            │
            └─（批量：逐台产生上述终态；整体终态 = 全部台终态后）
```

### 5.2 事件模型（现有队列模式的契约化）

现有实现：worker 线程 `queue.put((kind, data))`，UI 每 100ms 排空。
kind 词表（已存在的）：`line`（输出行）、`conn`/`conn_done`（连通性）、
`base`/`base_done`（基线）、批量状态更新。集成层统一为：

```json
{
  "task_id": "b3f1…",            // 任务唯一 ID
  "kind": "task|device|log|done",
  "device": "192.0.2.1",         // device/log 类事件带
  "state": "running|ok|failed|unreachable|warning|cancelled",
  "detail": "人类可读进度/错误",
  "payload": { },                 // 结构化数据（如 ConnectivityResult）
  "ts": 1789000000.123
}
```

### 5.3 取消与超时

- **取消**：设置 stop_event；worker 在设备/命令边界检查，**当前命令跑完或超时才停**
  （不强杀 SSH）。取消后任务终态 `cancelled`，已完成设备的结果保留。
- **超时语义**：连接超时（默认数秒，测试中心 6~8s）、单命令超时、批量 ping 预检
  超时各自独立；前端展示「超时」而不是笼统失败。
- **并发上限**：批量巡检 1~10（默认 3）；同一台设备**不要并发连**（设备侧 VTY
  会话有限，且历史故障案例：双实例互抢会话）。前端如做「全部并行」按钮，
  实际并发仍受此上限约束。
- **两轮采样间隔**：环路在线采样默认 30 分钟（按**实际耗时**记录并展示，
  不是配置值）；前端必须展示真实间隔。

## 6. 文件与目录约定

全部数据文件落在 **BASE_DIR = 程序（exe/脚本）所在目录**（冻结打包时取 exe 目录，
不取临时解包目录——历史坑，勿回退）：

| 路径 | 内容 | 敏感 | git |
|---|---|---|---|
| `profiles.json` | 连接档案（密码=加密 token） | ★ | 忽略 |
| `presets.json` | 命令预设 | | 忽略 |
| `rules.yaml` | 环路阈值+日志关键字（首次运行自动释放默认） | | 跟踪 |
| `inspect_templates.json` | 用户内置方案覆盖（可选，放程序旁） | | 忽略 |
| `devices.txt` / `devices.xlsx` | 设备清单（xlsx 优先） | ★ | 忽略 |
| `baselines/<host>.cfg` | 配置基线（完整配置！） | ★★ | 忽略 |
| `backups/<类型>/<IP>/<IP>_<时间>.cfg` | 配置备份 | ★★ | 忽略 |
| `reports/` | 导出报告 | ★ | 忽略 |

报告命名与格式：

- 巡检报告：`report_YYYYmmdd_HHMMSS.{html,csv,xlsx}`；环路报告同名规则。
- 连通性导出：`connectivity_YYYYmmdd_HHMMSS.csv`。
- **CSV 一律 `utf-8-sig`（带 BOM）**——Excel 双击打开中文不乱码，勿改。
- 巡检 CSV 表头固定：`Device,Type,Status,Anomalies,Command,Output`
  （每命令一行，Anomalies 列为 `metric=value unit; …` 拼接文本）。
- HTML 报告自包含单文件（CSS 内联、无外部依赖、输出已转义 `& < >`），
  结构 = 汇总表（设备/类型/状态/异常数）+ 明细区（按设备分块，告警橙色高亮框 + 逐命令 `<pre>`）。
- Excel 报告两张表：Summary（有告警整行浅橙高亮）+ Details。

## 7. 错误与状态词表

### 7.1 巡检状态（批量状态列）

`---`（未开始）→ `Running...` → `OK` / `UNREACHABLE` / `FAILED` / `WARNING`。
WARNING = 连上了但有异常告警；UNREACHABLE = ping 预检不过或连接超时。

### 7.2 连通性测试结果

`待测` → `测试中` → `通过`（ICMP+TCP+SSH 全过）/ `SSH 失败` / `端口不通` / `不可达`。

### 7.3 基线比对结果

`新基线`（首次保存）/ `一致` / `已变更`（附新增/删除行数）/ `失败` / `跳过`（linux）。

### 7.4 严重度与配色映射（跨模块统一）

| 模块 | 词表 | 配色语义 |
|---|---|---|
| 环路告警/故障 | `high` / `medium` / `low`（高危/一般/提示） | 红 / 橙 / 黄 |
| 巡检异常 | `critical` / `warning` | 红 / 橙 |
| 连通性 | 通过=绿；SSH 失败/端口不通=橙；不可达=红 | |

前端配色沿用 §9 的设计令牌即可，**不要自创严重度词表**。

### 7.5 连接类错误（必须翻译成中文指导，勿直接抛异常文本）

引擎 `_friendly_conn_error()` 的既定分类（前端原样展示）：

| 底层错误 | 用户指导 |
|---|---|
| `Unable to open channel` | 密码是对的，是设备侧会话被占满——确认只开了一个巡检工具/等 30 秒再试 |
| 认证失败 | 账号或密码错误（不重试，避免撞库） |
| 连接超时 | 网络不通或设备 SSH 慢 |
| 端口拒绝 | 22 端口未开/被 ACL 拦 |

另有「能力提示」通道：命令不被设备支持（如 `Unrecognized command`）时记为
能力说明，**不算失败、不误报**，前端以中性色展示。

## 8. 安全红线（前端必须遵守）

1. **只读原则**：所有设备命令都是只读查询。前端**不得**提供「推送配置/下发命令」
   入口，哪怕看起来方便。
2. **口令永不回显明文**：任何列表/详情/API 响应中密码字段一律 `******` 或省略；
   写档案走 vault 加密；UI 编辑档案时密码框留空=不改。
3. **授权前置**：执行前确认操作者有设备访问授权（免责声明随附）；批量操作
   前展示设备数量与目标清单让人确认。
4. **敏感数据不出仓**：profiles/baselines/backups/reports/devices 清单不进公开
   仓库、不进日志、不进错误消息、不进截图。
5. **流量压测警示**：`rate=0` = 全速发包（单线程约 9.7 万包/秒）——前端在
   rate=0 时必须弹警示，禁止默认 0，禁止对 localhost/回环用 0。
6. **特权能力降级**：raw socket 类能力（高压 ICMP、DHCP/ARP 探测）在 Linux 需
   root/`CAP_NET_RAW`、Windows 需管理员；不可用时优雅降级为系统命令实现或
   明确提示，不崩溃。
7. **依赖锁定**：paramiko 必须 `>=3.5,<4`；前端集成层不得引入会升级它的依赖。
8. **凭据不进 URL/查询串**：Web 化后凭据只走请求体（且尽快落 vault），
   禁止出现在 GET 参数、日志、浏览器历史可见的位置。

## 9. 前端设计建议

### 9.1 页面 ↔ 工作区映射（10 个工作区 → 建议路由）

| 现有工作区 | 建议路由 | 核心组件 |
|---|---|---|
| 总览 dashboard | `/` | 统计卡（档案数/报告数/备份数/预设数）、最近报告列表（双击打开）、一键巡检按钮 |
| 单机巡检 single | `/inspect/single` | 设备选择（档案下拉）、命令编辑器（预设/内置方案下拉+载入）、选项开关（异常检测/紧凑输出/快速巡检/ping 预检）、输出区（搜索高亮+异常跳转） |
| 批量巡检 batch | `/inspect/batch` | 清单加载、并发数、进度表（状态列实时）、异常统计（按设备分组）、HTML/CSV 导出 |
| 配置备份 backup | `/backup` | 清单、备份目录展示、进度 |
| 测试中心 testing | `/tests` | 页签：连通性测试（结果表+导出）/ 配置基线（结果表+保存基线） |
| 流量测试 traffic | `/traffic` | 发送/接收两模式、参数表单（rate=0 警示）、实时统计、网关自动填充 |
| 安全核查 security | `/security` | 逐项核查结果 + 修复建议（只读展示） |
| 主动探测 active | `/probes` | ICMP/DNS/DHCP/ARP/VLAN 探测器卡片 |
| 环路告警 ring | `/ring` | **故障视图默认**（故障卡列表，第一条标「先处理这个」）；二级视图=告警明细表；两轮采样控制（间隔/判据勾选/能力提示）；规则表入口 |
| 连接档案 profiles | `/profiles` | 档案 CRUD（密码掩码）、导入导出 |

快捷键沿用：`Ctrl+1…9/0` 切工作区、`Ctrl+Enter` 启动当前页任务、`Esc` 停止。

### 9.2 设计令牌（沿用现有 Studio 配色，Web 可直接复用）

```
NAVY  #0b1f3a   顶栏/侧航深色底        ACCENT  #2563eb  主操作蓝
NAVY2 #12294a   悬停                   GREEN   #16a34a  成功/健康
NAVY3 #1b355a   选中                   AMBER   #d97706  警告/中危
BG    #f1f5f9   页面底                 RED     #dc2626  错误/高危
FG    #0f172a   正文                   MUTED   #64748b  次要文字
LINE  #dbe3ef   描边                   PANEL   #ffffff  卡片底
```

严重度配色：红=high/critical，橙=medium/warning，黄=low/提示，绿=正常。

### 9.3 既定 UX 决策（勿推翻，前端照做）

- **故障视图优先**：环路结果默认展示聚合后的故障卡（现象/判断/处理步骤），
  散点告警表是二级视图；导出 HTML 同样故障列表在上、明细在下。
- **告警必须可下钻**：双击/点开任一条告警 → 完整证据（evidence 原文）+ 建议动作。
- **异常跳转**：输出区「下一异常/上一异常」按钮，当前命中橙色、其余黄色高亮，
  显示匹配计数。
- **状态实时**：批量/测试任务的每行状态独立实时更新（Running…→OK/FAILED…）。
- **宁可疑勿武断**：所有判据结果带 confidence 与 evidence，前端不要把「可疑」
  渲染成「确定故障」。

## 10. 集成验收清单

前端（或 Web 服务层）完成后，按此验收：

- [ ] 10 个工作区全部可达，快捷键可用
- [ ] 设备清单加载：txt/xlsx 都认，坏行忽略并提示数量
- [ ] 批量任务：启动→逐台进度→取消→保留已完成结果，全程状态正确
- [ ] 密码在任何界面/响应/日志中不以明文出现；档案保存后 profiles.json 里是 token
- [ ] 连通性/基线结果词表与 §7 一致；导出 CSV 带 BOM 且 Excel 打开不乱码
- [ ] 环路结果默认故障视图，每条故障可下钻到证据；两轮采样展示真实间隔
- [ ] 连接错误按 §7.5 中文指导展示；能力提示中性色、不算失败
- [ ] rate=0 有警示；raw socket 不可用时优雅降级
- [ ] 报告中心：列出 reports/ 最近文件，可打开
- [ ] 行为基准：`tests/` 下 300+ pytest 是引擎行为的活文档（尤其
      `test_platform_compat.py`、`test_ring_*`、`test_test_center.py`），
      集成层改动后全量跑一遍

## 11. 契约变更约定

- **加字段**：允许（前端按存在性渲染，如 RingAlert 的 mac/vlan/ports）。
- **改语义/删字段/改词表**：必须先改本文档 + CHANGELOG，属 breaking change，
  升 major 版本号；前后端同版本发布。
- **新增能力**：在 §4 表格加行（输入/输出/长任务/锚点），有进度语义的在 §5.2
  登记 kind。
- 本文档与代码不一致时，**以代码为准并回来修文档**（文档落后=缺陷）。

## 附录 A：代码锚点

| 模块 | 职责 | 关键符号 |
|---|---|---|
| `net_inspect_v6.py` | V6 Studio 外壳（10 工作区/总览/一键巡检） | `InspectionStudio`、`NAV_ITEMS`、`_open_path`、`quick_inspect` |
| `v5/net_inspect_gui_v5.py` | 引擎（SSH/巡检/备份/流量/安全/探测/报告/异常） | `NetworkInspectGUI`、`_run_commands_via_shell`、`detect_anomalies`、`ANOMALY_RULES`、`generate_*_report`、`TrafficGenerator`、`TCPServer`、`icmp_ping`、`dns_probe`、`dhcp_probe`、`arp_probe`、`vlan_probe`、`detect_gateways`、`parse_ports`、`normalize_devtype`、`_friendly_conn_error`、`load_inspect_templates` |
| `netinspect_tests.py` | 测试中心 | `TestCenter`、`tcp_check`、`baseline_compare`、`config_hash`、`CONFIG_COMMANDS`、`SMOKE_COMMANDS` |
| `netinspect_secrets.py` | 凭据保险箱 | `protect`、`unprotect`、`protection_kind`、`protection_label`、`vault_key_path` |
| `ring_rules.py` | 判据引擎（纯逻辑，厂商无关） | D1~D13 规则函数、`_alert`、sample/alert 数据契约（模块 docstring） |
| `ring_parsers.py` | 各厂商命令输出 → RingSample | 解析器族、`load_rules`、`default_rules_path` |
| `ring_analyze.py` | 编排：解析→判据→聚合→导出 | `analyze_samples`、`analyze_reports`、`alerts_to_html/csv`、`available_rules`、`default_enabled` |
| `ring_events.py` | 故障聚合（人话故障卡） | `build_faults`、`fault_to_text`、`faults_to_html` |
| `ring_panel.py` | 环路告警页签（在线两轮采样+离线） | `RingAlertPanel`（v5 镜像逐字节一致，改动须同步） |
| `ring_analyzer.py` | 独立环路分析器 GUI（本地文件，gitignore） | 同上能力独立版 |
| `rules.yaml` | 阈值+日志关键字（可热重载） | — |
| `环路检测-规则清单.md` | D1~D13 规则规格（命令/阈值/误报场景） | — |
| `tests/` | 行为契约（pytest 300+ 项） | `test_platform_compat.py` 等 |

> 镜像约束：`ring_rules/ring_parsers/ring_analyze/ring_panel/rules.yaml/test_ring_rules.py`
> 在根目录与 `v5/` 下**逐字节一致**（`tests/test_repo_integrity.py` 把关）。
> 后端维护者改这些文件时两份要同步；前端集成者不受影响。

## 附录 B：环境与版本

| 项 | 值 |
|---|---|
| 工具版本 | 6.4.0（引擎 v5 线 5.2.2 / V3 线 5.2.0） |
| Python | >= 3.10（验证：Windows 3.12 / Debian 13 + 3.13） |
| 核心依赖 | `paramiko>=3.5,<4`（锁定）；可选 `openpyxl`（xlsx）、`PyYAML`（rules.yaml）、`cryptography`（非 Windows 凭据加密） |
| 平台 | Windows（主）；Linux ≥ v6.4.0（实体机/WSL2 已验证：巡检引擎、测试中心、GUI 启动） |
| 入口 | `python net_inspect_v6.py` 或安装后 `net-inspect` |
| 分发 | Windows 单文件 exe（PyInstaller）；Linux 打包待做（PyInstaller 不能交叉编译） |

---

*本文档由 v6.4.0 Linux 移植工作中整理；所有结构均对照源码核实。
发现与代码不一致 → 修本文档（§11）。*
