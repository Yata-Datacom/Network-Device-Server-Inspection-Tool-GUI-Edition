"""netinspect_service.engine —— 无头引擎适配器（daemon 不起 GUI）。

v5 引擎的业务逻辑（SSH 壳执行 / 关分页 / 提示符识别 / 通道 finally 必关 /
老设备算法降级 / 异常检测 / 报告生成）**100% 复用** ``net_inspect_gui_v5``，
本模块只解决「无头环境不能实例化 GUI 类」的问题——经源码核实，引擎关键
方法对 ``self`` 的依赖极小：

- ``_create_ssh_client`` / ``_friendly_conn_error``：本来就是 @staticmethod；
- ``_ssh_connect``：实例方法但**不使用 self** → 以 ``None`` 解绑调用；
- ``_run_commands_via_shell``：只依赖 ``self.stop_event``（命令循环里的取消
  检查）→ 把本适配对象当 shim 传入即可复用全部逻辑；
- ``_parse_device_file``：xlsx 时委托 ``self._parse_device_excel``（后者不用
  self）→ shim 提供等价方法。

因此**不存在业务逻辑复制**：服务层只做编排，规则/解析/SSH 怪癖都在引擎里。
模块级函数（detect_anomalies / icmp_ping / detect_gateways /
load_inspect_templates / normalize_devtype / DEFAULT_COMMANDS / 文件常量）
直接透传。v5 引擎**懒加载**（首次用到才 import，daemon 启动零开销，且
无头服务器上没有 DISPLAY 也不影响 import——只有 tk.Tk() 才需要显示）。
"""
from __future__ import annotations

import os
import sys
import threading
import types

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_V5_DIR = os.path.join(_REPO_ROOT, "v5")


class HeadlessEngine:
    """无头引擎适配器。所有外部能力经此单一接缝访问（测试可整体替换）。"""

    def __init__(self):
        self.stop_event = threading.Event()
        self._base = None

    # ── 引擎模块（懒加载） ────────────────────────────────────────────
    @property
    def base(self):
        if self._base is None:
            for p in (_V5_DIR, _REPO_ROOT):
                if p not in sys.path:
                    sys.path.insert(0, p)
            import net_inspect_gui_v5 as base
            self._base = base
        return self._base

    # ── 设备清单解析 ──────────────────────────────────────────────────
    def parse_devices(self, path: str) -> tuple:
        """返回 (devices, error_lines)。devices 元素为 5 元组
        (host, devtype, user, pwd, cmds)——与引擎/文档契约一致。"""
        base = self.base
        shim = types.SimpleNamespace(
            stop_event=self.stop_event,
            _parse_device_excel=lambda p: base.NetworkInspectGUI._parse_device_excel(None, p),
        )
        return base.NetworkInspectGUI._parse_device_file(shim, path)

    # ── SSH 原语（引擎实现，此处仅解绑调用） ──────────────────────────
    def create_client(self):
        return self.base.NetworkInspectGUI._create_ssh_client()

    def ssh_connect(self, client, host, port, user, pwd, timeout=10):
        return self.base.NetworkInspectGUI._ssh_connect(
            None, client, host, port, user, pwd, timeout)

    def run_commands(self, client, devtype, cmds, timeout=30, silence_rounds=20):
        """cmds: {标题: 命令}。self 位置传本对象——引擎只读 self.stop_event。"""
        return self.base.NetworkInspectGUI._run_commands_via_shell(
            self, client, devtype, cmds, timeout=timeout,
            silence_rounds=silence_rounds)

    def close_client(self, client) -> None:
        if client is None:
            return
        try:
            client.close()
        except Exception:
            pass

    def friendly_error(self, exc) -> str:
        return self.base.NetworkInspectGUI._friendly_conn_error(exc)

    # ── 模块级能力透传 ────────────────────────────────────────────────
    def detect_anomalies(self, devtype, title, output):
        return self.base.detect_anomalies(devtype, title, output)

    def icmp_ping(self, host, count=4, timeout=2.0):
        return self.base.icmp_ping(host, count=count, timeout=timeout)

    # ── 主动探测透传（契约 §4 #11；逻辑 100% 在 v5，此处仅懒加载转发） ──
    # 返回元组契约（v5 原样）：icmp/vlan (reachable, rtts, err) 三元组、
    # dns (status, answers, rtt, err) 四元组、dhcp (servers, err) 二元组、
    # arp (macs, status, err) 三元组。
    def dns_probe(self, dns_server, domain="www.baidu.com",
                  expected_ip="", timeout=5.0):
        return self.base.dns_probe(dns_server, domain=domain,
                                   expected_ip=expected_ip, timeout=timeout)

    def dhcp_probe(self, timeout=6.0):
        return self.base.dhcp_probe(timeout=timeout)

    def arp_probe(self, ip, repeat=3, timeout=2.0):
        return self.base.arp_probe(ip, repeat=repeat, timeout=timeout)

    def vlan_probe(self, target, count=4, timeout=2.0):
        return self.base.vlan_probe(target, count=count, timeout=timeout)

    def tcp_check(self, host, port=22, timeout=2.5):
        import netinspect_tests as nt
        return nt.tcp_check(host, port=port, timeout=timeout)

    def detect_gateways(self):
        return self.base.detect_gateways()

    def load_templates(self):
        return self.base.load_inspect_templates()

    def normalize_devtype(self, raw):
        return self.base.normalize_devtype(raw)

    # ── 安全核查透传（契约 §4 #10；判定逻辑/命令表 100% 在 v5，绝不复制） ──
    @property
    def security_checks(self) -> dict:
        """v5 SECURITY_CHECKS：{核查项: {"label", "cmds": {厂商: [(标题, 命令)]}}}。"""
        return self.base.SECURITY_CHECKS

    @property
    def security_order(self) -> list:
        """v5 SECURITY_ORDER：五个核查项的默认遍历顺序。"""
        return list(self.base.SECURITY_ORDER)

    def judge_security_item(self, devtype, item, outputs):
        """v5 judge_security_item(devtype, item, outputs) → (status, detail, advice)。"""
        return self.base.judge_security_item(devtype, item, outputs)

    # ── 环路告警·在线两轮采样透传（契约 §4 #12；解析/判定/命令表 100% 在 v5） ──
    # ⚠ ring_panel.py 顶层 import tkinter：无头 Linux 服务器上可能没装 tkinter
    # → ring_commands 先尝试直接 import，失败时回退为用 ast 从 ring_panel.py
    # 源码里读 RING_COMMANDS 字面量（不执行模块代码），保证任何平台都能拿到
    # 默认命令集（RING_COMMANDS 是纯字面量字典，ast.literal_eval 可安全求值）。
    def _ensure_v5_path(self) -> None:
        for p in (_V5_DIR, _REPO_ROOT):
            if p not in sys.path:
                sys.path.insert(0, p)

    def ring_commands(self, devtype) -> list:
        """devtype 的默认采样命令集 list[str]（v5 ring_panel.RING_COMMANDS）。
        表外类型（含 linux 的空集）返回 []——由 runner 跳过该台并记 warning。"""
        self._ensure_v5_path()
        try:
            import ring_panel
            table = ring_panel.RING_COMMANDS
        except Exception:          # 无 tkinter / ring_panel 依赖缺失 → 源码回退
            table = self._ring_commands_from_source()
        return list(table.get(str(devtype or "").lower(), []))

    @staticmethod
    def _ring_commands_from_source() -> dict:
        """回退路径：ast 解析 v5/ring_panel.py 源码取 RING_COMMANDS 字面量。"""
        import ast
        try:
            with open(os.path.join(_V5_DIR, "ring_panel.py"), encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
        except OSError:
            return {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "RING_COMMANDS"
                    for t in node.targets):
                try:
                    return ast.literal_eval(node.value)
                except ValueError:
                    return {}
        return {}

    def ring_parse_sample(self, outputs, device, vendor, ts, device_class):
        """v5 ring_parsers.parse_device_sample 透传（命令输出 dict → 引擎 sample）。"""
        self._ensure_v5_path()
        import ring_parsers
        return ring_parsers.parse_device_sample(
            outputs, device=device, vendor=vendor, ts=ts, device_class=device_class)

    def ring_analyze(self, s1, s2, rules=None, enabled=None,
                     device_class="aggregation", interval_seconds=None, progress=None):
        """v5 ring_analyze.analyze_samples 透传（两轮差分判定）。
        rules=None → analyze_samples 内部回退 ring_parsers.load_rules()。"""
        self._ensure_v5_path()
        import ring_analyze
        return ring_analyze.analyze_samples(
            s1, s2, rules=rules, enabled=enabled, device_class=device_class,
            interval_seconds=interval_seconds, progress=progress)

    def ring_available_rules(self) -> dict:
        """v5 ring_analyze.available_rules：{规则号: 描述}（按引擎能力动态算）。"""
        self._ensure_v5_path()
        import ring_analyze
        return ring_analyze.available_rules()

    def ring_default_enabled(self) -> list:
        """v5 ring_analyze.default_enabled(available_rules())：基础项全开，D8/D9 默认关。"""
        self._ensure_v5_path()
        import ring_analyze
        return ring_analyze.default_enabled(ring_analyze.available_rules())

    @property
    def default_commands(self) -> dict:
        return dict(self.base.DEFAULT_COMMANDS)

    @property
    def config_commands(self) -> dict:
        import netinspect_tests as nt
        return dict(nt.CONFIG_COMMANDS)

    @property
    def smoke_commands(self) -> dict:
        import netinspect_tests as nt
        return dict(nt.SMOKE_COMMANDS)

    def baseline_name(self, host: str) -> str:
        import netinspect_tests as nt
        return nt.baseline_name(host)

    def baseline_compare(self, old: str, new: str):
        import netinspect_tests as nt
        return nt.baseline_compare(old, new)

    def config_hash(self, text: str) -> str:
        import netinspect_tests as nt
        return nt.config_hash(text)

    # ── 报告生成（100% 复用引擎模块的 generate_*_report，零复制） ──────
    # base 为 v5/net_inspect_gui_v5.py；其 generate_html_report /
    # generate_csv_report / generate_excel_report 与根 net_inspect_gui.py 同源一致。
    def generate_html_report(self, results, filepath: str) -> str:
        return self.base.generate_html_report(results, filepath)

    def generate_csv_report(self, results, filepath: str) -> str:
        return self.base.generate_csv_report(results, filepath)

    def generate_excel_report(self, results, filepath: str) -> str:
        return self.base.generate_excel_report(results, filepath)

    # ── 数据文件位置（与引擎单一事实来源一致） ────────────────────────
    @property
    def profiles_file(self) -> str:
        return self.base.PROFILES_FILE

    @property
    def presets_file(self) -> str:
        return self.base.PRESETS_FILE

    @property
    def backup_dir(self) -> str:
        return self.base.BACKUP_DIR

    @property
    def report_dir(self) -> str:
        return self.base.REPORT_DIR

    @property
    def baseline_dir(self) -> str:
        # 与 V6 外壳一致：数据目录 = 仓库根（源码运行）；Windows 单 exe 不走服务
        return os.path.join(os.path.dirname(_V5_DIR), "baselines")
