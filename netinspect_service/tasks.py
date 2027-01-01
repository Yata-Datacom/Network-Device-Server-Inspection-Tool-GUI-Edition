"""netinspect_service.tasks —— 任务管理器与能力运行器。

设计（对齐 docs/INTERFACE_CONTRACT.md §4/§5）：
- 一项「能力」= 一个注册到 TaskManager 的 runner(kind)；runner 是纯编排：
  调 HeadlessEngine 的接缝方法，发事件（契约 §5.2 词表），返回结构化结果。
  **不含业务逻辑**——SSH 怪癖/判据/解析全在引擎里。
- 任务级状态机：pending → running → ok | failed | cancelled。
  设备级终态（OK/FAILED/UNREACHABLE/WARNING/通过/…）在事件与结果里，
  任务级 ok 表示「runner 正常跑完」（个别设备失败属于正常业务结果）。
- 取消：task.stop_event（threading.Event）；runner 在设备边界检查，
  当前命令跑完才停（不强杀 SSH，与 GUI 行为一致）。
- 事件/params 一律过 _redact：password 类字段永不出现在对外视图（红线 §8.2）。
"""
from __future__ import annotations

import csv
import json
import logging
import os
import re
import socket
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

# ── 事件/任务模型 ─────────────────────────────────────────────────────────

_REDACT_KEYS = {"password", "pwd", "secret", "token"}


def _redact(obj: Any) -> Any:
    """递归把 password/pwd/secret/token 类字段的值替换为 ******。"""
    if isinstance(obj, dict):
        return {k: ("******" if k.lower() in _REDACT_KEYS and v else _redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


@dataclass
class TaskEvent:
    """进度事件（契约 §5.2）。kind: task|device|log|done。"""
    kind: str
    task_id: str = ""
    state: str = ""
    device: str = ""
    detail: str = ""
    payload: Any = None
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        d = {"kind": self.kind, "task_id": self.task_id, "state": self.state,
             "device": self.device, "detail": self.detail, "ts": self.ts}
        if self.payload is not None:
            d["payload"] = _redact(self.payload)
        return d


@dataclass
class TaskState:
    id: str
    kind: str
    params: dict
    state: str = "pending"          # pending|running|ok|failed|cancelled
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    ended_at: Optional[float] = None
    progress: dict = field(default_factory=lambda: {"done": 0, "total": 0, "current": ""})
    events: deque = field(default_factory=lambda: deque(maxlen=1000))
    result: Any = None
    error: Optional[str] = None
    stop_event: threading.Event = field(default_factory=threading.Event, repr=False)

    def public(self, recent: int = 50) -> dict:
        """对外视图：JSON 安全、参数脱敏、只带最近 N 条事件与完整结果。"""
        return {
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "params": _redact(self.params),
            "created_at": self.created_at,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "progress": dict(self.progress),
            "error": self.error,
            "result": self.result,
            "events": [e.to_dict() for e in list(self.events)[-recent:]],
        }


def _device_state(result_word: str) -> str:
    """设备级结果词 → 事件 state 词表（契约 §7）。"""
    return {"通过": "ok", "OK": "ok",
            "SSH 失败": "warning", "端口不通": "warning", "WARNING": "warning",
            "警告": "warning", "跳过": "ok",
            "不可达": "failed", "UNREACHABLE": "failed", "FAILED": "failed",
            "失败": "failed", "异常": "failed"}.get(result_word, "ok")


def _is_unreachable(exc: Exception) -> bool:
    if isinstance(exc, (socket.timeout, ConnectionRefusedError, ConnectionResetError)):
        return True
    low = str(exc).lower()
    return any(w in low for w in ("timed out", "timeout", "refused", "unreachable", "不可达"))


# ── 任务管理器 ────────────────────────────────────────────────────────────

Runner = Callable[[TaskState, dict, Callable], Any]


class TaskManager:
    def __init__(self):
        self._tasks: Dict[str, TaskState] = {}
        self._runners: Dict[str, Runner] = {}
        self._lock = threading.Lock()
        self._counter = 0

    def register(self, kind: str, runner: Runner) -> None:
        self._runners[kind] = runner

    def kinds(self) -> List[str]:
        return sorted(self._runners)

    def start(self, kind: str, params: Optional[dict] = None) -> TaskState:
        if kind not in self._runners:
            raise KeyError(f"未注册的任务类型: {kind}（可用: {', '.join(self.kinds())}）")
        with self._lock:
            self._counter += 1
            task = TaskState(id=f"t{self._counter:04d}-{uuid.uuid4().hex[:6]}",
                             kind=kind, params=params or {})
            self._tasks[task.id] = task
        threading.Thread(target=self._run_task, args=(task,), daemon=True,
                         name=f"netinspect-task-{task.id}").start()
        return task

    def _run_task(self, task: TaskState) -> None:
        task.state = "running"
        task.started_at = time.time()

        def emit(kind: str, state: str = "", device: str = "",
                 detail: str = "", payload: Any = None) -> None:
            task.events.append(TaskEvent(kind=kind, task_id=task.id, state=state,
                                         device=device, detail=detail, payload=payload))

        try:
            task.result = self._runners[task.kind](task, task.params, emit)
            task.state = "cancelled" if task.stop_event.is_set() else "ok"
        except Exception as exc:  # runner 自身崩溃（业务性设备失败不算）
            task.error = str(exc)
            task.state = "failed"
            emit("log", state="failed", detail=str(exc)[:300])
        finally:
            task.ended_at = time.time()
            emit("done", state=task.state,
                 detail=task.error or "")

    def get(self, task_id: str) -> TaskState:
        with self._lock:
            task = self._tasks.get(task_id)
        if task is None:
            raise KeyError(task_id)
        return task

    def list(self) -> List[dict]:
        with self._lock:
            tasks = sorted(self._tasks.values(), key=lambda t: t.created_at)
        return [t.public(recent=5) for t in tasks]

    def cancel(self, task_id: str) -> dict:
        task = self.get(task_id)
        task.stop_event.set()
        return task.public()


# ── 设备参数归一 ──────────────────────────────────────────────────────────

def resolve_devices(engine, params: dict):
    """返回 (devices, notes)。params["devices"] 支持两种：
    DeviceEntry dict 列表，或 {"path": 清单文件}。
    文件解析走引擎 _parse_device_file（txt/xlsx 规则与 GUI 完全一致）。"""
    src = params.get("devices")
    if isinstance(src, dict) and src.get("path"):
        devices, errors = engine.parse_devices(src["path"])
        out = [{"host": d[0], "devtype": d[1], "user": d[2],
                "password": d[3], "commands": list(d[4] or [])} for d in devices]
        notes = f"（{len(errors)} 行被忽略）" if errors else ""
        return out, notes
    if isinstance(src, list):
        return [dict(d) for d in src], ""
    raise ValueError("params.devices 必须是 DeviceEntry 列表或 {path: 清单文件}")


def _normalize_commands(raw) -> Dict[str, str]:
    """命令集归一：{标题: 命令} 原样；[命令,...] → {"命令1": c1, ...}。"""
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    if isinstance(raw, list):
        return {f"Cmd{i + 1}": str(c) for i, c in enumerate(raw) if str(c).strip()}
    return {}


# ── 运行器：连通性测试 ────────────────────────────────────────────────────

def make_connectivity_runner(engine):
    """编排逻辑与 netinspect_tests._conn_worker 一致（结果词表见契约 §7.2）。"""

    def run(task: TaskState, params: dict, emit) -> dict:
        devices, notes = resolve_devices(engine, params)
        task.progress["total"] = len(devices)
        emit("task", "running", detail=f"开始连通性测试 · {len(devices)} 台{notes}")
        smoke = bool(params.get("smoke", True))
        rows: List[dict] = []
        for d in devices:
            if task.stop_event.is_set():
                emit("task", "cancelled", detail="已取消，保留已完成结果")
                return {"rows": rows, "cancelled": True}
            host, devtype = d["host"], d["devtype"]
            user, pwd = d.get("user", ""), d.get("password", "")
            task.progress["current"] = host
            started = time.perf_counter()
            ping_ok, rtts, _err = engine.icmp_ping(host, count=1, timeout=1.5)
            ping_text = f"{rtts[0]:.0f}ms" if rtts else ("通" if ping_ok else "不通")
            tcp_ok, tcp_info = engine.tcp_check(host, 22)
            ssh_text, detail = "未测", tcp_info
            if tcp_ok:
                client = engine.create_client()
                try:
                    engine.ssh_connect(client, host, 22, user, pwd, timeout=6)
                    ssh_text = "成功"
                    if smoke:
                        cmds = engine.smoke_commands
                        cmd = cmds.get(str(devtype).lower(), cmds.get("huawei", ""))
                        out = engine.run_commands(client, devtype, {"smoke": cmd}, timeout=8)
                        text = (out.get("smoke") or "").strip()
                        detail = next((ln.strip() for ln in text.splitlines()
                                       if ln.strip()), "命令无输出")[:160]
                except Exception as exc:
                    ssh_text = "失败"
                    detail = engine.friendly_error(exc)[:160]
                finally:
                    engine.close_client(client)
            elapsed = f"{(time.perf_counter() - started):.1f}s"
            if ping_ok and tcp_ok and ssh_text == "成功":
                result = "通过"
            elif tcp_ok and ssh_text == "失败":
                result = "SSH 失败"
            elif ping_ok:
                result = "端口不通"
            else:
                result = "不可达"
            row = {"host": host, "type": devtype, "ping": ping_text,
                   "tcp": "通" if tcp_ok else "不通", "ssh": ssh_text,
                   "ms": elapsed, "result": result, "detail": detail}
            rows.append(row)
            task.progress["done"] += 1
            emit("device", _device_state(result), device=host,
                 detail=result, payload=row)
        emit("task", "ok", detail=f"测试完成 · {len(rows)} 台")
        return {"rows": rows}

    return run


# ── 运行器：巡检（单机 = 单元素批量） ─────────────────────────────────────

def make_inspect_runner(engine):
    def run(task: TaskState, params: dict, emit) -> dict:
        devices, notes = resolve_devices(engine, params)
        concurrency = max(1, min(10, int(params.get("concurrency", 3))))
        cmd_timeout = float(params.get("command_timeout", 30))
        override = _normalize_commands(params.get("commands") or {})
        task.progress["total"] = len(devices)
        emit("task", "running", detail=f"开始巡检 · {len(devices)} 台 · 并发 {concurrency}{notes}")
        results: List[dict] = []
        lock = threading.Lock()

        def one(d: dict) -> None:
            if task.stop_event.is_set():
                return
            host, devtype = d["host"], d["devtype"]
            user, pwd = d.get("user", ""), d.get("password", "")
            task.progress["current"] = host
            cmds = override or _normalize_commands(d.get("commands")) \
                or dict(engine.default_commands.get(str(engine.normalize_devtype(devtype)).lower(), {}))
            client = engine.create_client()
            try:
                engine.ssh_connect(client, host, 22, user, pwd, timeout=8)
                out = engine.run_commands(client, devtype, cmds, timeout=cmd_timeout)
                alerts: List[dict] = []
                for title, text in out.items():
                    alerts.extend(engine.detect_anomalies(devtype, title, text or ""))
                status = "WARNING" if alerts else "OK"
                row = {"host": host, "devtype": devtype, "status": status,
                       "cmds_output": [{"title": t, "output": o} for t, o in out.items()],
                       "alerts": alerts}
            except Exception as exc:
                status = "UNREACHABLE" if _is_unreachable(exc) else "FAILED"
                row = {"host": host, "devtype": devtype, "status": status,
                       "cmds_output": [], "alerts": [],
                       "error": engine.friendly_error(exc)[:200]}
            finally:
                engine.close_client(client)
            with lock:
                results.append(row)
                task.progress["done"] += 1
            emit("device", _device_state(status), device=host,
                 detail=row.get("error", status), payload=row)

        if concurrency == 1 or len(devices) == 1:
            for d in devices:
                one(d)
        else:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                list(pool.map(one, devices))
        emit("task", "cancelled" if task.stop_event.is_set() else "ok",
             detail=f"巡检结束 · 完成 {task.progress['done']}/{len(devices)}")
        return {"results": results}

    return run


# ── 运行器：配置备份 ──────────────────────────────────────────────────────

def make_backup_runner(engine):
    def run(task: TaskState, params: dict, emit) -> dict:
        devices, notes = resolve_devices(engine, params)
        ts = time.strftime("%Y%m%d_%H%M%S")
        out_dir = params.get("output_dir") or engine.backup_dir
        task.progress["total"] = len(devices)
        emit("task", "running", detail=f"开始备份 · {len(devices)} 台{notes}")
        saved, skipped = 0, 0
        for d in devices:
            if task.stop_event.is_set():
                emit("task", "cancelled", detail="已取消，保留已完成备份")
                break
            host, devtype = d["host"], d["devtype"]
            devtype_n = str(engine.normalize_devtype(devtype)).lower()
            if devtype_n == "linux" or devtype_n not in engine.config_commands:
                skipped += 1
                emit("device", "ok", device=host,
                     detail=f"跳过（{devtype or '未知类型'} 不做配置备份）")
                continue
            task.progress["current"] = host
            client = engine.create_client()
            try:
                engine.ssh_connect(client, host, 22, d.get("user", ""),
                                   d.get("password", ""), timeout=8)
                out = engine.run_commands(client, devtype,
                                          {"config": engine.config_commands[devtype_n]},
                                          timeout=60)
                text = (out.get("config") or "").strip()
                if not text:
                    raise RuntimeError("配置命令无输出")
                dev_dir = os.path.join(out_dir, devtype_n, host)
                os.makedirs(dev_dir, exist_ok=True)
                path = os.path.join(dev_dir, f"{host}_{ts}.cfg")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                saved += 1
                emit("device", "ok", device=host, detail=f"已备份 {os.path.basename(path)}",
                     payload={"path": path, "bytes": len(text)})
            except Exception as exc:
                emit("device", "failed", device=host,
                     detail=engine.friendly_error(exc)[:200])
            finally:
                engine.close_client(client)
            task.progress["done"] += 1
        emit("task", "cancelled" if task.stop_event.is_set() else "ok",
             detail=f"备份结束 · 成功 {saved} · 跳过 {skipped}")
        return {"saved": saved, "skipped": skipped, "dir": out_dir}

    return run


# ── 运行器：配置基线 ──────────────────────────────────────────────────────

def make_baseline_runner(engine):
    def run(task: TaskState, params: dict, emit) -> dict:
        devices, notes = resolve_devices(engine, params)
        save = bool(params.get("save", False))
        task.progress["total"] = len(devices)
        emit("task", "running", detail=f"开始基线检查 · {len(devices)} 台{notes}")
        rows: List[dict] = []
        os.makedirs(engine.baseline_dir, exist_ok=True)
        for d in devices:
            if task.stop_event.is_set():
                emit("task", "cancelled", detail="已取消")
                break
            host, devtype = d["host"], d["devtype"]
            devtype_n = str(engine.normalize_devtype(devtype)).lower()
            task.progress["current"] = host
            if devtype_n not in engine.config_commands:
                rows.append({"host": host, "type": devtype, "status": "跳过",
                             "added": "", "deleted": "", "baseline": "",
                             "detail": "该类型不做配置基线"})
                emit("device", "ok", device=host, detail="跳过")
                continue
            client = engine.create_client()
            try:
                engine.ssh_connect(client, host, 22, d.get("user", ""),
                                   d.get("password", ""), timeout=8)
                out = engine.run_commands(client, devtype,
                                          {"config": engine.config_commands[devtype_n]},
                                          timeout=20)
                config = (out.get("config") or "").strip()
                path = os.path.join(engine.baseline_dir, engine.baseline_name(host))
                old = ""
                if os.path.exists(path):
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        old = fh.read()
                status, added, deleted = engine.baseline_compare(old, config)
                stamp = ""
                if os.path.exists(path):
                    stamp = time.strftime("%Y-%m-%d %H:%M",
                                          time.localtime(os.path.getmtime(path)))
                if save and config:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(config)
                    status = "新基线" if not old else "已保存"
                rows.append({"host": host, "type": devtype, "status": status,
                             "added": added, "deleted": deleted, "baseline": stamp,
                             "detail": f"sha256 {engine.config_hash(config)[:12]}"})
                emit("device", _device_state({"一致": "OK", "已变更": "WARNING",
                                              "新基线": "OK"}.get(status, "FAILED")),
                     device=host, detail=status, payload=rows[-1])
            except Exception as exc:
                rows.append({"host": host, "type": devtype, "status": "失败",
                             "added": "", "deleted": "", "baseline": "",
                             "detail": engine.friendly_error(exc)[:160]})
                emit("device", "failed", device=host, detail="失败")
            finally:
                engine.close_client(client)
            task.progress["done"] += 1
        emit("task", "cancelled" if task.stop_event.is_set() else "ok",
             detail=f"基线检查结束 · {len(rows)} 台")
        return {"rows": rows}

    return run


# ── 运行器：流量测试（发送/接收）（P1；契约 §4 #8/#9） ─────────────────────
# 复用 v5 的 TrafficGenerator/Stats/TCPServer（经 engine.base），零复制；
# 取消 = task.stop_event 小步轮询 + finally 无条件 stop()。

_TRAFFIC_PROTOCOLS = {
    "udp": "UDP",
    "icmp": "ICMP",
    "tcp": "TCP",
    "tcp-syn": "TCP SYN",
}


def _normalize_protocol(raw) -> tuple:
    """协议别名归一 → (规范 key, v5 协议名)。大小写不敏感，且接受
    tcp_syn / 'TCP SYN' 等写法；其它值抛 ValueError（→ 任务 failed）。"""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("protocol 必填（udp / icmp / tcp / tcp-syn）")
    key = raw.strip().lower().replace("_", "-").replace(" ", "-")
    if key not in _TRAFFIC_PROTOCOLS:
        raise ValueError(f"协议非法: {raw}（支持: udp / icmp / tcp / tcp-syn）")
    return key, _TRAFFIC_PROTOCOLS[key]


def _traffic_int(value, name: str, lo: int, hi: int,
                 required: bool = True, default: Optional[int] = None) -> int:
    """整数参数校验（严格：bool/非整数浮点/非法字符串都视为参数错误）。"""
    if value is None:
        if required:
            raise ValueError(f"{name} 必填")
        return default
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ValueError(f"{name} 必须是整数: {value}")
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} 必须是整数: {value}") from None
    if not lo <= v <= hi:
        raise ValueError(f"{name} 必须在 {lo}..{hi} 范围内: {value}")
    return v


def _traffic_resolve_target(raw) -> str:
    """目标必须是 IP 或可解析主机名；解析失败抛 ValueError（不抛 traceback）。"""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("target 必填（IP 或主机名）")
    target = raw.strip()
    try:
        socket.inet_pton(socket.AF_INET, target)
        return target
    except OSError:
        pass
    try:
        return socket.gethostbyname(target)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise ValueError(f"目标主机无法解析: {target}（{exc}）") from None


def make_traffic_send_runner(engine):
    """流量发送压测（契约 §4 #8）：v5 TrafficGenerator 按 duration 秒发包，
    到点/取消后 stop() 并收集 Stats。**发送侧只发不收**——结果里
    recv_packets/loss_packets 恒为 null（不编数字），收包/丢包看接收侧
    任务（traffic_recv）或对端。"""

    def run(task: TaskState, params: dict, emit) -> dict:
        protocol, protocol_v5 = _normalize_protocol(params.get("protocol"))
        target_ip = _traffic_resolve_target(params.get("target"))
        rate = _traffic_int(params.get("rate", 100), "rate", 0, 10 ** 9,
                            required=False, default=100)
        duration = _traffic_int(params.get("duration"), "duration", 1, 60)
        concurrency = _traffic_int(params.get("concurrency", 1), "concurrency",
                                   1, 16, required=False, default=1)
        packet_size = _traffic_int(params.get("packet_size", 64), "packet_size",
                                   1, 65507, required=False, default=64)
        port_echo = params.get("port")
        port_str = ""
        if protocol != "icmp":
            if port_echo is None or str(port_echo).strip() == "":
                raise ValueError(f"{protocol} 协议必须提供 port（如 80 或 '80,443'）")
            port_str = str(port_echo).strip()
            ports, desc = engine.base.parse_ports(port_str)
            if not ports:
                raise ValueError(f"端口非法: {port_echo}（{desc}）")
        logs: List[str] = []

        def _log(msg) -> None:
            logs.append(str(msg))
            emit("log", detail=str(msg)[:300])

        gen = engine.base.TrafficGenerator(
            target_ip, port_str, protocol_v5, concurrency, packet_size, rate,
            log_callback=_log)
        task.progress["total"] = duration
        emit("task", "running",
             detail=f"开始发送压测 · {protocol} → {target_ip}"
                    + (f":{port_str}" if port_str else "")
                    + f" · {duration}s · 速率 {rate if rate else '不限速'} pps/线程")
        started = time.perf_counter()
        last_tick = started
        try:
            try:
                gen.start()
            except PermissionError as exc:
                raise RuntimeError(
                    f"{protocol} 发包权限不足：raw socket 需要特权"
                    f"（Linux: root 或 CAP_NET_RAW；Windows: 管理员）— {exc}") from exc
            while True:
                now = time.perf_counter()
                elapsed = now - started
                if elapsed >= duration or task.stop_event.is_set():
                    break
                if now - last_tick >= 1.0:
                    # 复用 v5 Stats.tick/snapshot 出实时速率（progress + 事件）
                    gen.stats.tick(now - last_tick)
                    last_tick = now
                    pps, bps, pkts, _byts = gen.stats.snapshot()
                    task.progress["done"] = min(int(elapsed), duration)
                    task.progress["pps"] = round(pps, 1)
                    task.progress["bps"] = round(bps, 1)
                    emit("log", detail=f"已运行 {elapsed:.0f}s · 已发 {pkts} 包 · "
                                       f"{pps:.0f} pps / {bps / 1e6:.2f} Mbps")
                time.sleep(0.2)
        finally:
            # 取消/异常/权限错误都必须收掉发包线程，不留残余
            try:
                gen.stop()
            except Exception:
                pass
        elapsed = time.perf_counter() - started
        if gen.stats.total_packets == 0 and any(
                w in m for m in logs for w in ("权限", "管理员", "permission", "denied")):
            raise RuntimeError(
                f"{protocol} 发包未产生任何数据包，疑似权限不足："
                f"raw socket 需要 root 或 CAP_NET_RAW（Linux）/ 管理员（Windows）")
        pkts, byts = gen.stats.total_packets, gen.stats.total_bytes
        stats = {"sent_packets": pkts, "sent_bytes": byts,
                 "recv_packets": None, "loss_packets": None,
                 "avg_pps": round(pkts / elapsed, 2) if elapsed > 0 else 0.0,
                 "avg_bps": round(byts / elapsed, 2) if elapsed > 0 else 0.0}
        emit("task", "cancelled" if task.stop_event.is_set() else "ok",
             detail=f"发送结束 · {pkts} 包 · 平均 {stats['avg_pps']} pps")
        return {"protocol": protocol, "target": target_ip,
                "port": None if protocol == "icmp" else port_echo,
                "rate": rate, "duration": round(elapsed, 2),
                "concurrency": concurrency, "packet_size": packet_size,
                "stats": stats, "unlimited_rate": rate == 0,
                "note": "发送侧只统计发包（TrafficGenerator 只发不收）；"
                        "recv_packets/loss_packets 为 null，收包/丢包请看接收侧"
                        "任务（traffic_recv）或对端统计"}

    return run


def make_traffic_recv_runner(engine):
    """流量接收监听（契约 §4 #9）：v5 TCPServer 在 0.0.0.0:port 监听
    duration 秒后 stop() 并出统计。端口被占用（TCPServer.start() 对 bind
    失败只记日志不抛异常）→ 任务 failed + 中文提示，不裸 traceback。"""

    def run(task: TaskState, params: dict, emit) -> dict:
        port = _traffic_int(params.get("port"), "port", 1, 65535)
        duration = _traffic_int(params.get("duration"), "duration", 1, 60)
        logs: List[str] = []

        def _log(msg) -> None:
            logs.append(str(msg))
            emit("log", detail=str(msg)[:300])

        srv = engine.base.TCPServer(port, log_callback=_log)
        srv.start()
        if not srv.running:
            detail = logs[-1] if logs else "bind 失败"
            raise RuntimeError(
                f"无法监听 0.0.0.0:{port}（端口可能已被占用）：{detail}")
        task.progress["total"] = duration
        emit("task", "running",
             detail=f"开始接收监听 · 0.0.0.0:{port} · {duration}s")
        started = time.perf_counter()
        last_tick = started
        try:
            while not task.stop_event.is_set():
                now = time.perf_counter()
                if now - started >= duration:
                    break
                time.sleep(0.2)
                now = time.perf_counter()
                if now - last_tick >= 1.0:
                    srv.stats.tick(now - last_tick)
                    last_tick = now
                    pps, bps, pkts, _byts = srv.stats.snapshot()
                    task.progress["done"] = min(int(now - started), duration)
                    task.progress["pps"] = round(pps, 1)
                    task.progress["bps"] = round(bps, 1)
                    emit("log", detail=f"已运行 {now - started:.0f}s · 已收 {pkts} 包 · "
                                       f"{pps:.0f} pps / {bps / 1e6:.2f} Mbps")
        finally:
            # 取消/异常也必须收掉监听与客户端线程
            try:
                srv.stop()
            except Exception:
                pass
            # v5 TCPServer.stop() 只关 socket 不 join 接收线程；Linux 上阻塞在
            # accept() 的线程还要等 0.5s 超时才释放监听 fd，这里显式等它退出，
            # 保证任务结束后端口立刻可复用（WSL 实测不带这行会 EADDRINUSE）。
            th = getattr(srv, "server_thread", None)
            if th is not None and th.is_alive():
                th.join(timeout=2.0)
        elapsed = time.perf_counter() - started
        final_now = time.perf_counter()
        if final_now > last_tick:
            srv.stats.tick(final_now - last_tick)
        _pps, _bps, pkts, byts = srv.stats.snapshot()
        emit("task", "cancelled" if task.stop_event.is_set() else "ok",
             detail=f"接收结束 · {pkts} 包 / {byts} 字节")
        return {"port": port, "duration": round(elapsed, 2),
                "connections": 0,
                "note": "TCPServer 未暴露累计连接数字段（client_threads 仅反映"
                        "当前存活连接线程），connections 固定为 0；收包统计按"
                        "应用层净荷字节计",
                "stats": {"recv_packets": pkts, "recv_bytes": byts,
                          "avg_pps": round(pkts / elapsed, 2) if elapsed > 0 else 0.0,
                          "avg_bps": round(byts / elapsed, 2) if elapsed > 0 else 0.0}}

    return run


# ── 运行器：安全核查（P1 第四项；契约 §4 #10） ─────────────────────────────
# DeviceEntry[] → 逐台逐项只读核查 + 修复建议。只读红线：下发命令只能来自
# v5 SECURITY_CHECKS 表（全部 display/show 查询），严禁配置命令/写操作；
# 判定交 v5 judge_security_item——服务层零复制判定逻辑/命令表。


def _resolve_security_items(engine, params: dict) -> List[str]:
    """items：SECURITY_ORDER 子集（缺省全部 5 项）；未知项抛 ValueError（中文）。
    返回按 SECURITY_ORDER 顺序排列（与 GUI SecurityTestPanel 遍历顺序一致）。"""
    order = engine.security_order
    raw = params.get("items")
    if raw is None:
        return list(order)
    if not isinstance(raw, list) or not raw:
        raise ValueError("items 必须是非空列表（安全核查项子集；缺省则核查全部项）")
    wanted = set()
    for it in raw:
        key = str(it or "").strip()
        if key not in order:
            raise ValueError(f"未知的安全核查项: {it}（支持项: {', '.join(order)}）")
        wanted.add(key)
    return [k for k in order if k in wanted]


def _security_worst_status(statuses: List[str]) -> str:
    """该台设备最差项 → 设备级结果词：fail→异常、warn→警告、其余→通过
    （na/ok 不恶化状态；全 na 时无法判断的事实由 result.summary.na 体现）。"""
    if "fail" in statuses:
        return "异常"
    if "warn" in statuses:
        return "警告"
    return "通过"


def make_security_check_runner(engine):
    """安全核查（契约 §4 #10）：⏻ 长任务、✂ 可取消，**只读不推配置**。

    params：
    - devices：DeviceEntry 列表或 {path: 清单}（复用 resolve_devices）；
    - items：SECURITY_ORDER 子集（缺省全部 5 项；未知项 → ValueError 中文错误）；
    - port：SSH 端口（默认 22）。

    流程与 v5 SecurityTestPanel._worker 对齐：normalize_devtype 归一 →
    按 SECURITY_ORDER 遍历勾选项 → 命令取 SECURITY_CHECKS[key]["cmds"][厂商]
    （[标题, 命令] → {标题: 命令}）→ engine.run_commands(timeout=25) →
    回显交 engine.judge_security_item 得 (status, detail, advice)。
    取消：task.stop_event 在每台设备循环头与每个核查项之间检查，取消时保留
    已完成部分（行不丢）。单台连接失败不影响其它设备。
    """

    def run(task: TaskState, params: dict, emit) -> dict:
        items = _resolve_security_items(engine, params)
        port_raw = params.get("port", 22)
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            raise ValueError(f"port 必须是整数: {port_raw}") from None
        if not 1 <= port <= 65535:
            raise ValueError(f"port 必须在 1..65535 范围内: {port_raw}")
        devices, notes = resolve_devices(engine, params)
        checks = engine.security_checks
        task.progress["total"] = len(devices)
        emit("task", "running",
             detail=f"开始安全核查（只读，不推配置） · {len(devices)} 台 · "
                    f"{len(items)} 项{notes}")
        rows: List[dict] = []
        summary = {"ok": 0, "warn": 0, "fail": 0, "na": 0}
        for d in devices:
            if task.stop_event.is_set():
                break
            host, devtype = d["host"], d["devtype"]
            devtype_n = str(engine.normalize_devtype(devtype)).lower()
            user, pwd = d.get("user", ""), d.get("password", "")
            task.progress["current"] = host
            row = {"host": host, "devtype": devtype_n, "status": "",
                   "items": [], "summary": {"ok": 0, "warn": 0, "fail": 0, "na": 0}}
            # 设备类型不在 v5 命令表（如 linux）→ 整台跳过、不建连接
            supported = [k for k in items if checks[k]["cmds"].get(devtype_n)]
            if not supported:
                row["status"] = "跳过"
                for key in items:
                    spec = checks[key]
                    row["items"].append({
                        "key": key, "label": spec["label"], "status": "na",
                        "detail": [f"此设备类型（{devtype_n}）暂不支持安全核查"
                                   "（仅支持 huawei/cisco/h3c/ruijie）"],
                        "advice": ""})
                    row["summary"]["na"] += 1
                    summary["na"] += 1
                rows.append(row)
                task.progress["done"] += 1
                emit("device", _device_state("跳过"), device=host,
                     detail="跳过（此设备类型暂不支持安全核查）", payload=row)
                continue
            client = engine.create_client()
            try:
                engine.ssh_connect(client, host, port, user, pwd, timeout=10)
            except Exception as exc:
                engine.close_client(client)
                row["status"] = "失败"
                row["error"] = engine.friendly_error(exc)[:200]
                rows.append(row)
                task.progress["done"] += 1
                emit("device", _device_state("失败"), device=host,
                     detail=row["error"], payload=row)
                continue
            cancelled_mid = False
            for key in items:
                if task.stop_event.is_set():
                    cancelled_mid = True
                    break
                spec = checks[key]
                cmds = spec["cmds"].get(devtype_n)
                if not cmds:      # 理论上 supported 已过滤，防御性处理
                    row["items"].append({
                        "key": key, "label": spec["label"], "status": "na",
                        "detail": [f"此设备类型（{devtype_n}）暂不支持"], "advice": ""})
                    row["summary"]["na"] += 1
                    summary["na"] += 1
                    continue
                try:
                    cmds_dict = {t: c for t, c in cmds}   # [标题, 命令] → {标题: 命令}
                    outputs = engine.run_commands(client, devtype_n, cmds_dict, timeout=25)
                    status, detail, advice = engine.judge_security_item(
                        devtype_n, key, outputs)
                except Exception as exc:
                    status, detail = "na", [f"命令执行失败: {engine.friendly_error(exc)[:160]}"]
                    advice = ""
                row["items"].append({"key": key, "label": spec["label"], "status": status,
                                     "detail": detail, "advice": advice})
                row["summary"][status] = row["summary"].get(status, 0) + 1
                summary[status] = summary.get(status, 0) + 1
            engine.close_client(client)
            if cancelled_mid:
                # 取消发生在核查项之间：只保留已完成的部分（一项都没有则不留行）
                if row["items"]:
                    row["status"] = _security_worst_status(
                        [it["status"] for it in row["items"]])
                    rows.append(row)
                    task.progress["done"] += 1
                    emit("device", _device_state(row["status"]), device=host,
                         detail=f"{row['status']}（中途取消，仅保留已完成项）",
                         payload=row)
                break
            row["status"] = _security_worst_status([it["status"] for it in row["items"]])
            rows.append(row)
            task.progress["done"] += 1
            emit("device", _device_state(row["status"]), device=host,
                 detail=row["status"], payload=row)
        if task.stop_event.is_set():
            emit("task", "cancelled",
                 detail=f"已取消，保留已完成结果 · {len(rows)} 台")
        else:
            emit("task", "ok", detail=f"安全核查完成 · {len(rows)} 台")
        return {"rows": rows, "summary": summary}

    return run


# ── 运行器：主动探测（P1 第五项；契约 §4 #11） ─────────────────────────────
# 单次探测（一次任务一次探测，不循环设备）：icmp/dns/dhcp/arp/vlan 全部透传
# v5 模块级函数（经 engine.py 懒加载），服务层零复制探测逻辑。
# 统一输出形状：{"type", "status", "summary", "data", "evidence", "duration_ms"}。

_PROBE_TYPES = ("icmp", "dns", "dhcp", "arp", "vlan")

# 权限/平台错误 → 中文提示（Linux raw socket 需 root/CAP_NET_RAW；
# Windows 广播/特权操作需管理员）。PermissionError 一律转 failed + 此提示。
_PROBE_PERM_HINT = ("探测权限不足（raw socket/广播发送被拒绝）：Linux 需要 root "
                    "或 CAP_NET_RAW 权限；Windows 需要以管理员身份运行")


def _probe_type(raw) -> str:
    """type 校验（必填，大小写不敏感）；其它值抛 ValueError（中文，→ failed）。"""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("type 必填（icmp / dns / dhcp / arp / vlan）")
    key = raw.strip().lower()
    if key not in _PROBE_TYPES:
        raise ValueError(f"探测类型非法: {raw}（支持: icmp / dns / dhcp / arp / vlan）")
    return key


def _probe_str(raw, name: str) -> str:
    """必填非空字符串参数；其它类型/空串抛 ValueError。"""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{name} 必填")
    return raw.strip()


def _probe_float(value, name: str, lo: float, hi: float,
                 required: bool = True, default: Optional[float] = None) -> float:
    """浮点参数校验（严格：bool/非数字都视为参数错误，不静默截断）。"""
    if value is None:
        if required:
            raise ValueError(f"{name} 必填")
        return default
    if isinstance(value, bool):
        raise ValueError(f"{name} 必须是数字: {value}")
    try:
        v = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} 必须是数字: {value}") from None
    if not lo <= v <= hi:
        raise ValueError(f"{name} 必须在 {lo}..{hi} 范围内: {value}")
    return v


def _probe_ipv4(raw, name: str) -> str:
    """必填 IPv4 校验（inet_pton，拒绝域名/非法格式）。"""
    v = _probe_str(raw, name)
    try:
        socket.inet_pton(socket.AF_INET, v)
    except OSError:
        raise ValueError(f"{name} 必须是合法 IPv4 地址: {raw}") from None
    return v


def _probe_call(ptype: str, fn, *args, **kwargs):
    """调 v5 探测函数：PermissionError → 权限中文提示（failed）；其它异常
    → 统一 RuntimeError 中文包装（不让任务线程裸崩/裸 traceback）。"""
    try:
        return fn(*args, **kwargs)
    except PermissionError as exc:
        raise RuntimeError(f"{ptype} {_PROBE_PERM_HINT} — {exc}") from exc
    except Exception as exc:
        raise RuntimeError(f"{ptype} 探测执行失败: {exc}") from exc


def _probe_result(ptype: str, status: str, summary: str, data: dict,
                  evidence: List[str], started: float) -> dict:
    return {"type": ptype, "status": status, "summary": summary,
            "data": data, "evidence": evidence,
            "duration_ms": round((time.perf_counter() - started) * 1000)}


def make_probe_runner(engine):
    """主动探测（契约 §4 #11）：⏻ 长任务、✂ 可取消。

    params：
    - type（必填，大小写不敏感）：icmp | dns | dhcp | arp | vlan；
    - icmp/vlan：target（必填，IP 或域名）、count（1–20，默认 4）、
      timeout（0.2–10 秒，默认 2.0）；
    - dns：dns_server（必填 IPv4）、domain（默认 www.baidu.com）、
      expected_ip（可选）、timeout（0.2–30 秒，默认 5.0）；
    - dhcp：timeout（1–30 秒，默认 6.0）；
    - arp：ip（必填）、repeat（1–10，默认 3）、timeout（0.2–10 秒，默认 2.0）。

    统一输出：{"type", "status"(ok|warn|fail|na), "summary"(一句中文结论),
    "data"(按类型结构化字段), "evidence"(文本行), "duration_ms"}。

    取消（✂）：阻塞探测（icmp/vlan 多包、arp 多轮、dhcp 广播等待）调用前
    检查 task.stop_event；调用返回后再检查一次——取消后任务 cancelled、
    已产生的阶段事件保留。dhcp_probe 单次最长 30s 无法中途打断，只能在
    调用前检查（docs/LINUX_SERVICE.md §4.4 已注明）。
    """

    def run(task: TaskState, params: dict, emit) -> dict:
        # ── 参数校验全部在探测启动前完成（ValueError → 任务 failed） ──
        ptype = _probe_type(params.get("type"))
        if ptype in ("icmp", "vlan"):
            target = _probe_str(params.get("target"), "target")
            count = _traffic_int(params.get("count", 4), "count", 1, 20,
                                 required=False, default=4)
            timeout = _probe_float(params.get("timeout", 2.0), "timeout",
                                   0.2, 10.0, required=False, default=2.0)
        elif ptype == "dns":
            dns_server = _probe_ipv4(params.get("dns_server"), "dns_server")
            domain = _probe_str(params.get("domain", "www.baidu.com"), "domain")
            expected_ip = params.get("expected_ip") or ""
            if expected_ip and not isinstance(expected_ip, str):
                raise ValueError(f"expected_ip 必须是字符串: {expected_ip}")
            expected_ip = expected_ip.strip()
            timeout = _probe_float(params.get("timeout", 5.0), "timeout",
                                   0.2, 30.0, required=False, default=5.0)
        elif ptype == "dhcp":
            timeout = _probe_float(params.get("timeout", 6.0), "timeout",
                                   1.0, 30.0, required=False, default=6.0)
        else:  # arp
            ip = _probe_str(params.get("ip"), "ip")
            repeat = _traffic_int(params.get("repeat", 3), "repeat", 1, 10,
                                  required=False, default=3)
            timeout = _probe_float(params.get("timeout", 2.0), "timeout",
                                   0.2, 10.0, required=False, default=2.0)

        started = time.perf_counter()
        emit("task", "running",
             detail=f"开始主动探测 · {ptype}" + (
                 f" → {params.get('target') or params.get('ip') or params.get('dns_server') or '本机网段'}"))
        task.progress["total"] = 1
        if task.stop_event.is_set():
            emit("task", "cancelled", detail="已取消，未执行探测")
            return _probe_result(ptype, "na", "已取消，未执行探测", {}, [], started)

        evidence: List[str] = []
        if ptype == "icmp" or ptype == "vlan":
            fn = engine.icmp_ping if ptype == "icmp" else engine.vlan_probe
            reachable, rtts, err = _probe_call(
                ptype, fn, target, count=count, timeout=timeout)
            label = "ICMP" if ptype == "icmp" else "VLAN"
            rtts = list(rtts or [])
            avg = round(sum(rtts) / len(rtts), 1) if rtts else None
            evidence = [f"第 {i} 包: {r} ms" for i, r in enumerate(rtts, 1)]
            if err:
                evidence.append(str(err))
            if reachable:
                status = "ok"
                summary = (f"{label} 可达 · {len(rtts)} 包应答 · 平均 {avg} ms"
                           if rtts else f"{label} 可达（无时延样本）")
            else:
                status = "fail"
                summary = f"{label} 不可达" + (f"（{err}）" if err else "（无应答）")
            data = {"target": target, "count": count, "timeout": timeout,
                    "reachable": bool(reachable), "rtts_ms": rtts,
                    "avg_rtt_ms": avg, "err": err}
        elif ptype == "dns":
            status, answers, rtt, err = _probe_call(
                ptype, engine.dns_probe, dns_server, domain=domain,
                expected_ip=expected_ip, timeout=timeout)
            if err:
                evidence.append(str(err))
            evidence.extend(f"A 记录: {a}" for a in (answers or []))
            _dns_sum = {"ok": "DNS 查询正常", "warn": "DNS 解析结果与预期不符（疑似重定向/劫持）",
                        "fail": "DNS 查询失败", "na": "DNS 参数错误"}
            summary = _dns_sum.get(status, f"DNS 状态: {status}")
            if err:
                summary += f"（{err}）"
            data = {"dns_server": dns_server, "domain": domain,
                    "expected_ip": expected_ip or None, "timeout": timeout,
                    "answers": list(answers or []), "rtt_ms": rtt, "err": err}
        elif ptype == "dhcp":
            servers, err = _probe_call(ptype, engine.dhcp_probe, timeout)
            servers = list(servers or [])
            if err:
                status = "fail"
                summary = f"DHCP 探测失败：{err}"
                evidence.append(str(err))
            elif not servers:
                status = "fail"
                summary = "未发现任何 DHCP 服务器应答（超时内无 Offer）"
            elif len(servers) == 1:
                status = "ok"
                summary = "仅 1 台 DHCP 服务器应答（正常）"
            else:
                status = "warn"
                summary = f"发现 {len(servers)} 台 DHCP 服务器应答 — 疑似私接路由器/非法 DHCP"
            evidence.extend(
                f"服务器 {s.get('ip', '?')} → 分配 {s.get('yiaddr', '?')}"
                f"（{s.get('rtt', '?')} ms）" for s in servers)
            data = {"timeout": timeout, "servers": servers}
        else:  # arp
            macs, status, err = _probe_call(ptype, engine.arp_probe, ip,
                                            repeat=repeat, timeout=timeout)
            macs = list(macs or [])
            if err:
                evidence.append(str(err))
            evidence.extend(f"采样 MAC: {m}" for m in macs)
            _arp_sum = {"ok": "单一稳定 MAC，无冲突",
                        "warn": "ARP 采样异常（多个 MAC 或跨网段无法判断）",
                        "fail": "目标不可达且无 ARP 条目"}
            summary = _arp_sum.get(status, f"ARP 状态: {status}")
            if err:
                summary += f"（{err}）"
            data = {"ip": ip, "repeat": repeat, "timeout": timeout,
                    "macs": macs, "err": err}
        task.progress["done"] = 1
        if task.stop_event.is_set():
            # 探测已跑完但期间被取消：保留结果，任务级状态由管理器置 cancelled
            emit("task", "cancelled", detail="已取消（探测已完成，结果保留）")
        else:
            emit("task", "ok", detail=summary)
        return _probe_result(ptype, status, summary, data, evidence, started)

    return run


# ── 运行器：环路告警·在线两轮采样（P1；契约 §4 #12） ─────────────────────────
# 同一批设备跑两轮相同命令集（默认间隔 30 分钟，按**实际耗时**记录并展示），
# 解析/判定 100% 经 engine.py 懒加载透传 v5 ring_parsers / ring_analyze /
# ring_rules——服务层零复制规则。采样串行（不实现 workers）；单台异常只记
# 设备级错误/warning，不中断整个任务。结果不含 samples1/samples2 全量（体积大）。

_RING_DEVICE_CLASSES = ("core", "aggregation", "access")


def _ring_interval_text(sec: float) -> str:
    """间隔秒数 → 人话文本（x 小时 y 分 z 秒 / x 分 y 秒 / z 秒）。
    契约要求按**实际耗时**展示，不用配置的 30 分钟写死。"""
    sec = max(0, int(round(sec or 0)))
    hours, rem = divmod(sec, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours} 小时 {minutes} 分 {secs} 秒"
    if minutes:
        return f"{minutes} 分 {secs} 秒"
    return f"{secs} 秒"


def make_ring_online_runner(engine):
    """环路告警·在线两轮采样（契约 §4 #12）：⏻ 长任务、✂ 可取消。

    params：
    - devices：DeviceEntry 列表或 {path: 清单}（复用 resolve_devices；空 → ValueError）；
    - commands：可选 list[str] 或 {标题: 命令}（显式传空 → ValueError；缺省按
      设备类型取 engine.ring_commands(devtype)，命令集为空（如 linux）→ 跳过该台并记 warning）；
    - interval_seconds：两轮间隔秒 0..86400，默认 1800（0 = 立即第二轮，测试用）；
      也接受 interval_minutes 别名（interval_seconds 优先）；非法 → ValueError 中文；
    - rules / criteria：勾选判据 id 列表，缺省 engine.ring_default_enabled()；
      未知 id 忽略并计入 warnings（全部无效 → ValueError 中文）；
    - device_class：core/aggregation/access，默认 aggregation；非法 → ValueError 中文。

    流程（与 v5 ring_panel._work_online 对齐，但采样串行）：第 1 轮逐台采样
    （单台异常只记 error）→ 等待间隔（≤1s 分片 sleep，片间检查 stop_event 并
    emit 剩余秒数进度）→ 第 2 轮采样 → 解析（空输出 dict 也照 v5 解析）→
    analyze_samples(两轮差分, 实际间隔) → 汇总 result。实际间隔
    actual = max(1.0, 第2轮开始时刻 - 第1轮开始时刻)。
    取消：采样逐台检查、等待阶段每片检查；取消即返回 {"cancelled": True, ...}
    （manager 置 state=cancelled）。
    """

    def run(task: TaskState, params: dict, emit) -> dict:
        # ── 参数校验全部在采样启动前完成（ValueError → 任务 failed） ──
        devices, notes = resolve_devices(engine, params)
        if not devices:
            raise ValueError("设备列表为空：params.devices 至少需要一台设备")
        # interval_seconds 优先；interval_minutes 别名（分 → 秒后统一校验）
        if params.get("interval_seconds") is not None:
            cfg = _probe_float(params.get("interval_seconds"), "interval_seconds",
                               0.0, 86400.0)
        elif params.get("interval_minutes") is not None:
            cfg = _probe_float(params.get("interval_minutes"), "interval_minutes",
                               0.0, 1440.0) * 60.0
        else:
            cfg = 1800.0
        device_class = str(params.get("device_class") or "aggregation").strip().lower()
        if device_class not in _RING_DEVICE_CLASSES:
            raise ValueError(f"device_class 非法: {params.get('device_class')!r}"
                             f"（支持: {' / '.join(_RING_DEVICE_CLASSES)}）")
        # commands：显式传入（含空列表/空字典）→ 校验；缺省 → 按设备类型
        cmds_global = None
        if params.get("commands") is not None:
            cmds_global = _normalize_commands(params.get("commands"))
            if not cmds_global:
                raise ValueError("commands 不能为空（缺省时按设备类型使用默认命令集）")
        # rules / criteria：未知 id 忽略并计 warning；全部无效 → ValueError
        warnings: List[str] = []
        if notes:
            warnings.append(notes)
        raw_rules = params.get("rules")
        if raw_rules is None:
            raw_rules = params.get("criteria")
        if raw_rules is None:
            ids = list(engine.ring_default_enabled())
        else:
            if not isinstance(raw_rules, list):
                raise ValueError("rules/criteria 必须是规则 id 列表")
            available = engine.ring_available_rules()
            ids, unknown = [], []
            for rid in raw_rules:
                key = str(rid or "").strip()
                if key in available:
                    if key not in ids:
                        ids.append(key)
                else:
                    unknown.append(key)
            if unknown:
                warnings.append(f"忽略未知判据 id: {', '.join(unknown)}")
            if not ids:
                raise ValueError(f"rules/criteria 全部无效（可用判据 id: "
                                 f"{', '.join(sorted(available))}）")

        task.progress["total"] = len(devices) * 2
        emit("task", "running",
             detail=f"开始环路在线两轮采样 · {len(devices)} 台 · "
                    f"间隔 {cfg:g} 秒 · 判据 {len(ids)} 项{notes}")
        rows: Dict[str, dict] = {}
        for d in devices:
            rows[d["host"]] = {"devtype": str(engine.normalize_devtype(d.get("devtype"))).lower(),
                               "round1_ok": False, "round2_ok": False, "errors": []}

        def device_rows_snapshot() -> List[dict]:
            return [{"host": d["host"], "devtype": rows[d["host"]]["devtype"],
                     "device_class": device_class,
                     "round1_ok": rows[d["host"]]["round1_ok"],
                     "round2_ok": rows[d["host"]]["round2_ok"],
                     "error": "; ".join(rows[d["host"]]["errors"]) or None}
                    for d in devices]

        def cancel_result() -> dict:
            return {"kind": "ring_online", "two_round": True, "cancelled": True,
                    "configured_interval_seconds": cfg,
                    "warnings": warnings, "devices": device_rows_snapshot()}

        def sample_round(round_no: int):
            """一轮串行采样 → {host: 命令输出 dict}；中途取消返回 None。"""
            raw: Dict[str, dict] = {}
            for d in devices:
                if task.stop_event.is_set():
                    return None
                host = d["host"]
                row = rows[host]
                devtype = row["devtype"]
                user, pwd = d.get("user", ""), d.get("password", "")
                task.progress["current"] = f"第 {round_no} 轮 · {host}"
                cmd_map = (cmds_global if cmds_global is not None
                           else {c: c for c in engine.ring_commands(devtype)})
                if not cmd_map:
                    # 设备类型没有命令集（如 linux）→ 整台跳过、不建连接
                    if round_no == 1:
                        warnings.append(f"{host}: 设备类型 {devtype} 无采样命令，跳过")
                        row["errors"].append("跳过（设备类型无采样命令集）")
                    emit("device", _device_state("跳过"), device=host,
                         detail=f"第 {round_no} 轮: 跳过（无采样命令）",
                         payload={"host": host, "round": round_no, "ok": False,
                                  "error": "无采样命令"})
                    task.progress["done"] += 1
                    continue
                task.progress["done"] += 1
                client = engine.create_client()
                ok, err = True, None
                try:
                    engine.ssh_connect(client, host, 22, user, pwd, timeout=10)
                    outs = engine.run_commands(client, devtype, dict(cmd_map), timeout=30)
                    raw[host] = outs or {}
                except Exception as exc:
                    ok = False
                    err = engine.friendly_error(exc)[:200]
                    row["errors"].append(f"第 {round_no} 轮: {err}")
                    warnings.append(f"{host} 第 {round_no} 轮采样失败: {err}")
                    raw[host] = {}          # 照 v5 做法：空输出 dict 也照样解析
                finally:
                    engine.close_client(client)
                if ok:
                    row[f"round{round_no}_ok"] = True
                emit("device", "ok" if ok else "failed", device=host,
                     detail=(f"第 {round_no} 轮采样成功" if ok
                             else f"第 {round_no} 轮采样失败: {err}"),
                     payload={"host": host, "round": round_no, "ok": ok, "error": err})
            return raw

        # ── 第 1 轮 ──
        t1 = time.time()
        raw1 = sample_round(1)
        if raw1 is None:
            emit("task", "cancelled", detail="已取消（第 1 轮采样中断）")
            return cancel_result()
        # ── 等待间隔：≤1s 分片 sleep，每片检查取消并 emit 剩余秒数 ──
        wait_until = t1 + cfg
        while not task.stop_event.is_set():
            now = time.time()
            if now >= wait_until:
                break
            emit("log", detail=f"等待第 2 轮（剩余约 {wait_until - now:.0f} 秒）")
            time.sleep(min(1.0, wait_until - now))
        if task.stop_event.is_set():
            emit("task", "cancelled", detail="已取消（等待第 2 轮期间）")
            return cancel_result()
        # ── 第 2 轮 ──
        t2 = time.time()
        raw2 = sample_round(2)
        if raw2 is None:
            emit("task", "cancelled", detail="已取消（第 2 轮采样中断）")
            return cancel_result()
        # 契约：采样间隔按**实际耗时**记录并展示（两轮开始时刻差，最小 1.0 秒）
        actual = max(1.0, t2 - t1)

        # ── 解析（跳过无命令集的设备；空输出 dict 也照 v5 解析） ──
        task.progress["current"] = "解析并判定…"
        emit("task", "running",
             detail=f"两轮采样完成（实际间隔 {actual:.1f} 秒），开始解析判定")
        s1: Dict[str, dict] = {}
        s2: Dict[str, dict] = {}
        for d in devices:
            host = d["host"]
            if host not in raw1:
                continue
            devtype = rows[host]["devtype"]
            s1[host] = engine.ring_parse_sample(raw1.get(host, {}), device=host,
                                                vendor=devtype, ts=0.0,
                                                device_class=device_class)
            s2[host] = engine.ring_parse_sample(raw2.get(host, {}), device=host,
                                                vendor=devtype, ts=actual,
                                                device_class=device_class)

        def _tick(msg, cur, total):
            task.progress["current"] = msg
            emit("log", detail=f"{msg} ({cur}/{total})")

        res = engine.ring_analyze(s1, s2, rules=None, enabled=ids,
                                  device_class=device_class, interval_seconds=actual,
                                  progress=_tick)
        summary = dict(res.get("summary") or {})
        summary["interval_seconds"] = actual
        # 与 actual 不一致时覆盖为按实际耗时生成的人话文本（契约：不写死 30 分钟）
        summary["interval_text"] = _ring_interval_text(actual)
        task.progress["done"] = task.progress["total"]
        emit("task", "ok",
             detail=f"环路两轮采样完成 · 实际间隔 {summary['interval_text']} · "
                    f"告警 {summary.get('total', 0)} 条 · 故障 {summary.get('faults_total', 0)} 个")
        return {
            "kind": "ring_online",
            "two_round": True,
            "interval_seconds": actual,
            "configured_interval_seconds": cfg,
            "interval_text": summary["interval_text"],
            "summary": summary,
            "alerts": res.get("alerts", []),
            "faults": res.get("faults", []),
            "warnings": warnings + list(res.get("warnings") or []),
            "devices": device_rows_snapshot(),
        }

    return run


# ── 管理器装配 ────────────────────────────────────────────────────────────

def build_manager(engine=None) -> TaskManager:
    from .engine import HeadlessEngine
    engine = engine or HeadlessEngine()
    mgr = TaskManager()
    mgr.register("connectivity", make_connectivity_runner(engine))
    mgr.register("inspect_single", make_inspect_runner(engine))
    mgr.register("inspect_batch", make_inspect_runner(engine))
    mgr.register("backup", make_backup_runner(engine))
    mgr.register("baseline", make_baseline_runner(engine))
    mgr.register("traffic_send", make_traffic_send_runner(engine))
    mgr.register("traffic_recv", make_traffic_recv_runner(engine))
    mgr.register("security_check", make_security_check_runner(engine))
    mgr.register("probe", make_probe_runner(engine))
    mgr.register("ring_online", make_ring_online_runner(engine))
    return mgr


# ── 本地操作（非任务，API/CLI 直接调） ────────────────────────────────────

def op_gateways(engine) -> List[dict]:
    return [{"display": d, "ip": ip} for d, ip in engine.detect_gateways()]


def op_templates(engine, vendor: str = "") -> dict:
    data = engine.load_templates() or {}
    templates = data.get("templates", data)
    if vendor:
        out = {}
        for name, t in templates.items():
            cmds = (t.get("commands") or {}).get(vendor.lower())
            if cmds:
                out[name] = {"desc": t.get("desc", ""), "commands": {vendor.lower(): cmds}}
        return out
    return templates


def _read_json(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def _write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)


# 进共享文件的元数据字段白名单——password/user 等凭据字段绝不进快照
_UNIFIED_PROFILE_FIELDS = ("name", "host", "port", "devtype")


def _sync_unified_inventory(profiles: list) -> None:
    """把本地连接档案快照同步进共享清单文件（opt-in，零硬依赖）。

    仅当环境变量 ``UNIFIED_INVENTORY_DIR`` 已设置且 ``inventory_store`` 库
    可导入时才生效，缺一即零行为变化 no-op；快照按
    ``_UNIFIED_PROFILE_FIELDS`` 白名单只带元数据（凭据不进）；双写的任何
    异常只记 warning，绝不阻塞本地保存主流程。
    """
    try:
        if not os.environ.get("UNIFIED_INVENTORY_DIR"):
            return
        try:
            from inventory_store import sync_local_tool
        except ImportError:
            return  # 库未安装：保持零安装气质，静默跳过
        snapshot = {"profiles": [
            {k: p.get(k, "") for k in _UNIFIED_PROFILE_FIELDS} for p in profiles]}
        sync_local_tool("perch", snapshot)
    except Exception:
        logging.getLogger(__name__).warning(
            "unified inventory sync failed (ignored)", exc_info=True)


def op_profiles_list(engine) -> List[dict]:
    import netinspect_secrets as vault
    items = _read_json(engine.profiles_file, [])
    out = []
    for p in items:
        q = dict(p)
        q["password"] = "******"                      # 红线：永不出明文/token
        q["_kind"] = vault.protection_kind(str(p.get("password", "")))
        out.append(q)
    return out


def op_profile_save(engine, profile: dict) -> dict:
    import netinspect_secrets as vault
    if not profile.get("name"):
        raise ValueError("档案 name 必填")
    items = _read_json(engine.profiles_file, [])
    token = vault.protect(str(profile.get("password", "")))
    entry = {"name": profile["name"], "host": profile.get("host", ""),
             "port": int(profile.get("port", 22) or 22),
             "user": profile.get("user", ""), "password": token,
             "devtype": profile.get("devtype", "")}
    for i, p in enumerate(items):
        if p.get("name") == entry["name"]:
            items[i] = entry
            break
    else:
        items.append(entry)
    _write_json(engine.profiles_file, items)
    _sync_unified_inventory(items)
    return {"saved": entry["name"], "kind": vault.protection_kind(token)}


def op_profile_delete(engine, name: str) -> dict:
    items = _read_json(engine.profiles_file, [])
    left = [p for p in items if p.get("name") != name]
    _write_json(engine.profiles_file, left)
    _sync_unified_inventory(left)
    return {"deleted": name, "removed": len(items) - len(left)}


def op_presets_list(engine) -> List[dict]:
    return _read_json(engine.presets_file, {"presets": []}).get("presets", [])


def op_preset_save(engine, preset: dict) -> dict:
    if not preset.get("name"):
        raise ValueError("预设 name 必填")
    data = _read_json(engine.presets_file, {"presets": []})
    items = data.get("presets", [])
    entry = {"name": preset["name"], "devtype": preset.get("devtype", ""),
             "cmds": _normalize_commands(preset.get("cmds") or {})}
    for i, p in enumerate(items):
        if p.get("name") == entry["name"]:
            items[i] = entry
            break
    else:
        items.append(entry)
    _write_json(engine.presets_file, {"presets": items})
    return {"saved": entry["name"]}


def op_preset_delete(engine, name: str) -> dict:
    data = _read_json(engine.presets_file, {"presets": []})
    items = [p for p in data.get("presets", []) if p.get("name") != name]
    _write_json(engine.presets_file, {"presets": items})
    return {"deleted": name}


def op_reports(engine) -> List[dict]:
    d = engine.report_dir
    if not os.path.isdir(d):
        return []
    out = []
    for name in os.listdir(d):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            st = os.stat(p)
            out.append({"name": name, "bytes": st.st_size,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                        "mtime_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))})
    out.sort(key=lambda r: r["mtime"], reverse=True)
    return out[:100]


# ── 报告导出 / 下载（P1；契约 §3 #14/#15/#6、§6、§7） ─────────────────────

REPORT_FORMATS = ("html", "csv", "xlsx")
REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_REPORT_LOCK = threading.Lock()
_CONNECTIVITY_CSV_HEADER = ["host", "type", "ping", "tcp22", "ssh", "elapsed",
                            "result", "detail"]


class ReportExportError(Exception):
    """报告导出/下载的业务错误（携带 HTTP 语义，供 API 层映射为 JSON 错误体）。"""

    def __init__(self, status_code: int, error: str, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.error = error
        self.detail = detail


def _remove_quietly(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _unique_report_path(report_dir: str, stem: str, ext: str) -> str:
    """返回 report_dir 下尚未占用的路径：stem.ext；同秒重名追加 _1、_2…（不覆盖）。"""
    candidate = os.path.join(report_dir, f"{stem}{ext}")
    idx = 1
    while os.path.exists(candidate):
        candidate = os.path.join(report_dir, f"{stem}_{idx}{ext}")
        idx += 1
    return candidate


def _inspection_tuples(task: TaskState) -> List[tuple]:
    """任务结果 InspectionResult[] → 引擎 generate_*_report 期望的五元组列表。"""
    result = task.result
    rows = result.get("results") if isinstance(result, dict) else None
    if not isinstance(rows, list):
        raise ReportExportError(409, "task_result_unavailable",
                                "任务结果中没有可导出的巡检结果")
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        cmds = []
        for item in row.get("cmds_output") or []:
            if isinstance(item, dict):
                cmds.append((str(item.get("title", "")), str(item.get("output", ""))))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                cmds.append((str(item[0]), str(item[1])))
        alerts = [a for a in (row.get("alerts") or []) if isinstance(a, dict)]
        out.append((row.get("host", ""), row.get("devtype", ""),
                    row.get("status", ""), cmds, alerts))
    return out


def _connectivity_rows(task: TaskState) -> List[dict]:
    result = task.result
    rows = result.get("rows") if isinstance(result, dict) else None
    if not isinstance(rows, list):
        raise ReportExportError(409, "task_result_unavailable",
                                "任务结果中没有可导出的连通性结果")
    return [r for r in rows if isinstance(r, dict)]


def _write_connectivity_csv(rows: List[dict], path: str) -> None:
    """连通性 CSV：utf-8-sig（BOM）+ 与 GUI export_connectivity 相同的 8 列表头。"""
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(_CONNECTIVITY_CSV_HEADER)
        for r in rows:
            writer.writerow([r.get("host", ""), r.get("type", ""),
                             r.get("ping", ""), r.get("tcp", ""),
                             r.get("ssh", ""), r.get("ms", ""),
                             r.get("result", ""), r.get("detail", "")])


def op_export_report(engine, task: TaskState, fmt: str) -> dict:
    """从已完成任务结果导出报告到 engine.report_dir，返回对外 JSON 字段。"""
    fmt = str(fmt or "").strip().lower()
    if fmt not in REPORT_FORMATS:
        raise ReportExportError(400, "invalid_format",
                                "format 必须是 html / csv / xlsx 之一")
    if task.state != "ok":
        raise ReportExportError(409, "task_not_ready",
                                f"任务尚未成功完成（当前状态：{task.state}）")
    kind = task.kind
    if kind in ("inspect_single", "inspect_batch"):
        results = _inspection_tuples(task)
        report_dir = engine.report_dir
        os.makedirs(report_dir, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        with _REPORT_LOCK:
            path = _unique_report_path(report_dir, f"report_{ts}", f".{fmt}")
            try:
                if fmt == "html":
                    engine.generate_html_report(results, path)
                elif fmt == "csv":
                    engine.generate_csv_report(results, path)
                else:
                    engine.generate_excel_report(results, path)
            except ImportError as exc:
                _remove_quietly(path)
                raise ReportExportError(
                    500, "missing_dependency",
                    "缺少可选依赖 openpyxl，无法导出 xlsx（pip install openpyxl）："
                    f"{exc}") from exc
            except ReportExportError:
                _remove_quietly(path)
                raise
            except Exception as exc:
                _remove_quietly(path)
                raise ReportExportError(500, "export_failed",
                                        f"生成报告失败：{exc}") from exc
    elif kind == "connectivity":
        if fmt != "csv":
            raise ReportExportError(400, "unsupported_format",
                                    "connectivity 任务仅支持 csv 导出（契约 §3 #6）")
        rows = _connectivity_rows(task)
        report_dir = engine.report_dir
        os.makedirs(report_dir, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        with _REPORT_LOCK:
            path = _unique_report_path(report_dir, f"connectivity_{ts}", ".csv")
            try:
                _write_connectivity_csv(rows, path)
            except Exception as exc:
                _remove_quietly(path)
                raise ReportExportError(500, "export_failed",
                                        f"生成报告失败：{exc}") from exc
    else:
        raise ReportExportError(400, "unsupported_task_kind",
                                f"任务类型 {kind} 不支持报告导出")
    name = os.path.basename(path)
    return {"name": name, "format": fmt, "size": os.path.getsize(path),
            "task_id": task.id, "download": f"/api/reports/{name}"}


def op_report_file(engine, name: str) -> str:
    """校验报告名白名单（[A-Za-z0-9._-]+，禁 / \\ .. 空名）并返回实际文件路径。"""
    if not isinstance(name, str) or not name or ".." in name \
            or "/" in name or "\\" in name or not REPORT_NAME_RE.fullmatch(name):
        raise ReportExportError(
            400, "invalid_report_name",
            "报告名只允许 [A-Za-z0-9._-]+，且不得包含 / \\ 或 ..")
    path = os.path.join(engine.report_dir, name)
    if not os.path.isfile(path):
        raise ReportExportError(404, "report_not_found", f"报告不存在: {name}")
    return path
