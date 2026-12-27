#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_service.py —— Linux 服务化骨架测试（netinspect_service）

分层：
1. 纯函数：_redact 脱敏、resolve_devices 归一；
2. 任务管理器：生命周期（ok/failed/cancelled）、事件流；
3. 运行器：用 FakeEngine（HeadlessEngine 接缝替身）验证连通性/巡检/备份的
   编排逻辑与结果词表——不碰真实网络与 SSH；
4. 凭据档案 CRUD：落盘必须是 vault token、对外视图必须掩码（红线 §8.2）；
5. CLI 解析器；
6. API 冒烟（fastapi 未安装时自动跳过——Windows 开发机默认不装 service extra；
   CI 装 .[dev,service]，WSL 真机另走端到端验证）。
"""
from __future__ import annotations

import json
import os
import threading
import time

import pytest

from netinspect_service.cli import build_parser
from netinspect_service.tasks import (TaskManager, _redact, build_manager,
                                      op_profile_save, op_profiles_list,
                                      resolve_devices)

try:
    from fastapi.testclient import TestClient
    HAS_FASTAPI = True
except ImportError:          # Windows 开发机默认不装 service extra → API 用例跳过
    HAS_FASTAPI = False

requires_fastapi = pytest.mark.skipif(not HAS_FASTAPI,
                                      reason="未安装 service extra（fastapi）")


# ── FakeEngine：HeadlessEngine 全部接缝的替身 ─────────────────────────────

class FakeEngine:
    def __init__(self, data_dir, ping_ok=True, tcp_ok=True, ssh_raises=None,
                 output="ok-output", anomalies=None, devices=None,
                 gateways=None):
        self.data_dir = str(data_dir)
        self.ping_ok = ping_ok
        self.tcp_ok = tcp_ok
        self.ssh_raises = ssh_raises
        self.output = output
        self.anomalies = anomalies or []
        self.devices = devices if devices is not None else [
            ("192.0.2.1", "huawei", "admin", "SECRET-PWD", ["display version"])]
        self.gateways = gateways if gateways is not None else [("192.0.2.254  (eth0)", "192.0.2.254")]
        self.closed = 0
        self.stop_event = threading.Event()

    # 网络接缝
    def icmp_ping(self, host, count=4, timeout=2.0):
        return (self.ping_ok, [1.0] if self.ping_ok else [], None)

    def tcp_check(self, host, port=22, timeout=2.5):
        return (self.tcp_ok, "1 ms" if self.tcp_ok else "Connection refused")

    def create_client(self):
        return object()

    def ssh_connect(self, client, host, port, user, pwd, timeout=10):
        if self.ssh_raises:
            raise self.ssh_raises
        return None

    def run_commands(self, client, devtype, cmds, timeout=30, silence_rounds=20):
        return {title: self.output for title in cmds}

    def close_client(self, client):
        self.closed += 1

    def friendly_error(self, exc):
        return str(exc)

    # 解析/规则接缝
    def detect_anomalies(self, devtype, title, output):
        return list(self.anomalies)

    def normalize_devtype(self, raw):
        return str(raw or "cisco").lower()

    def parse_devices(self, path):
        return (list(self.devices), [])

    @property
    def default_commands(self):
        return {"huawei": {"Version": "display version"}}

    @property
    def config_commands(self):
        return {"huawei": "display current-configuration",
                "cisco": "show running-config"}

    @property
    def smoke_commands(self):
        return {"huawei": "display version"}

    def detect_gateways(self):
        return list(self.gateways)

    def load_templates(self):
        return {"templates": {"硬件健康": {"desc": "d", "commands": {"huawei": {"t": "c"}}}}}

    # 文件接缝（全部指向 tmp）
    @property
    def profiles_file(self):
        return os.path.join(self.data_dir, "profiles.json")

    @property
    def presets_file(self):
        return os.path.join(self.data_dir, "presets.json")

    @property
    def backup_dir(self):
        return os.path.join(self.data_dir, "backups")

    @property
    def report_dir(self):
        return os.path.join(self.data_dir, "reports")

    @property
    def baseline_dir(self):
        return os.path.join(self.data_dir, "baselines")

    def baseline_name(self, host):
        return str(host) + ".cfg"

    def baseline_compare(self, old, new):
        if not old:
            return ("新基线", len(new.splitlines()), 0)
        if old == new:
            return ("一致", 0, 0)
        return ("已变更", 1, 1)

    def config_hash(self, text):
        return "abcd1234ef56" + str(len(text))


def _wait_task(mgr, task_id, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        task = mgr.get(task_id)
        if task.ended_at is not None:
            return task
        time.sleep(0.05)
    raise AssertionError(f"任务 {task_id} 超时未完成")


# ── 1. 纯函数 ─────────────────────────────────────────────────────────────

def test_redact_masks_passwords():
    out = _redact({"password": "s3cret", "user": "admin",
                   "nested": {"pwd": "x", "token": "y", "ok": 1},
                   "items": [{"password": "z"}]})
    assert out["password"] == "******"
    assert out["user"] == "admin"
    assert out["nested"]["pwd"] == "******"
    assert out["nested"]["token"] == "******"
    assert out["nested"]["ok"] == 1
    assert out["items"][0]["password"] == "******"


def test_resolve_devices_from_list_and_path(tmp_path):
    eng = FakeEngine(tmp_path)
    devices, notes = resolve_devices(eng, {"devices": [{"host": "h", "devtype": "huawei"}]})
    assert devices == [{"host": "h", "devtype": "huawei"}] and notes == ""
    devices, notes = resolve_devices(eng, {"devices": {"path": "whatever.txt"}})
    assert devices[0]["host"] == "192.0.2.1"
    assert devices[0]["password"] == "SECRET-PWD"
    with pytest.raises(ValueError):
        resolve_devices(eng, {})


# ── 2. 任务管理器生命周期 ─────────────────────────────────────────────────

def test_task_manager_lifecycle_ok():
    mgr = TaskManager()

    def runner(task, params, emit):
        emit("task", "running", detail="go")
        emit("device", "ok", device="d1", detail="fine")
        return {"n": 1}

    mgr.register("dummy", runner)
    task = mgr.start("dummy", {"password": "x"})
    done = _wait_task(mgr, task.id)
    assert done.state == "ok"
    assert done.result == {"n": 1}
    kinds = [e.kind for e in done.events]
    assert kinds == ["task", "device", "done"]
    public = done.public()
    assert public["params"]["password"] == "******"      # 脱敏
    assert public["result"] == {"n": 1}


def test_task_manager_cancel():
    mgr = TaskManager()

    def runner(task, params, emit):
        for _ in range(200):
            if task.stop_event.is_set():
                emit("task", "cancelled", detail="stopped")
                return {"partial": True}
            time.sleep(0.02)
        return {"partial": False}

    mgr.register("slow", runner)
    task = mgr.start("slow")
    time.sleep(0.1)
    mgr.cancel(task.id)
    done = _wait_task(mgr, task.id)
    assert done.state == "cancelled"
    assert done.result == {"partial": True}


def test_task_manager_unknown_kind():
    mgr = TaskManager()
    with pytest.raises(KeyError):
        mgr.start("nope")


# ── 3. 运行器（FakeEngine） ───────────────────────────────────────────────

def test_connectivity_runner_all_pass(tmp_path):
    eng = FakeEngine(tmp_path)
    mgr = build_manager(eng)
    task = mgr.start("connectivity", {"devices": {"path": "x.txt"}})
    done = _wait_task(mgr, task.id)
    assert done.state == "ok"
    row = done.result["rows"][0]
    assert row["result"] == "通过" and row["ssh"] == "成功"
    assert eng.closed == 1                                # 通道必关
    states = [e.state for e in done.events if e.kind == "device"]
    assert states == ["ok"]


def test_connectivity_runner_unreachable(tmp_path):
    eng = FakeEngine(tmp_path, ping_ok=False, tcp_ok=False)
    mgr = build_manager(eng)
    task = mgr.start("connectivity", {"devices": [{"host": "198.51.100.9", "devtype": "huawei"}]})
    done = _wait_task(mgr, task.id)
    assert done.result["rows"][0]["result"] == "不可达"
    assert [e.state for e in done.events if e.kind == "device"] == ["failed"]


def test_connectivity_runner_ssh_fail(tmp_path):
    eng = FakeEngine(tmp_path, ssh_raises=RuntimeError("Authentication failed"))
    mgr = build_manager(eng)
    task = mgr.start("connectivity", {"devices": {"path": "x.txt"}})
    done = _wait_task(mgr, task.id)
    row = done.result["rows"][0]
    assert row["result"] == "SSH 失败" and "Authentication failed" in row["detail"]


def test_inspect_runner_mixed_statuses(tmp_path):
    eng = FakeEngine(tmp_path, devices=[
        ("192.0.2.1", "huawei", "admin", "p", ["display version"]),
        ("192.0.2.2", "huawei", "admin", "p", ["display version"]),
    ])
    # 第二台认证失败：用 ssh_raises 会让两台都失败，这里改为按 host 区分
    real_connect = eng.ssh_connect

    def connect(client, host, port, user, pwd, timeout=10):
        if host == "192.0.2.2":
            raise ConnectionRefusedError("Connection refused")
        return real_connect(client, host, port, user, pwd, timeout)

    eng.ssh_connect = connect
    mgr = build_manager(eng)
    task = mgr.start("inspect_batch", {"devices": {"path": "x.txt"}, "concurrency": 2})
    done = _wait_task(mgr, task.id)
    assert done.state == "ok"
    by_host = {r["host"]: r for r in done.result["results"]}
    assert by_host["192.0.2.1"]["status"] == "OK"
    assert by_host["192.0.2.2"]["status"] == "UNREACHABLE"   # refused → 不可达词表
    assert eng.closed == 2


def test_inspect_runner_warning_on_anomaly(tmp_path):
    eng = FakeEngine(tmp_path, anomalies=[{"metric": "CPU Usage", "value": 95.0,
                                           "threshold": 80, "unit": "%",
                                           "desc": "d", "severity": "critical",
                                           "source": "s"}])
    mgr = build_manager(eng)
    task = mgr.start("inspect_single", {"devices": {"path": "x.txt"}})
    done = _wait_task(mgr, task.id)
    row = done.result["results"][0]
    assert row["status"] == "WARNING" and row["alerts"][0]["metric"] == "CPU Usage"


def test_backup_runner_writes_and_skips_linux(tmp_path):
    eng = FakeEngine(tmp_path, devices=[
        ("192.0.2.1", "huawei", "admin", "p", []),
        ("192.0.2.3", "linux", "root", "p", []),
    ])
    mgr = build_manager(eng)
    task = mgr.start("backup", {"devices": {"path": "x.txt"}})
    done = _wait_task(mgr, task.id)
    assert done.result["saved"] == 1 and done.result["skipped"] == 1
    cfg = os.path.join(eng.backup_dir, "huawei", "192.0.2.1")
    files = os.listdir(cfg)
    assert len(files) == 1 and files[0].endswith(".cfg")
    with open(os.path.join(cfg, files[0]), encoding="utf-8") as fh:
        assert fh.read() == "ok-output"


# ── 4. 凭据档案（红线：明文不落盘、视图掩码） ─────────────────────────────

def test_profile_save_masks_and_encrypts(tmp_path):
    eng = FakeEngine(tmp_path)
    op_profile_save(eng, {"name": "核心A", "host": "192.0.2.1", "port": 22,
                          "user": "admin", "password": "SECRET-PWD", "devtype": "huawei"})
    raw = open(eng.profiles_file, encoding="utf-8").read()
    assert "SECRET-PWD" not in raw                       # 明文绝不落盘
    token = json.loads(raw)[0]["password"]
    assert token.startswith(("dpapi:1:", "file:1:", "plain:1:"))
    listed = op_profiles_list(eng)
    assert listed[0]["password"] == "******"             # 对外永远掩码
    assert listed[0]["_kind"] in ("dpapi", "file", "plain")


# ── 5. CLI 解析器 ─────────────────────────────────────────────────────────

def test_cli_parser_run_single():
    args = build_parser().parse_args(
        ["run", "single", "--host", "192.0.2.1", "--devtype", "huawei",
         "--user", "admin", "--password-env", "DEV_PASS",
         "--commands", "display version,display cpu-usage", "--follow"])
    assert args.run_cmd == "single" and args.password_env == "DEV_PASS"
    assert args.commands == "display version,display cpu-usage" and args.follow


def test_cli_parser_local_and_url():
    args = build_parser().parse_args(["--local", "--json", "status"])
    assert args.local and args.json and args.cmd == "status"


# ── 6. API 冒烟（无 fastapi 自动跳过；api 模块本身可安全导入） ───────────

def _api_client(tmp_path, **engine_kw):
    from netinspect_service.api import create_app
    eng = FakeEngine(tmp_path, **engine_kw)
    mgr = build_manager(eng)
    return TestClient(create_app(manager=mgr, engine=eng)), eng


@requires_fastapi
def test_api_health_and_gateways(tmp_path):
    client, _ = _api_client(tmp_path)
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert "connectivity" in r.json()["task_kinds"]
    r = client.get("/api/system/gateways")
    assert r.json()["gateways"] == [{"display": "192.0.2.254  (eth0)", "ip": "192.0.2.254"}]


@requires_fastapi
def test_api_task_flow(tmp_path):
    client, eng = _api_client(tmp_path)
    r = client.post("/api/tasks", json={"kind": "connectivity",
                                        "params": {"devices": {"path": "x.txt"}}})
    assert r.status_code == 200
    task_id = r.json()["task_id"]
    for _ in range(100):
        st = client.get(f"/api/tasks/{task_id}").json()
        if st["ended_at"] is not None:
            break
        time.sleep(0.05)
    assert st["state"] == "ok"
    assert st["result"]["rows"][0]["result"] == "通过"
    assert st["params"].get("devices") == {"path": "x.txt"}
    # SSE 端点可回放（任务已结束，流应立即给完事件并关闭）
    with client.stream("GET", f"/api/tasks/{task_id}/events") as resp:
        assert resp.status_code == 200
        body = "".join(chunk for chunk in resp.iter_text())
    assert "data: " in body and "done" in body


@requires_fastapi
def test_api_profiles_masked(tmp_path):
    client, eng = _api_client(tmp_path)
    r = client.post("/api/profiles", json={"name": "A", "host": "192.0.2.1",
                                           "user": "admin", "password": "SECRET-PWD",
                                           "devtype": "huawei"})
    assert r.status_code == 200
    raw = open(eng.profiles_file, encoding="utf-8").read()
    assert "SECRET-PWD" not in raw
    listed = client.get("/api/profiles").json()["profiles"]
    assert listed[0]["password"] == "******"


@requires_fastapi
def test_api_unknown_task_kind_400(tmp_path):
    client, _ = _api_client(tmp_path)
    r = client.post("/api/tasks", json={"kind": "nope", "params": {}})
    assert r.status_code == 400


@requires_fastapi
def test_api_index_served(tmp_path):
    client, _ = _api_client(tmp_path)
    r = client.get("/")
    assert r.status_code == 200 and "netinspectd" in r.text
