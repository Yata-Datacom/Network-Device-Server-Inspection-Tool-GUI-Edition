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

from contextlib import contextmanager
import csv
import io
import json
import os
import re
import socket
import sys
import threading
import time
import types

import pytest

from netinspect_service.cli import build_parser
from netinspect_service.tasks import (ReportExportError, TaskManager,
                                      TaskState, _redact, build_manager,
                                      op_export_report, op_profile_save,
                                      op_profiles_list, op_report_file,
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

    # 安全核查接缝：委托真实 v5 SECURITY_CHECKS / judge_security_item，
    # 测试验证的是真实判定逻辑（与报告生成接缝同一思路）
    @property
    def security_checks(self):
        return self._report_base().SECURITY_CHECKS

    @property
    def security_order(self):
        return list(self._report_base().SECURITY_ORDER)

    def judge_security_item(self, devtype, item, outputs):
        return self._report_base().judge_security_item(devtype, item, outputs)

    def detect_gateways(self):
        return list(self.gateways)

    def load_templates(self):
        return {"templates": {"硬件健康": {"desc": "d", "commands": {"huawei": {"t": "c"}}}}}

    # 报告生成接缝：委托真实引擎函数，测试能检查真实产物
    def _report_base(self):
        v5_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "v5")
        if v5_dir not in sys.path:
            sys.path.append(v5_dir)
        import net_inspect_gui_v5 as base
        return base

    def generate_html_report(self, results, filepath):
        return self._report_base().generate_html_report(results, filepath)

    def generate_csv_report(self, results, filepath):
        return self._report_base().generate_csv_report(results, filepath)

    def generate_excel_report(self, results, filepath):
        return self._report_base().generate_excel_report(results, filepath)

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


class FakeSecurityEngine(FakeEngine):
    """安全核查测试引擎：记录 run_commands 收到的 cmds（只读白名单断言用），
    并按命令标题返回受控回显（sec_text，未设置的标题回空串）；
    cmd_sleep 模拟单条命令耗时（取消测试用）。"""

    def __init__(self, *args, sec_text=None, cmd_sleep=0.0, **kwargs):
        super().__init__(*args, **kwargs)
        self.sec_text = sec_text or {}
        self.cmd_sleep = cmd_sleep
        self.received_cmds = []            # [(devtype, {标题: 命令})]

    def run_commands(self, client, devtype, cmds, timeout=30, silence_rounds=20):
        self.received_cmds.append((devtype, dict(cmds)))
        if self.cmd_sleep:
            time.sleep(self.cmd_sleep)
        return {title: self.sec_text.get(title, "") for title in cmds}


def _wait_task(mgr, task_id, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        task = mgr.get(task_id)
        if task.ended_at is not None:
            return task
        time.sleep(0.05)
    raise AssertionError(f"任务 {task_id} 超时未完成")


_ANOMALY = {"metric": "CPU Usage", "value": 95.0, "threshold": 80,
            "unit": "%", "desc": "CPU 过高", "severity": "critical",
            "source": "Version"}


def _inspect_task_state(kind="inspect_single", state="ok", alerts=None,
                        output="<script>alert(1)</script> & >"):
    task = TaskState(id="t-inspect", kind=kind, params={})
    task.state = state
    task.result = {"results": [{
        "host": "192.0.2.1", "devtype": "huawei", "status": "OK",
        "cmds_output": [{"title": "Version", "output": output}],
        "alerts": list(alerts or []),
    }]}
    return task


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


def test_cli_parser_token_flag(monkeypatch):
    monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)
    args = build_parser().parse_args(["--token", "tok-value", "status"])
    assert args.token == "tok-value"


def test_cli_sends_token_and_hides_it(monkeypatch, capsys):
    """CLI 用 Authorization: Bearer 携带 token；token 不出现在输出/错误里。"""
    import http.server
    import threading
    from netinspect_service import cli

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            state["seen"].append(self.headers.get("Authorization", ""))
            if self.path == "/api/health":
                if self.headers.get("Authorization") == f"Bearer {state['expected']}":
                    self._send_json(200, {"ok": True, "version": "6.5.0", "uptime": 1.0,
                                          "task_kinds": ["connectivity"], "task_count": 0})
                else:
                    self._send_json(401, {"error": "unauthorized",
                                          "detail": "缺少或无效的访问令牌"})
            elif self.path.endswith("/events"):
                body = b'data: {"kind": "done", "state": "ok", "ts": 0}\n\n'
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "not found"})

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    state = {"expected": "cli-secret-token", "seen": []}
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
        monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)

        rc = cli.main(["--url", url, "--token", "cli-secret-token", "status"])
        out = capsys.readouterr()
        assert rc == 0 and "6.5.0" in out.out
        assert state["seen"][-1] == "Bearer cli-secret-token"
        assert "cli-secret-token" not in out.out + out.err

        # 环境变量 NETINSPECT_TOKEN 优先于 --token
        state["expected"] = "env-secret-token"
        monkeypatch.setenv("NETINSPECT_TOKEN", "env-secret-token")
        rc = cli.main(["--url", url, "--token", "ignored-cli-token", "status"])
        out = capsys.readouterr()
        assert rc == 0
        assert state["seen"][-1] == "Bearer env-secret-token"
        assert "env-secret-token" not in out.out + out.err
        assert "ignored-cli-token" not in out.out + out.err

        # 错误 token → 401，错误输出不含 token
        monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)
        state["expected"] = "server-only-token"
        rc = cli.main(["--url", url, "--token", "wrong-cli-token", "status"])
        out = capsys.readouterr()
        assert rc == 1 and "401" in out.err
        assert "wrong-cli-token" not in out.out + out.err

        # 无 token → 401
        rc = cli.main(["--url", url, "status"])
        out = capsys.readouterr()
        assert rc == 1 and "401" in out.err

        # SSE 订阅同样携带 Authorization 头
        state["expected"] = "sse-cli-token"
        cli._sse_follow(f"{url}/api/tasks/t0001/events", False, token="sse-cli-token")
        out = capsys.readouterr()
        assert state["seen"][-1] == "Bearer sse-cli-token"
        assert "done" in out.out and "sse-cli-token" not in out.out + out.err
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


# ── 7. token 鉴权（P1 第一项） ───────────────────────────────────────────

def test_daemon_token_resolution_priority_and_public_host():
    from netinspect_service import api
    assert api.resolve_token("0.0.0.0", cli_token="cli-tok", env_token=None) == (
        "cli-tok", False)
    assert api.resolve_token("0.0.0.0", cli_token="cli-tok",
                             env_token="env-tok") == ("env-tok", False)
    token, generated = api.resolve_token("127.0.0.1", cli_token=None, env_token=None)
    assert generated and len(token) >= 32
    with pytest.raises(ValueError):
        api.resolve_token("0.0.0.0", cli_token=None, env_token=None)
    with pytest.raises(ValueError):
        api.resolve_token("192.0.2.10", cli_token=None, env_token=None)


def test_daemon_refuses_public_host_without_token(monkeypatch, capsys):
    from netinspect_service import api
    monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)
    rc = api.main(["--host", "0.0.0.0", "--port", "8377"])
    out = capsys.readouterr()
    assert rc != 0
    assert "0.0.0.0" in out.err and "NETINSPECT_TOKEN" in out.err
    assert out.out == ""


def test_token_redacting_filter_hides_query_token():
    import logging
    from netinspect_service.api import _TokenRedactingFilter
    rec = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", "/?token=SECRET-QUERY-TOKEN", "1.1", 303),
        None)
    assert _TokenRedactingFilter().filter(rec) is True
    msg = rec.getMessage()
    assert "SECRET-QUERY-TOKEN" not in msg
    assert "token=***" in msg


# ── 6. API 冒烟（无 fastapi 自动跳过；api 模块本身可安全导入） ───────────

_TEST_TOKEN = "test-token-abc123"


def _api_client(tmp_path, token=_TEST_TOKEN, auth=True, **engine_kw):
    from netinspect_service.api import create_app
    eng = FakeEngine(tmp_path, **engine_kw)
    mgr = build_manager(eng)
    client = TestClient(create_app(manager=mgr, engine=eng, token=token))
    if auth:
        client.headers["Authorization"] = f"Bearer {token}"
    return client, eng


def _api_client_with_manager(tmp_path, token=_TEST_TOKEN, auth=True, **engine_kw):
    from netinspect_service.api import create_app
    eng = FakeEngine(tmp_path, **engine_kw)
    mgr = build_manager(eng)
    client = TestClient(create_app(manager=mgr, engine=eng, token=token))
    if auth:
        client.headers["Authorization"] = f"Bearer {token}"
    return client, eng, mgr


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


@requires_fastapi
def test_api_auth_missing_wrong_correct(tmp_path):
    token = "unit-secret-token-xyz"
    client, _ = _api_client(tmp_path, token=token, auth=False)
    # 无 token：所有 /api/* 一律 401 + JSON；默认 /api/health 也要鉴权
    for method, path in [("GET", "/api/health"), ("GET", "/api/system/gateways"),
                         ("GET", "/api/tasks"), ("GET", "/api/profiles"),
                         ("POST", "/api/tasks")]:
        if method == "GET":
            r = client.get(path)
        else:
            r = client.post(path, json={"kind": "connectivity", "params": {}})
        assert r.status_code == 401
        assert r.headers["content-type"].startswith("application/json")
        body = r.json()
        assert body.get("error") == "unauthorized"
        assert token not in r.text
    # 错误 token → 401，响应体不回显 token
    r = client.get("/api/health", headers={"Authorization": "Bearer wrong-token"})
    assert r.status_code == 401
    assert "wrong-token" not in r.text and token not in r.text
    # 正确 token（Authorization: Bearer / X-API-Token）→ 200
    r = client.get("/api/health", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200 and r.json()["ok"] is True
    r = client.get("/api/health", headers={"X-API-Token": token})
    assert r.status_code == 200 and r.json()["ok"] is True


@requires_fastapi
def test_api_create_app_without_token_still_enforces_auth(tmp_path):
    """不传 token 时 create_app 自动生成随机 token，绝不出现“关闭鉴权”状态。"""
    from netinspect_service.api import create_app
    eng = FakeEngine(tmp_path)
    mgr = build_manager(eng)
    app = create_app(manager=mgr, engine=eng)
    assert len(app.state.token) >= 32
    client = TestClient(app)
    assert client.get("/api/health").status_code == 401
    r = client.get("/api/health",
                   headers={"Authorization": f"Bearer {app.state.token}"})
    assert r.status_code == 200


@requires_fastapi
def test_api_sse_requires_token(tmp_path):
    token = "sse-secret-token"
    client, _ = _api_client(tmp_path, token=token, auth=False)
    h = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/tasks", json={"kind": "connectivity",
                                        "params": {"devices": {"path": "x.txt"}}},
                    headers=h)
    assert r.status_code == 200
    task_id = r.json()["task_id"]
    for _ in range(100):
        st = client.get(f"/api/tasks/{task_id}", headers=h).json()
        if st["ended_at"] is not None:
            break
        time.sleep(0.05)
    # 无 token / 错误 token 的 SSE 请求同样 401 + JSON
    r = client.get(f"/api/tasks/{task_id}/events")
    assert r.status_code == 401
    assert "text/event-stream" not in r.headers.get("content-type", "")
    assert token not in r.text
    r = client.get(f"/api/tasks/{task_id}/events",
                   headers={"Authorization": "Bearer bad-sse-token"})
    assert r.status_code == 401 and "bad-sse-token" not in r.text
    with client.stream("GET", f"/api/tasks/{task_id}/events",
                       headers=h) as resp:
        assert resp.status_code == 200
        body = "".join(chunk for chunk in resp.iter_text())
    assert "data: " in body and "done" in body


@requires_fastapi
def test_api_cookie_session_and_root_token_exchange(tmp_path):
    token = "cookie-secret-token"
    client, _ = _api_client(tmp_path, token=token, auth=False)
    # 错误 token 登录失败且不回显
    r = client.post("/auth/session", json={"token": "bad-login-token"})
    assert r.status_code == 401
    assert "bad-login-token" not in r.text and token not in r.text
    # 正确 token 登录 → HttpOnly cookie（不直接把主 token 放进 Set-Cookie）
    r = client.post("/auth/session", json={"token": token})
    assert r.status_code == 200 and r.json()["ok"] is True
    set_cookie = r.headers.get("set-cookie", "")
    assert "httponly" in set_cookie.lower() and token not in set_cookie
    # 仅凭 cookie 即可访问 /api/health
    r = client.get("/api/health")
    assert r.status_code == 200
    # 登出后 cookie 失效
    assert client.post("/auth/logout").status_code == 200
    assert client.get("/api/health").status_code == 401
    # /?token=... → 换 cookie 并 303 清理地址栏
    r = client.get("/", params={"token": token}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert "httponly" in r.headers.get("set-cookie", "").lower()
    assert token not in r.headers.get("set-cookie", "")
    assert client.get("/api/health").status_code == 200
    # 错误的 ?token= → 401 且不回显
    r = client.get("/", params={"token": "bad-root-token"})
    assert r.status_code == 401
    assert "bad-root-token" not in r.text and token not in r.text


@requires_fastapi
def test_daemon_autogen_token_stdout_once_and_file_0600(tmp_path, monkeypatch, capsys):
    from netinspect_service import api
    import uvicorn

    monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)
    captured = {}

    def fake_run(app, **kwargs):
        captured["app"] = app
        captured["kwargs"] = kwargs

    monkeypatch.setattr(uvicorn, "run", fake_run)
    token_file = tmp_path / "netinspectd.token"
    rc = api.main(["--host", "127.0.0.1", "--port", "0",
                   "--token-file", str(token_file)])
    assert rc == 0
    out = capsys.readouterr()
    token = captured["app"].state.token
    assert len(token) >= 32
    assert out.out.count(token) == 1            # 自动生成的 token 只在 stdout 打印一次
    assert token not in out.err
    assert token_file.read_text(encoding="utf-8").strip() == token
    if os.name == "posix":
        assert (os.stat(token_file).st_mode & 0o777) == 0o600
    # uvicorn 日志配置挂了 token 查询串脱敏过滤器
    log_cfg = captured["kwargs"].get("log_config")
    assert log_cfg
    assert any("token_redact" in h.get("filters", [])
               for h in log_cfg["handlers"].values())


# ── 8. 报告导出 / 下载（P1 报告导出 API） ────────────────────────────────

def test_report_export_inspection_formats_and_files(tmp_path):
    eng = FakeEngine(tmp_path, anomalies=[_ANOMALY],
                     output="<script>alert(1)</script> & >")
    mgr = build_manager(eng)
    task = mgr.start("inspect_single", {"devices": {"path": "x.txt"},
                                         "commands": {"Version": "display version"}})
    done = _wait_task(mgr, task.id)
    assert done.state == "ok"
    for fmt in ("html", "csv", "xlsx"):
        res = op_export_report(eng, done, fmt)
        assert re.fullmatch(rf"report_\d{{8}}_\d{{6}}\.{fmt}", res["name"])
        assert res["format"] == fmt
        path = os.path.join(eng.report_dir, res["name"])
        assert os.path.isfile(path)
        assert res["size"] == os.path.getsize(path) > 0
        assert res["task_id"] == done.id
        assert res["download"] == f"/api/reports/{res['name']}"
        if fmt == "html":
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            assert "<script>alert(1)</script>" not in text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
            assert "&amp;" in text and "&gt;" in text
            assert "Summary" in text and "Detailed Results" in text
            assert "CPU Usage" in text
        elif fmt == "csv":
            with open(path, "rb") as fh:
                raw = fh.read()
            assert raw.startswith(b"\xef\xbb\xbf")
            rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
            assert rows[0] == ["Device", "Type", "Status", "Anomalies",
                               "Command", "Output"]
            assert rows[1][0] == "192.0.2.1" and rows[1][4] == "Version"
            assert "CPU Usage=95.0%" in rows[1][3]
            assert rows[1][5] == "<script>alert(1)</script> & >"
        else:
            openpyxl = pytest.importorskip("openpyxl")
            wb = openpyxl.load_workbook(path)
            assert wb.sheetnames == ["Summary", "Details"]
            ws = wb["Summary"]
            assert [c.value for c in ws[1]] == ["Device", "Type", "Status", "Anomalies"]
            assert ws["A2"].value == "192.0.2.1"
            assert "CPU Usage=95.0%" in ws["D2"].value
            fill = ws["A2"].fill
            assert fill.fill_type == "solid"
            assert str(fill.start_color.rgb).upper().endswith("FFF3E0")
            ws2 = wb["Details"]
            assert [c.value for c in ws2[1]] == ["Device", "Command", "Output"]
            assert ws2["A2"].value == "192.0.2.1"
            assert ws2["B2"].value == "Version"


def test_report_export_core_errors(tmp_path):
    eng = FakeEngine(tmp_path)
    ok = _inspect_task_state()
    with pytest.raises(ReportExportError) as ei:
        op_export_report(eng, ok, "pdf")
    assert ei.value.status_code == 400 and ei.value.error == "invalid_format"
    for state in ("pending", "running", "failed", "cancelled"):
        task = _inspect_task_state(state=state)
        with pytest.raises(ReportExportError) as ei:
            op_export_report(eng, task, "html")
        assert ei.value.status_code == 409 and ei.value.error == "task_not_ready"
    conn = TaskState(id="t-conn", kind="connectivity", params={})
    conn.state = "ok"
    conn.result = {"rows": [{"host": "192.0.2.1", "type": "huawei", "ping": "1ms",
                             "tcp": "通", "ssh": "成功", "ms": "1.2s",
                             "result": "通过", "detail": ""}]}
    for fmt in ("html", "xlsx"):
        with pytest.raises(ReportExportError) as ei:
            op_export_report(eng, conn, fmt)
        assert ei.value.status_code == 400 and ei.value.error == "unsupported_format"
    backup = TaskState(id="t-bak", kind="backup", params={})
    backup.state = "ok"
    backup.result = {"saved": 0, "skipped": 0}
    with pytest.raises(ReportExportError) as ei:
        op_export_report(eng, backup, "html")
    assert ei.value.status_code == 400 and ei.value.error == "unsupported_task_kind"


def test_report_export_connectivity_csv_only(tmp_path):
    eng = FakeEngine(tmp_path)
    mgr = build_manager(eng)
    task = mgr.start("connectivity", {"devices": {"path": "x.txt"}})
    done = _wait_task(mgr, task.id)
    res = op_export_report(eng, done, "csv")
    assert re.fullmatch(r"connectivity_\d{8}_\d{6}\.csv", res["name"])
    with open(os.path.join(eng.report_dir, res["name"]), "rb") as fh:
        raw = fh.read()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
    assert rows[0] == ["host", "type", "ping", "tcp22", "ssh", "elapsed",
                       "result", "detail"]
    assert rows[1][0] == "192.0.2.1" and rows[1][6] == "通过"


def test_report_file_validation_core(tmp_path):
    eng = FakeEngine(tmp_path)
    os.makedirs(eng.report_dir, exist_ok=True)
    good = os.path.join(eng.report_dir, "report_20261227_120000.csv")
    with open(good, "wb") as fh:
        fh.write(b"hello")
    assert op_report_file(eng, "report_20261227_120000.csv") == good
    for bad in ("", "a/b", "a\\b", "../secret", "a..b", "..", "foo bar", "x?y"):
        with pytest.raises(ReportExportError) as ei:
            op_report_file(eng, bad)
        assert ei.value.status_code == 400 and ei.value.error == "invalid_report_name"
    with pytest.raises(ReportExportError) as ei:
        op_report_file(eng, "missing.html")
    assert ei.value.status_code == 404 and ei.value.error == "report_not_found"


def test_report_export_same_second_appends_suffix_without_overwrite(tmp_path, monkeypatch):
    from netinspect_service import tasks as tasks_mod
    monkeypatch.setattr(tasks_mod, "time",
                        types.SimpleNamespace(strftime=lambda fmt: "20261227_120000"))
    eng = FakeEngine(tmp_path)
    task = _inspect_task_state()
    first = op_export_report(eng, task, "html")
    assert first["name"] == "report_20261227_120000.html"
    first_path = os.path.join(eng.report_dir, first["name"])
    with open(first_path, "a", encoding="utf-8") as fh:
        fh.write("<!-- sentinel -->")
    second = op_export_report(eng, task, "html")
    assert second["name"] == "report_20261227_120000_1.html"
    assert os.path.isfile(first_path)
    with open(first_path, encoding="utf-8") as fh:
        assert "<!-- sentinel -->" in fh.read()
    third = op_export_report(eng, task, "html")
    assert third["name"] == "report_20261227_120000_2.html"


def test_report_export_xlsx_missing_openpyxl_degrades(tmp_path, monkeypatch):
    eng = FakeEngine(tmp_path)
    task = _inspect_task_state()
    monkeypatch.setitem(sys.modules, "openpyxl", None)
    with pytest.raises(ReportExportError) as ei:
        op_export_report(eng, task, "xlsx")
    assert ei.value.status_code == 500
    assert ei.value.error == "missing_dependency"
    assert "openpyxl" in ei.value.detail
    assert not any(n.endswith(".xlsx") for n in os.listdir(eng.report_dir))


def test_cli_parser_export():
    args = build_parser().parse_args(
        ["export", "--task", "t0001-ab12cd", "--format", "html", "--out", "r.html"])
    assert args.cmd == "export" and args.task == "t0001-ab12cd"
    assert args.fmt == "html" and args.out == "r.html"


def test_cli_export_calls_endpoint_and_downloads(monkeypatch, capsys, tmp_path):
    import http.server
    import threading
    from netinspect_service import cli

    state = {"expected": "cli-secret-token", "posts": [], "gets": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def _authorized(self):
            ok = self.headers.get("Authorization") == f"Bearer {state['expected']}"
            if not ok:
                self._send_json(401, {"error": "unauthorized",
                                      "detail": "缺少或无效的访问令牌"})
            return ok

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            if not self._authorized():
                return
            body = json.loads(raw)
            state["posts"].append(body)
            if self.path == "/api/reports/export":
                if body.get("task_id") != "t-ok":
                    self._send_json(409, {"error": "task_not_ready",
                                          "detail": "任务尚未成功完成"})
                    return
                fmt = body.get("format", "html")
                self._send_json(200, {"name": f"report_20261227_120000.{fmt}",
                                      "format": fmt, "size": 12,
                                      "task_id": "t-ok",
                                      "download": f"/api/reports/report_20261227_120000.{fmt}"})
            else:
                self._send_json(404, {"error": "not found"})

        def do_GET(self):
            if not self._authorized():
                return
            state["gets"].append(self.path)
            if self.path.startswith("/api/reports/report_20261227_120000."):
                body = b"report-bytes"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json(404, {"error": "report_not_found"})

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
        monkeypatch.delenv("NETINSPECT_TOKEN", raising=False)
        out_file = tmp_path / "local.html"
        rc = cli.main(["--url", url, "--token", "cli-secret-token", "export",
                       "--task", "t-ok", "--format", "html",
                       "--out", str(out_file)])
        out = capsys.readouterr()
        assert rc == 0
        assert out_file.read_bytes() == b"report-bytes"
        assert "report_20261227_120000.html" in out.out
        assert "cli-secret-token" not in out.out + out.err
        assert state["posts"][-1] == {"task_id": "t-ok", "format": "html"}
        assert state["gets"][-1] == "/api/reports/report_20261227_120000.html"

        out_dir = tmp_path / "downloads"
        out_dir.mkdir()
        rc = cli.main(["--url", url, "--token", "cli-secret-token", "--json",
                       "export", "--task", "t-ok", "--format", "csv",
                       "--out", str(out_dir)])
        out = capsys.readouterr()
        assert rc == 0
        payload = json.loads(out.out)
        assert payload["name"] == "report_20261227_120000.csv"
        assert payload["saved"] == str(out_dir / "report_20261227_120000.csv")
        assert (out_dir / "report_20261227_120000.csv").read_bytes() == b"report-bytes"
        assert "cli-secret-token" not in out.out + out.err

        rc = cli.main(["--url", url, "--token", "cli-secret-token", "--json",
                       "export", "--task", "bad", "--format", "html"])
        out = capsys.readouterr()
        assert rc == 1
        assert json.loads(out.out)["error"] == "task_not_ready"
        rc = cli.main(["--url", url, "--token", "cli-secret-token",
                       "export", "--task", "bad", "--format", "html"])
        out = capsys.readouterr()
        assert rc == 1 and "409" in out.err
        assert "cli-secret-token" not in out.out + out.err
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


@requires_fastapi
def test_api_export_inspection_formats_and_download(tmp_path):
    client, eng, mgr = _api_client_with_manager(
        tmp_path, anomalies=[_ANOMALY],
        output="<script>alert(1)</script> & >")
    r = client.post("/api/tasks", json={
        "kind": "inspect_single",
        "params": {"devices": [{"host": "192.0.2.1", "devtype": "huawei",
                                "user": "admin", "password": "p"}]}})
    assert r.status_code == 200
    task_id = r.json()["task_id"]
    for _ in range(100):
        st = client.get(f"/api/tasks/{task_id}").json()
        if st["ended_at"] is not None:
            break
        time.sleep(0.05)
    assert st["state"] == "ok"
    media = {".html": "text/html", ".csv": "text/csv"}
    for fmt in ("html", "csv", "xlsx"):
        r = client.post("/api/reports/export",
                        json={"task_id": task_id, "format": fmt})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["name"].startswith("report_") and body["name"].endswith("." + fmt)
        assert body["format"] == fmt and body["size"] > 0
        path = os.path.join(eng.report_dir, body["name"])
        assert os.path.isfile(path)
        with open(path, "rb") as fh:
            expected = fh.read()
        d = client.get(f"/api/reports/{body['name']}")
        assert d.status_code == 200
        assert d.headers["content-disposition"] == (
            f'attachment; filename="{body["name"]}"')
        if fmt in ("html", "csv"):
            assert d.headers["content-type"].startswith(media["." + fmt])
        else:
            assert d.headers["content-type"].startswith(
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        assert d.content == expected
    listed = client.get("/api/reports").json()["reports"]
    assert any(x["name"].startswith("report_") for x in listed)


@requires_fastapi
def test_api_export_error_statuses(tmp_path):
    client, eng, mgr = _api_client_with_manager(tmp_path)
    r = client.post("/api/tasks", json={
        "kind": "inspect_single",
        "params": {"devices": [{"host": "192.0.2.1", "devtype": "huawei"}]}})
    task_id = r.json()["task_id"]
    for _ in range(100):
        if client.get(f"/api/tasks/{task_id}").json()["ended_at"] is not None:
            break
        time.sleep(0.05)
    r = client.post("/api/reports/export",
                    json={"task_id": "no-such-task", "format": "html"})
    assert r.status_code == 404
    assert r.json()["error"] == "task_not_found" and "detail" in r.json()
    r = client.post("/api/reports/export",
                    json={"task_id": task_id, "format": "pdf"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_format" and "detail" in r.json()

    # 未完成 → 409
    gate = threading.Event()
    started = threading.Event()

    def slow(task, params, emit):
        started.set()
        gate.wait(3)
        return {}

    mgr.register("slow_test", slow)
    slow_task = mgr.start("slow_test")
    assert started.wait(2)
    r = client.post("/api/reports/export",
                    json={"task_id": slow_task.id, "format": "html"})
    assert r.status_code == 409
    assert r.json()["error"] == "task_not_ready"
    gate.set()
    _wait_task(mgr, slow_task.id)

    # 失败 → 409
    def fail_runner(task, params, emit):
        raise RuntimeError("boom")

    mgr.register("fail_test", fail_runner)
    failed = _wait_task(mgr, mgr.start("fail_test").id)
    assert failed.state == "failed"
    r = client.post("/api/reports/export",
                    json={"task_id": failed.id, "format": "html"})
    assert r.status_code == 409
    assert r.json()["error"] == "task_not_ready"

    # 已取消 → 409
    def cancel_runner(task, params, emit):
        while not task.stop_event.is_set():
            time.sleep(0.01)
        return {"cancelled": True}

    mgr.register("cancel_test", cancel_runner)
    cancel_task = mgr.start("cancel_test")
    time.sleep(0.05)
    mgr.cancel(cancel_task.id)
    cancelled = _wait_task(mgr, cancel_task.id)
    assert cancelled.state == "cancelled"
    r = client.post("/api/reports/export",
                    json={"task_id": cancelled.id, "format": "html"})
    assert r.status_code == 409
    assert r.json()["error"] == "task_not_ready"

    # connectivity 非 csv → 400
    r = client.post("/api/tasks", json={
        "kind": "connectivity", "params": {"devices": {"path": "x.txt"}}})
    conn_id = r.json()["task_id"]
    for _ in range(100):
        if client.get(f"/api/tasks/{conn_id}").json()["ended_at"] is not None:
            break
        time.sleep(0.05)
    for fmt in ("html", "xlsx"):
        r = client.post("/api/reports/export",
                        json={"task_id": conn_id, "format": fmt})
        assert r.status_code == 400
        assert r.json()["error"] == "unsupported_format" and "detail" in r.json()


@requires_fastapi
def test_api_export_connectivity_csv(tmp_path):
    client, eng, mgr = _api_client_with_manager(tmp_path)
    r = client.post("/api/tasks", json={
        "kind": "connectivity", "params": {"devices": {"path": "x.txt"}}})
    task_id = r.json()["task_id"]
    for _ in range(100):
        if client.get(f"/api/tasks/{task_id}").json()["ended_at"] is not None:
            break
        time.sleep(0.05)
    r = client.post("/api/reports/export",
                    json={"task_id": task_id, "format": "csv"})
    assert r.status_code == 200
    body = r.json()
    assert re.fullmatch(r"connectivity_\d{8}_\d{6}\.csv", body["name"])
    with open(os.path.join(eng.report_dir, body["name"]), "rb") as fh:
        raw = fh.read()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert b"host,type,ping,tcp22,ssh,elapsed,result,detail" in raw


@requires_fastapi
def test_api_download_validation_and_auth(tmp_path):
    token = "dl-secret-token"
    client, eng = _api_client(tmp_path, token=token, auth=False)
    os.makedirs(eng.report_dir, exist_ok=True)
    files = {
        "report_1.html": (b"<html>ok</html>", "text/html"),
        "connectivity_1.csv": (b"a,b\n1,2\n", "text/csv"),
        "report_1.xlsx": (b"PK\x03\x04", "application/vnd.openxmlformats-"
                                           "officedocument.spreadsheetml.sheet"),
    }
    for name, (content, _) in files.items():
        with open(os.path.join(eng.report_dir, name), "wb") as fh:
            fh.write(content)
    # 未带 token → 401（下载与导出端点都受鉴权保护）
    for name in files:
        r = client.get(f"/api/reports/{name}")
        assert r.status_code == 401
        assert r.json()["error"] == "unauthorized"
    r = client.post("/api/reports/export",
                    json={"task_id": "x", "format": "html"})
    assert r.status_code == 401
    h = {"Authorization": f"Bearer {token}"}
    # 正常下载：Content-Disposition + 扩展名 Content-Type
    for name, (content, ctype) in files.items():
        r = client.get(f"/api/reports/{name}", headers=h)
        assert r.status_code == 200
        assert r.content == content
        assert r.headers["content-disposition"] == (
            f'attachment; filename="{name}"')
        assert r.headers["content-type"].startswith(ctype)
    # 非法名（含 .. / \ 空名）→ 400
    for path in ("/api/reports/", "/api/reports/a/b",
                 "/api/reports/..%2Fsecret", "/api/reports/%2e%2e%2fsecret",
                 "/api/reports/a%5Cb"):
        r = client.get(path, headers=h)
        assert r.status_code == 400, (path, r.status_code, r.text)
        assert r.json()["error"] == "invalid_report_name"
    # 合法名但不存在 → 404
    r = client.get("/api/reports/report_missing.html", headers=h)
    assert r.status_code == 404
    assert r.json()["error"] == "report_not_found" and "detail" in r.json()


@requires_fastapi
def test_api_export_openpyxl_missing_returns_json_not_traceback(tmp_path, monkeypatch):
    client, eng, mgr = _api_client_with_manager(tmp_path)
    r = client.post("/api/tasks", json={
        "kind": "inspect_single",
        "params": {"devices": [{"host": "192.0.2.1", "devtype": "huawei"}]}})
    task_id = r.json()["task_id"]
    for _ in range(100):
        if client.get(f"/api/tasks/{task_id}").json()["ended_at"] is not None:
            break
        time.sleep(0.05)
    monkeypatch.setitem(sys.modules, "openpyxl", None)
    r = client.post("/api/reports/export",
                    json={"task_id": task_id, "format": "xlsx"})
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("application/json")
    body = r.json()
    assert body["error"] == "missing_dependency"
    assert "openpyxl" in body["detail"]
    assert "Traceback" not in r.text
    assert not any(n.endswith(".xlsx") for n in os.listdir(eng.report_dir))


# ── 9. 流量测试（traffic_send / traffic_recv，P1；契约 §4 #8/#9） ─────────
# 只连 127.0.0.1 回环，不碰外网/真实设备；复用 v5 TrafficGenerator/TCPServer
# （经 HeadlessEngine.base 真实接缝），验证编排/取消/参数校验/权限降级。

def _free_port() -> int:
    """取一个当前空闲端口（bind 0 后立刻释放）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _real_manager():
    from netinspect_service.engine import HeadlessEngine
    return build_manager(HeadlessEngine())


def test_traffic_protocol_normalization():
    from netinspect_service.tasks import _normalize_protocol
    assert _normalize_protocol("udp") == ("udp", "UDP")
    assert _normalize_protocol("TCP") == ("tcp", "TCP")
    assert _normalize_protocol("tcp-syn") == ("tcp-syn", "TCP SYN")
    assert _normalize_protocol("tcp_syn") == ("tcp-syn", "TCP SYN")
    assert _normalize_protocol("TCP SYN") == ("tcp-syn", "TCP SYN")
    assert _normalize_protocol(" ICMP ") == ("icmp", "ICMP")
    with pytest.raises(ValueError):
        _normalize_protocol("smtp")
    with pytest.raises(ValueError):
        _normalize_protocol(None)


def test_traffic_recv_then_send_tcp_loopback():
    """recv 真实 TCPServer 监听空闲端口 → send tcp 打 127.0.0.1 同端口 1 秒：
    接收侧 recv_packets/bytes > 0；发送侧 sent > 0 且 recv/loss 恒为 null。"""
    mgr = _real_manager()
    port = _free_port()
    recv_task = mgr.start("traffic_recv", {"port": port, "duration": 5})
    # 等监听真正起来再发（runner 在 bind 成功后才发 running 事件）
    deadline = time.time() + 5
    while time.time() < deadline:
        if any("开始接收监听" in e.detail for e in mgr.get(recv_task.id).events):
            break
        time.sleep(0.05)
    else:
        pytest.fail("traffic_recv 未在 5 秒内进入监听")
    send_task = mgr.start("traffic_send", {
        "protocol": "tcp", "target": "127.0.0.1", "port": str(port),
        "rate": 500, "duration": 1, "packet_size": 64})
    recv_done = _wait_task(mgr, recv_task.id, timeout=15)
    send_done = _wait_task(mgr, send_task.id, timeout=15)
    assert recv_done.state == "ok" and send_done.state == "ok"
    rs = recv_done.result
    assert rs["port"] == port and 0 < rs["duration"] <= 6
    assert rs["stats"]["recv_packets"] > 0 and rs["stats"]["recv_bytes"] > 0
    assert rs["stats"]["avg_pps"] >= 0 and rs["stats"]["avg_bps"] >= 0
    sd = send_done.result
    assert sd["protocol"] == "tcp" and sd["target"] == "127.0.0.1"
    assert sd["port"] == str(port) and sd["unlimited_rate"] is False
    assert sd["stats"]["sent_packets"] > 0 and sd["stats"]["sent_bytes"] > 0
    assert sd["stats"]["recv_packets"] is None       # 发送侧没有收包数据 → null
    assert sd["stats"]["loss_packets"] is None       # 发送侧没有丢包数据 → null
    assert "只统计发包" in sd["note"]


def test_traffic_send_udp_loopback_and_unlimited_flag():
    mgr = _real_manager()
    task = mgr.start("traffic_send", {
        "protocol": "UDP", "target": "127.0.0.1", "port": str(_free_port()),
        "rate": 0, "duration": 1})
    done = _wait_task(mgr, task.id, timeout=15)
    assert done.state == "ok"
    assert done.result["stats"]["sent_packets"] > 0
    assert done.result["unlimited_rate"] is True     # rate=0 → 不限速标志
    assert done.result["protocol"] == "udp"


def test_traffic_recv_cancel_and_port_reusable():
    """长时长 recv 任务 cancel() → cancelled、1 秒多内结束、端口可重新监听。"""
    mgr = _real_manager()
    port = _free_port()
    task = mgr.start("traffic_recv", {"port": port, "duration": 30})
    deadline = time.time() + 5
    while time.time() < deadline:
        if any("开始接收监听" in e.detail for e in mgr.get(task.id).events):
            break
        time.sleep(0.05)
    mgr.cancel(task.id)
    t_cancel = time.time()
    done = _wait_task(mgr, task.id, timeout=5)
    assert done.state == "cancelled"
    assert done.ended_at - t_cancel < 2.0            # 取消后及时收掉监听线程
    # 端口随后可重新监听（SO_REUSEADDR + 旧监听 socket 已关）
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.close()


def test_traffic_param_validation_failed_tasks():
    """参数校验统一 ValueError → 任务 failed + 中文错误（不裸 traceback）。"""
    mgr = _real_manager()
    port = _free_port()
    base = {"protocol": "udp", "target": "127.0.0.1", "port": str(port),
            "duration": 1}
    cases = [
        ({k: v for k, v in base.items() if k != "target"}, "target 必填"),
        ({**base, "duration": 0}, "duration 必须在 1..60"),
        ({**base, "duration": 61}, "duration 必须在 1..60"),
        ({**base, "duration": "abc"}, "duration 必须是整数"),
        ({**base, "protocol": "smtp"}, "协议非法"),
        ({**base, "concurrency": 0}, "concurrency 必须在 1..16"),
        ({**base, "concurrency": 17}, "concurrency 必须在 1..16"),
        ({**base, "packet_size": 0}, "packet_size 必须在 1..65507"),
        ({**base, "packet_size": 65508}, "packet_size 必须在 1..65507"),
        ({**base, "port": "abc"}, "端口非法"),
        ({**base, "port": "70000"}, "端口非法"),
        ({**base, "port": None}, "port"),                       # udp 缺端口
        ({**base, "protocol": "tcp", "port": None}, "port"),    # tcp 缺端口
    ]
    for params, needle in cases:
        task = mgr.start("traffic_send", params)
        done = _wait_task(mgr, task.id)
        assert done.state == "failed", (params, done.state)
        assert needle in (done.error or ""), (params, done.error)
        assert "Traceback" not in (done.error or "")


def test_traffic_recv_param_validation():
    mgr = _real_manager()
    for params, needle in [({"duration": 5}, "port 必填"),
                           ({"port": 0, "duration": 5}, "port 必须在 1..65535"),
                           ({"port": 65536, "duration": 5}, "port 必须在 1..65535"),
                           ({"port": 8080}, "duration 必填"),
                           ({"port": 8080, "duration": 61}, "duration 必须在 1..60")]:
        done = _wait_task(mgr, mgr.start("traffic_recv", params).id)
        assert done.state == "failed", params
        assert needle in (done.error or ""), (params, done.error)


def test_traffic_send_permission_error_failed_task(monkeypatch):
    """icmp/tcp-syn raw socket 无权限（PermissionError）→ 任务 failed、
    中文提示 root/CAP_NET_RAW，daemon 不崩（后续任务照常可跑）。"""
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    mgr = build_manager(eng)

    def fake_start(self):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(eng.base.TrafficGenerator, "start", fake_start)
    task = mgr.start("traffic_send", {"protocol": "icmp", "target": "127.0.0.1",
                                      "duration": 1})
    done = _wait_task(mgr, task.id)
    assert done.state == "failed"
    assert "权限" in done.error
    assert "root" in done.error and "CAP_NET_RAW" in done.error
    assert "Traceback" not in done.error
    # 权限错误不影响其它任务（daemon 存活）：参数校验任务照常跑
    other = _wait_task(mgr, mgr.start("traffic_recv", {"port": 0,
                                                       "duration": 1}).id)
    assert other.state == "failed" and "port" in other.error


def test_traffic_recv_bind_failure_failed_task(monkeypatch):
    """端口被占用（TCPServer.start 对 bind 失败只记日志不抛）→ failed + 中文。"""
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    mgr = build_manager(eng)

    def fake_start(self):
        self.log("TCP server bind failed: [WinError 10048] 通常每个套接字地址"
                 "(协议/网络地址/端口)只允许使用一次")
        self.running = False        # 与 v5 真实现一致：bind 失败不监听

    monkeypatch.setattr(eng.base.TCPServer, "start", fake_start)
    done = _wait_task(mgr, mgr.start("traffic_recv", {"port": _free_port(),
                                                      "duration": 1}).id)
    assert done.state == "failed"
    assert "占用" in done.error and "10048" in done.error
    assert "Traceback" not in done.error


def test_traffic_send_tcp_no_listener_still_ok():
    """TCP 打到无人监听的回环端口：连接被拒属预期现象，任务仍 ok、
    sent_packets 可为 0（不编数字），不崩溃。"""
    mgr = _real_manager()
    task = mgr.start("traffic_send", {"protocol": "tcp", "target": "127.0.0.1",
                                      "port": str(_free_port()), "rate": 10,
                                      "duration": 1})
    done = _wait_task(mgr, task.id, timeout=15)
    assert done.state == "ok"
    assert done.result["stats"]["sent_packets"] >= 0


def test_cli_parser_traffic_send_recv():
    args = build_parser().parse_args(
        ["traffic-send", "--protocol", "tcp-syn", "--target", "127.0.0.1",
         "--port", "80,443", "--rate", "0", "--duration", "5",
         "--concurrency", "2", "--packet-size", "128"])
    assert args.cmd == "traffic-send" and args.protocol == "tcp-syn"
    assert args.target == "127.0.0.1" and args.port == "80,443"
    assert args.rate == 0 and args.duration == 5
    assert args.concurrency == 2 and args.packet_size == 128
    args = build_parser().parse_args(["traffic-recv", "--port", "8080",
                                      "--duration", "10"])
    assert args.cmd == "traffic-recv" and args.port == 8080 and args.duration == 10


@requires_fastapi
def test_api_traffic_send_full_flow(tmp_path):
    """POST /api/tasks {kind: traffic_send} 走完整 API 流程（带 token，
    轮询到 ok）；未知 kind 仍 400（不改变现有语义）。"""
    from netinspect_service.api import create_app
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    mgr = build_manager(eng)
    token = "traffic-flow-token"
    client = TestClient(create_app(manager=mgr, engine=eng, token=token))
    h = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/tasks", json={
        "kind": "traffic_send",
        "params": {"protocol": "udp", "target": "127.0.0.1",
                   "port": str(_free_port()), "rate": 100, "duration": 1}},
        headers=h)
    assert r.status_code == 200
    task_id = r.json()["task_id"]
    st = {}
    for _ in range(200):
        st = client.get(f"/api/tasks/{task_id}", headers=h).json()
        if st["ended_at"] is not None:
            break
        time.sleep(0.05)
    assert st["state"] == "ok"
    assert st["result"]["stats"]["sent_packets"] > 0
    assert st["result"]["stats"]["recv_packets"] is None
    assert st["result"]["stats"]["loss_packets"] is None
    # 无 token → 401（新 kind 自动被鉴权中间件覆盖）
    r = client.post("/api/tasks", json={"kind": "traffic_send", "params": {}})
    assert r.status_code == 401
    # 未知 kind 仍 400
    r = client.post("/api/tasks", json={"kind": "nope", "params": {}}, headers=h)
    assert r.status_code == 400


# ── 10. 安全核查（security_check，P1 第四项；契约 §4 #10） ─────────────────
# 判定委托真实 v5 judge_security_item / SECURITY_CHECKS（经 FakeEngine 接缝），
# 不碰真实网络与 SSH；只读约束用「收到的 cmds 白名单断言」验证。

def test_security_check_runner_statuses(tmp_path):
    """正常路径：假回显命中 v5 judge 关键字——DHCP snooping 关闭→fail、
    DAI/DNS/端口隔离/端口安全开启→ok；设备级=异常（最差项决定）。"""
    eng = FakeSecurityEngine(tmp_path, sec_text={
        "DHCP Snooping": "DHCP Snooping is disabled",
        "ARP DHCP-Snooping": "ARP DHCP-snooping detect enabled",
        "DHCP 地址池": "IP pool: vlan10\ndns-server 114.114.114.114",
        "端口隔离": "port-isolate group 1: enable",
        "端口安全": "Port-security enable",
    })
    mgr = build_manager(eng)
    task = mgr.start("security_check",
                     {"devices": [{"host": "192.0.2.1", "devtype": "huawei"}]})
    done = _wait_task(mgr, task.id)
    assert done.state == "ok"                     # runner 正常跑完（业务结论不算任务失败）
    row = done.result["rows"][0]
    assert row["host"] == "192.0.2.1" and row["devtype"] == "huawei"
    assert row["status"] == "异常"                # 有 fail → 异常
    assert [it["key"] for it in row["items"]] == list(eng.security_order)
    by_key = {it["key"]: it for it in row["items"]}
    assert by_key["dhcp_snooping"]["status"] == "fail"
    assert by_key["dai"]["status"] == "ok"
    assert by_key["dns"]["status"] == "ok"
    assert by_key["vlan_isolate"]["status"] == "ok"
    assert by_key["port_security"]["status"] == "ok"
    assert by_key["dhcp_snooping"]["advice"]     # fail 必须带修复建议
    assert row["summary"] == {"ok": 4, "warn": 0, "fail": 1, "na": 0}
    assert done.result["summary"] == {"ok": 4, "warn": 0, "fail": 1, "na": 0}
    assert eng.closed == 1                        # 通道必关
    states = [e.state for e in done.events if e.kind == "device"]
    assert states == ["failed"]                   # 异常 → failed 词表（契约 §7）


def test_security_check_dhcp_enabled_with_binding_ok(tmp_path):
    """DHCP snooping 开启且绑定表有条目 → ok；其余空回显项按 v5 判定
    （空输出 → na，vlan_isolate 空输出兜底 → warn）。"""
    eng = FakeSecurityEngine(tmp_path, sec_text={
        "DHCP Snooping": "DHCP Snooping is enabled",
        "绑定表 user-bind": "MAC Address   IP Address    VLAN\n"
                            "00:11:22:33:44:55  192.0.2.10  10",
    })
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [{"host": "192.0.2.1", "devtype": "huawei"}]}).id)
    assert done.state == "ok"
    row = done.result["rows"][0]
    by_key = {it["key"]: it for it in row["items"]}
    assert by_key["dhcp_snooping"]["status"] == "ok"
    assert row["summary"] == {"ok": 1, "warn": 1, "fail": 0, "na": 3}
    assert row["status"] == "警告"                # 有 warn → 警告


def test_security_check_empty_outputs_na(tmp_path):
    """全部空回显：dhcp/dai/dns/port_security → na（无输出无法判断）；
    vlan_isolate 空输出按 v5 judge 兜底 → warn；设备级=警告。"""
    eng = FakeSecurityEngine(tmp_path)            # sec_text 空 → 所有标题回 ""
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [{"host": "192.0.2.1", "devtype": "huawei"}]}).id)
    assert done.state == "ok"
    row = done.result["rows"][0]
    by_key = {it["key"]: it for it in row["items"]}
    assert by_key["dhcp_snooping"]["status"] == "na"
    assert by_key["dai"]["status"] == "na"
    assert by_key["dns"]["status"] == "na"
    assert by_key["vlan_isolate"]["status"] == "warn"
    assert by_key["port_security"]["status"] == "na"
    assert row["status"] == "警告"
    assert row["summary"] == {"ok": 0, "warn": 1, "fail": 0, "na": 4}


def test_security_check_readonly_commands_whitelist(tmp_path):
    """只读约束（红线）：runner 向 run_commands 传入的命令集必须全部来自
    v5 SECURITY_CHECKS 对应厂商表，且都是 display/show 查询——绝无配置/写命令。"""
    eng = FakeSecurityEngine(tmp_path, devices=[
        ("192.0.2.1", "huawei", "admin", "p", []),
        ("192.0.2.2", "cisco", "admin", "p", []),
    ])
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("security_check",
                                     {"devices": {"path": "x.txt"}}).id)
    assert done.state == "ok"
    assert len(eng.received_cmds) == 10           # 2 台 × 5 项，每项一次 run_commands
    base = eng._report_base()
    whitelist = {cmd for spec in base.SECURITY_CHECKS.values()
                 for pairs in spec["cmds"].values() for _t, cmd in pairs}
    for devtype, cmds in eng.received_cmds:
        assert cmds                                # 命令集非空
        vendor_titles = {t for spec in base.SECURITY_CHECKS.values()
                         for t, _c in spec["cmds"].get(devtype, [])}
        assert set(cmds) <= vendor_titles          # 标题来自 v5 表
        for _title, cmd in cmds.items():
            assert cmd in whitelist, f"命令不在 SECURITY_CHECKS 表内: {cmd}"
            assert cmd.lower().startswith(("display ", "show "))   # 只读查询


def test_security_check_unsupported_devtype_skipped(tmp_path):
    """不支持的设备类型（linux）→ 整台跳过、不建连接、不崩（任务仍 ok）。"""
    eng = FakeSecurityEngine(tmp_path,
                             devices=[("192.0.2.3", "linux", "root", "p", [])],
                             ssh_raises=RuntimeError("此类型不应发起连接"))
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("security_check",
                                     {"devices": {"path": "x.txt"}}).id)
    assert done.state == "ok"
    row = done.result["rows"][0]
    assert row["status"] == "跳过"
    assert len(row["items"]) == 5
    assert all(it["status"] == "na" for it in row["items"])
    assert all(any("暂不支持" in ln for ln in it["detail"]) for it in row["items"])
    assert row["summary"] == {"ok": 0, "warn": 0, "fail": 0, "na": 5}
    assert done.result["summary"] == {"ok": 0, "warn": 0, "fail": 0, "na": 5}
    assert eng.closed == 0                         # 跳过 = 从未连接
    assert eng.received_cmds == []                # 从未下发命令


def test_security_check_ssh_failure_row_and_others_continue(tmp_path):
    """单台连接失败 → 该行「失败」+ friendly_error 翻译，不中断其他设备。"""
    eng = FakeSecurityEngine(tmp_path, devices=[
        ("192.0.2.1", "huawei", "admin", "p", []),
        ("192.0.2.2", "huawei", "admin", "p", []),
    ])
    real_connect = eng.ssh_connect

    def connect(client, host, port, user, pwd, timeout=10):
        if host == "192.0.2.1":
            raise ConnectionRefusedError("Connection refused")
        return real_connect(client, host, port, user, pwd, timeout)

    eng.ssh_connect = connect
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("security_check",
                                     {"devices": {"path": "x.txt"}}).id)
    assert done.state == "ok"                     # 个别设备失败属正常业务结果
    by_host = {r["host"]: r for r in done.result["rows"]}
    assert by_host["192.0.2.1"]["status"] == "失败"
    assert "Connection refused" in by_host["192.0.2.1"]["error"]
    assert by_host["192.0.2.2"]["status"] == "警告"   # 空回显 → 4 na + 1 warn
    assert eng.closed == 2                        # 失败/成功设备通道都关


def test_security_check_cancel_keeps_partial(tmp_path):
    """取消：中途 cancel → 状态 cancelled、核查项之间尽快结束、已完成部分保留。"""
    eng = FakeSecurityEngine(tmp_path, cmd_sleep=0.25, devices=[
        ("192.0.2.1", "huawei", "admin", "p", []),
        ("192.0.2.2", "huawei", "admin", "p", []),
    ])
    mgr = build_manager(eng)
    task = mgr.start("security_check", {"devices": {"path": "x.txt"}})
    deadline = time.time() + 5
    while time.time() < deadline and mgr.get(task.id).state != "running":
        time.sleep(0.05)
    time.sleep(0.3)                               # 第一台逐项核查途中取消
    mgr.cancel(task.id)
    t_cancel = time.time()
    done = _wait_task(mgr, task.id, timeout=10)
    assert done.state == "cancelled"
    assert done.ended_at - t_cancel < 2.5         # 取消在核查项之间生效，尽快结束
    rows = done.result["rows"]
    assert len(rows) <= 1                         # 第二台未开始
    if rows:                                      # 已开工的设备保留已完成项
        assert rows[0]["host"] == "192.0.2.1"
        assert 1 <= len(rows[0]["items"]) < 5
    assert any(e.kind == "task" and e.state == "cancelled" for e in done.events)


def test_security_check_items_subset_and_unknown_item(tmp_path):
    """items 子集生效（按 SECURITY_ORDER 序）；未知 items → failed + 中文错误。"""
    eng = FakeSecurityEngine(tmp_path)
    mgr = build_manager(eng)
    device = {"host": "192.0.2.1", "devtype": "huawei"}
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [device], "items": ["port_security", "dhcp_snooping"]}).id)
    assert done.state == "ok"
    assert [it["key"] for it in done.result["rows"][0]["items"]] == \
        ["dhcp_snooping", "port_security"]        # 子集按 SECURITY_ORDER 排序
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [device], "items": ["dhcp_snooping", "bogus_item"]}).id)
    assert done.state == "failed"
    assert "未知" in done.error and "bogus_item" in done.error
    assert "dhcp_snooping" in done.error          # 错误信息列出支持项
    assert "Traceback" not in done.error
    # port 非法 → failed + 中文（不裸 traceback）
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [device], "port": 0}).id)
    assert done.state == "failed" and "port" in done.error
    done = _wait_task(mgr, mgr.start("security_check", {
        "devices": [device], "port": "abc"}).id)
    assert done.state == "failed" and "port" in done.error


def test_cli_parser_security():
    args = build_parser().parse_args(
        ["security", "--devices", "devices.txt",
         "--items", "dhcp_snooping,dai", "--port", "2222"])
    assert args.cmd == "security" and args.devices == "devices.txt"
    assert args.items == "dhcp_snooping,dai" and args.port == 2222
    args = build_parser().parse_args(
        ["security", "--host", "192.0.2.1", "--devtype", "cisco",
         "--user", "admin", "--password-env", "DEV_PASS"])
    assert args.host == "192.0.2.1" and args.devtype == "cisco"
    assert args.user == "admin" and args.password_env == "DEV_PASS"


# ── 11. 主动探测（probe，P1 第五项；契约 §4 #11） ───────────────────────────
# 假引擎注入（FakeProbeEngine），不真发网络包；验证 5 种 type 的正常路径、
# 参数校验中文错误、权限降级、取消路径。probe 用例全程不写文件，故数据目录
# 用固定相对路径而非 tmp_path fixture（Windows 受限沙箱环境下 tmp_path 建
# 目录会被拒，见 CHANGELOG 6.5.0 验证记录；正常环境两者等价）。

_PROBE_DATA_DIR = "."


class FakeProbeEngine(FakeEngine):
    """主动探测测试引擎：五个探测函数返回可配置结果、记录调用参数；
    probe_sleep 模拟阻塞探测耗时（取消测试用）；probe_raises 模拟异常
    （PermissionError 权限测试用）。"""

    def __init__(self, *args, icmp_result=(True, [1.0, 2.0], None),
                 dns_result=("ok", ["93.184.216.34"], 12.3, None),
                 dhcp_result=([{"ip": "192.0.2.1", "yiaddr": "192.0.2.100",
                                "rtt": 5.0}], None),
                 arp_result=(["a4:bb:cc:dd:ee:ff"], "ok", None),
                 vlan_result=(True, [2.0, 2.5], None),
                 probe_sleep=0.0, probe_raises=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.icmp_result = icmp_result
        self.dns_result = dns_result
        self.dhcp_result = dhcp_result
        self.arp_result = arp_result
        self.vlan_result = vlan_result
        self.probe_sleep = probe_sleep
        self.probe_raises = probe_raises
        self.calls = []

    def _before(self, call):
        self.calls.append(call)
        if self.probe_sleep:
            time.sleep(self.probe_sleep)
        if self.probe_raises is not None:
            raise self.probe_raises

    def icmp_ping(self, host, count=4, timeout=2.0):
        self._before(("icmp_ping", host, count, timeout))
        return self.icmp_result

    def dns_probe(self, dns_server, domain="www.baidu.com",
                  expected_ip="", timeout=5.0):
        self._before(("dns_probe", dns_server, domain, expected_ip, timeout))
        return self.dns_result

    def dhcp_probe(self, timeout=6.0):
        self._before(("dhcp_probe", timeout))
        return self.dhcp_result

    def arp_probe(self, ip, repeat=3, timeout=2.0):
        self._before(("arp_probe", ip, repeat, timeout))
        return self.arp_result

    def vlan_probe(self, target, count=4, timeout=2.0):
        self._before(("vlan_probe", target, count, timeout))
        return self.vlan_result


def _probe_shape_asserts(result):
    """统一输出形状：type/status/summary/data/evidence/duration_ms。"""
    assert set(result) == {"type", "status", "summary", "data",
                           "evidence", "duration_ms"}
    assert result["status"] in ("ok", "warn", "fail", "na")
    assert isinstance(result["summary"], str) and result["summary"]
    assert isinstance(result["data"], dict)
    assert isinstance(result["evidence"], list)
    assert result["duration_ms"] >= 0


def test_probe_five_types_normal_paths():
    """5 种 type 正常路径：status/summary/data 形状符合统一表。"""
    eng = FakeProbeEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)

    # icmp：可达 → ok；data 含 rtts_ms/avg_rtt_ms
    done = _wait_task(mgr, mgr.start("probe", {"type": "icmp",
                                               "target": "192.0.2.1"}).id)
    assert done.state == "ok"
    r = done.result
    _probe_shape_asserts(r)
    assert r["type"] == "icmp" and r["status"] == "ok"
    assert "ICMP 可达" in r["summary"] and "平均 1.5 ms" in r["summary"]
    assert r["data"]["rtts_ms"] == [1.0, 2.0] and r["data"]["avg_rtt_ms"] == 1.5
    assert r["data"]["err"] is None
    assert len(r["evidence"]) == 2                       # 每包一行时延证据
    assert eng.calls[-1] == ("icmp_ping", "192.0.2.1", 4, 2.0)   # 默认参数
    # 开始/结束事件：running → ok（detail=summary）
    states = [(e.kind, e.state) for e in done.events if e.kind == "task"]
    assert states[0] == ("task", "running") and states[-1] == ("task", "ok")
    assert done.events[-2].detail == r["summary"]

    # vlan：不可达 → fail（rtts 空 → avg None）
    eng2 = FakeProbeEngine(_PROBE_DATA_DIR, vlan_result=(False, [], None))
    done = _wait_task(mgr2 := build_manager(eng2), mgr2.start(
        "probe", {"type": "VLAN", "target": "192.0.2.2",
                  "count": 2, "timeout": 1.0}).id)
    r = done.result
    _probe_shape_asserts(r)
    assert r["type"] == "vlan" and r["status"] == "fail"
    assert "VLAN 不可达" in r["summary"]
    assert r["data"]["rtts_ms"] == [] and r["data"]["avg_rtt_ms"] is None
    assert eng2.calls[-1][1:] == ("192.0.2.2", 2, 1.0)  # 大小写不敏感 + 透传参数

    # dns：直接用 v5 status（ok）；data 含 answers/rtt_ms/err
    done = _wait_task(mgr, mgr.start("probe", {
        "type": "dns", "dns_server": "192.0.2.53",
        "domain": "example.com", "expected_ip": "93.184.216.34"}).id)
    r = done.result
    _probe_shape_asserts(r)
    assert r["type"] == "dns" and r["status"] == "ok"
    assert r["data"]["answers"] == ["93.184.216.34"]
    assert r["data"]["rtt_ms"] == 12.3 and r["data"]["err"] is None
    assert eng.calls[-1][1:] == ("192.0.2.53", "example.com",
                                 "93.184.216.34", 5.0)   # dns timeout 默认 5.0

    # arp：直接用 v5 status（ok）；data 含 macs/err
    done = _wait_task(mgr, mgr.start("probe", {"type": "arp",
                                               "ip": "192.0.2.1",
                                               "repeat": 2}).id)
    r = done.result
    _probe_shape_asserts(r)
    assert r["type"] == "arp" and r["status"] == "ok"
    assert r["data"]["macs"] == ["a4:bb:cc:dd:ee:ff"] and r["data"]["err"] is None
    assert eng.calls[-1][1:] == ("192.0.2.1", 2, 2.0)

    # dhcp：1 台应答 → ok；data 含 servers
    done = _wait_task(mgr, mgr.start("probe", {"type": "dhcp"}).id)
    r = done.result
    _probe_shape_asserts(r)
    assert r["type"] == "dhcp" and r["status"] == "ok"
    assert len(r["data"]["servers"]) == 1
    assert "仅 1 台" in r["summary"]


def test_probe_dhcp_server_count_status():
    """dhcp 服务器个数 → 状态：0 → fail、1 → ok、>1 → warn；err → fail。"""
    for servers, err, want in [([], None, "fail"),
                               ([{"ip": "10.0.0.1", "yiaddr": "10.0.0.9",
                                  "rtt": 3.0}], None, "ok"),
                               ([{"ip": "10.0.0.1", "yiaddr": "10.0.0.9", "rtt": 3.0},
                                 {"ip": "10.0.0.2", "yiaddr": "10.0.0.9", "rtt": 4.0}],
                                None, "warn"),
                               ([], "无法绑定 UDP 68（系统 DHCP 客户端占用？）", "fail")]:
        eng = FakeProbeEngine(_PROBE_DATA_DIR, dhcp_result=(servers, err))
        done = _wait_task(mgr := build_manager(eng),
                          mgr.start("probe", {"type": "dhcp"}).id)
        assert done.state == "ok"                        # 任务跑完 = ok
        r = done.result
        _probe_shape_asserts(r)
        assert r["status"] == want, (servers, err)
        if err:
            assert "占用" in r["summary"] and err in r["evidence"]


def test_probe_param_validation_failed_tasks():
    """未知 type / 缺必填 / 越界 count、timeout、repeat → failed + 中文错误。"""
    eng = FakeProbeEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    cases = [
        ({}, "type 必填"),
        ({"type": "smtp", "target": "192.0.2.1"}, "探测类型非法"),
        ({"type": ""}, "type 必填"),
        ({"type": "icmp"}, "target 必填"),
        ({"type": "icmp", "target": "  "}, "target 必填"),
        ({"type": "icmp", "target": "192.0.2.1", "count": 0}, "count 必须在 1..20"),
        ({"type": "icmp", "target": "192.0.2.1", "count": 21}, "count 必须在 1..20"),
        ({"type": "icmp", "target": "192.0.2.1", "count": "abc"}, "count 必须是整数"),
        ({"type": "icmp", "target": "192.0.2.1", "timeout": 0.1}, "timeout 必须在 0.2..10.0"),
        ({"type": "icmp", "target": "192.0.2.1", "timeout": 10.5}, "timeout 必须在 0.2..10.0"),
        ({"type": "icmp", "target": "192.0.2.1", "timeout": "abc"}, "timeout 必须是数字"),
        ({"type": "vlan", "target": "192.0.2.1", "count": 99}, "count 必须在 1..20"),
        ({"type": "dns"}, "dns_server 必填"),
        ({"type": "dns", "dns_server": "not-an-ip"}, "合法 IPv4"),
        ({"type": "dns", "dns_server": "192.0.2.53", "timeout": 0.05}, "timeout 必须在 0.2..30.0"),
        ({"type": "dhcp", "timeout": 0.5}, "timeout 必须在 1.0..30.0"),
        ({"type": "dhcp", "timeout": 31}, "timeout 必须在 1.0..30.0"),
        ({"type": "arp"}, "ip 必填"),
        ({"type": "arp", "ip": "192.0.2.1", "repeat": 0}, "repeat 必须在 1..10"),
        ({"type": "arp", "ip": "192.0.2.1", "repeat": 11}, "repeat 必须在 1..10"),
        ({"type": "arp", "ip": "192.0.2.1", "timeout": 0.1}, "timeout 必须在 0.2..10.0"),
    ]
    for params, needle in cases:
        done = _wait_task(mgr, mgr.start("probe", params).id)
        assert done.state == "failed", (params, done.state)
        assert needle in (done.error or ""), (params, done.error)
        assert "Traceback" not in (done.error or "")
    assert eng.calls == []                              # 校验失败不触发任何探测


def test_probe_permission_error_failed_task():
    """假引擎抛 PermissionError（Linux 非 root raw socket / Windows 广播被拒）
    → failed + 中文权限提示（root/CAP_NET_RAW/管理员），daemon 不崩。"""
    for ptype, params in [("icmp", {"type": "icmp", "target": "192.0.2.1"}),
                          ("dns", {"type": "dns", "dns_server": "192.0.2.53"}),
                          ("dhcp", {"type": "dhcp"})]:
        eng = FakeProbeEngine(_PROBE_DATA_DIR, probe_raises=PermissionError(13, "Permission denied"))
        mgr = build_manager(eng)
        done = _wait_task(mgr, mgr.start("probe", params).id)
        assert done.state == "failed", ptype
        err = done.error or ""
        assert "权限" in err, ptype
        assert "root" in err and "CAP_NET_RAW" in err, ptype
        assert "管理员" in err, ptype
        assert "Traceback" not in err
        # daemon 存活：参数校验任务照常得到 failed（非崩溃）
        other = _wait_task(mgr, mgr.start("probe", {}).id)
        assert other.state == "failed" and "type 必填" in other.error


def test_probe_cancel_during_blocking_probe():
    """取消路径：阻塞探测（模拟多包 ping）期间 cancel → 任务 cancelled、
    阶段事件（running）保留；取消在调用返回后生效，结果不丢。"""
    eng = FakeProbeEngine(_PROBE_DATA_DIR, probe_sleep=1.0)
    mgr = build_manager(eng)
    task = mgr.start("probe", {"type": "icmp", "target": "192.0.2.1"})
    deadline = time.time() + 5
    while time.time() < deadline and mgr.get(task.id).state != "running":
        time.sleep(0.05)
    mgr.cancel(task.id)
    done = _wait_task(mgr, task.id, timeout=10)
    assert done.state == "cancelled"
    assert any(e.kind == "task" and e.state == "running" for e in done.events)
    assert any(e.kind == "task" and e.state == "cancelled" for e in done.events)
    assert done.result and done.result["type"] == "icmp"   # 已完成探测结果保留


def test_probe_cancel_before_start_not_executed():
    """stop_event 先置位（启动前取消）→ 不执行探测、状态 na/cancelled。"""
    eng = FakeProbeEngine(_PROBE_DATA_DIR)
    task = TaskState(id="t-probe-pre", kind="probe",
                     params={"type": "icmp", "target": "192.0.2.1"})
    task.stop_event.set()
    from netinspect_service.tasks import make_probe_runner
    runner = make_probe_runner(eng)
    result = runner(task, task.params, lambda *a, **k: None)
    assert result["status"] == "na"
    assert "未执行" in result["summary"]
    assert eng.calls == []                             # 未触发真实探测


def test_cli_parser_probe():
    args = build_parser().parse_args(
        ["probe", "icmp", "--target", "192.0.2.1", "--count", "2",
         "--timeout", "1.5"])
    assert args.cmd == "probe" and args.probe_type == "icmp"
    assert args.target == "192.0.2.1" and args.count == 2 and args.timeout == 1.5
    args = build_parser().parse_args(
        ["probe", "dns", "--dns-server", "192.0.2.53", "--domain", "example.com",
         "--expected-ip", "93.184.216.34"])
    assert args.probe_type == "dns" and args.dns_server == "192.0.2.53"
    assert args.domain == "example.com" and args.expected_ip == "93.184.216.34"
    args = build_parser().parse_args(["probe", "arp", "--ip", "192.0.2.1",
                                      "--repeat", "5"])
    assert args.probe_type == "arp" and args.ip == "192.0.2.1" and args.repeat == 5
    args = build_parser().parse_args(["probe", "dhcp"])
    assert args.probe_type == "dhcp" and args.timeout is None


# ── 12. 环路告警·在线两轮采样（ring_online，P1；契约 §4 #12） ─────────────────
# FakeRingEngine 注入命令集/轮次输出/连接失败，解析与判定委托真实 v5
# ring_parsers / ring_analyze（与 security 用例同思路），绝不真连 SSH、
# 不落盘（数据目录用固定相对路径，规避 Windows 受限沙箱下 tmp_path 被拒）。


class FakeRingEngine(FakeEngine):
    """环路在线采样测试引擎：ring_commands 返回受控命令集（linux 为空集），
    run_commands 记录收到的命令并按 ring_text 回显（缺省空串）；
    fail_once 中的主机**首次** ssh_connect 抛 ConnectionRefusedError（模拟
    第 1 轮连接失败、第 2 轮恢复）；解析/判定接缝委托真实 v5 模块。"""

    def __init__(self, *args, ring_cmds=None, fail_once=None, ring_text=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.ring_cmds = ring_cmds if ring_cmds is not None else {
            "huawei": ["display stp", "display interface brief"], "linux": []}
        self.fail_once = set(fail_once or ())
        self.ring_text = ring_text or {}
        self.received_cmds = []            # [(devtype, {标题: 命令})]

    def ring_commands(self, devtype):
        return list(self.ring_cmds.get(str(devtype or "").lower(), []))

    def ssh_connect(self, client, host, port, user, pwd, timeout=10):
        if host in self.fail_once:
            self.fail_once.discard(host)
            raise ConnectionRefusedError("Connection refused")
        return super().ssh_connect(client, host, port, user, pwd, timeout)

    def run_commands(self, client, devtype, cmds, timeout=30, silence_rounds=20):
        self.received_cmds.append((devtype, dict(cmds)))
        return {title: self.ring_text.get(title, "") for title in cmds}

    # 解析/判定接缝：委托真实 v5（规则不复制，测的是真实链路）
    def _v5(self):
        v5_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "v5")
        if v5_dir not in sys.path:
            sys.path.insert(0, v5_dir)
        import ring_analyze
        import ring_parsers
        return ring_analyze, ring_parsers

    def ring_parse_sample(self, outputs, device, vendor, ts, device_class):
        _ra, rp = self._v5()
        return rp.parse_device_sample(outputs, device=device, vendor=vendor,
                                      ts=ts, device_class=device_class)

    def ring_analyze(self, s1, s2, rules=None, enabled=None, device_class="aggregation",
                     interval_seconds=None, progress=None):
        ra, rp = self._v5()
        return ra.analyze_samples(s1, s2, rules=rules if rules is not None else rp.load_rules(),
                                  enabled=enabled, device_class=device_class,
                                  interval_seconds=interval_seconds, progress=progress)

    def ring_available_rules(self):
        return self._v5()[0].available_rules()

    def ring_default_enabled(self):
        ra = self._v5()[0]
        return ra.default_enabled(ra.available_rules())


def test_ring_online_two_round_success():
    """两轮成功：interval_seconds=0 → 实际间隔取实测值（≥1.0 秒）；
    two_round True；alerts/faults/warnings 均为 list；每台 round1/2 均 ok；
    result 不含 samples1/samples2 全量（体积控制）。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    task = mgr.start("ring_online", {
        "devices": [{"host": "192.0.2.1", "devtype": "huawei"},
                    {"host": "192.0.2.2", "devtype": "huawei"}],
        "interval_seconds": 0})
    done = _wait_task(mgr, task.id, timeout=30)
    assert done.state == "ok"
    res = done.result
    assert res["kind"] == "ring_online" and res["two_round"] is True
    assert res["interval_seconds"] >= 1.0            # 0 间隔 → 实测值，最小 1.0
    assert res["configured_interval_seconds"] == 0
    assert res["interval_text"]                      # 按实际耗时生成的人话文本
    assert "30 分" not in res["interval_text"]       # 不写死 30 分钟
    assert isinstance(res["alerts"], list) and isinstance(res["faults"], list)
    assert isinstance(res["warnings"], list)
    assert "samples1" not in res and "samples2" not in res
    assert len(res["devices"]) == 2
    for row in res["devices"]:
        assert row["round1_ok"] and row["round2_ok"]
        assert row["device_class"] == "aggregation" and row["error"] is None
    assert len(eng.received_cmds) == 4              # 2 台 × 2 轮各采样一次
    assert eng.closed == 4                          # 通道必关
    assert any(e.kind == "task" and e.state == "ok" for e in done.events)


def test_ring_online_linux_device_skipped_with_warning():
    """设备命令集为空（devtype linux）→ 跳过 + warning，不建连接，任务仍 ok。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [{"host": "192.0.2.3", "devtype": "linux"},
                    {"host": "192.0.2.1", "devtype": "huawei"}],
        "interval_seconds": 0}).id, timeout=30)
    assert done.state == "ok"
    by_host = {r["host"]: r for r in done.result["devices"]}
    assert by_host["192.0.2.3"]["round1_ok"] is False
    assert by_host["192.0.2.3"]["round2_ok"] is False
    assert "跳过" in (by_host["192.0.2.3"]["error"] or "")
    assert by_host["192.0.2.1"]["round1_ok"] and by_host["192.0.2.1"]["round2_ok"]
    assert any("192.0.2.3" in w and "跳过" in w for w in done.result["warnings"])
    assert len(eng.received_cmds) == 2              # 只有 huawei 下发了命令
    assert all(dt == "huawei" for dt, _c in eng.received_cmds)   # linux 从未建连接
    assert eng.closed == 2                          # 仅 huawei 两轮各连一次


def test_ring_online_ssh_failure_recorded_others_continue():
    """首轮 SSH 抛异常 → 该设备 error 记入 devices/warnings，其他设备继续。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR, fail_once={"192.0.2.1"})
    mgr = build_manager(eng)
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [{"host": "192.0.2.1", "devtype": "huawei"},
                    {"host": "192.0.2.2", "devtype": "huawei"}],
        "interval_seconds": 0}).id, timeout=30)
    assert done.state == "ok"                       # 个别设备失败属正常业务结果
    by_host = {r["host"]: r for r in done.result["devices"]}
    assert by_host["192.0.2.1"]["round1_ok"] is False
    assert "Connection refused" in (by_host["192.0.2.1"]["error"] or "")
    assert by_host["192.0.2.2"]["round1_ok"] and by_host["192.0.2.2"]["round2_ok"]
    assert any("192.0.2.1" in w for w in done.result["warnings"])
    assert eng.closed == 4                          # 两台设备两轮通道都关


def test_ring_online_cancel_during_wait():
    """取消：等待阶段（interval 5s）cancel → state cancelled、快速结束、
    result 带 cancelled 标记。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    task = mgr.start("ring_online", {
        "devices": [{"host": "192.0.2.1", "devtype": "huawei"}],
        "interval_seconds": 5})
    deadline = time.time() + 10
    evs = []
    while time.time() < deadline:                   # 等第 1 轮采样完成（进入等待阶段）
        evs = [e for e in list(task.events)
               if e.kind == "device" and (e.payload or {}).get("round") == 1]
        if evs:
            break
        time.sleep(0.05)
    assert evs, "未产生第 1 轮采样事件"
    mgr.cancel(task.id)
    t_cancel = time.time()
    done = _wait_task(mgr, task.id, timeout=10)
    assert done.state == "cancelled"
    assert (done.result or {}).get("cancelled") is True
    assert done.ended_at - t_cancel < 3             # 等待按 ≤1s 分片，取消后快速退出


def test_ring_online_param_validation_failed_tasks():
    """参数校验：非法 interval_seconds / device_class / 空 devices /
    空 commands / rules 非列表 → failed + 中文 error（无 traceback）。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    device = {"host": "192.0.2.1", "devtype": "huawei"}
    for bad in ({"interval_seconds": -1}, {"interval_seconds": "abc"},
                {"interval_seconds": 90000}, {"device_class": "edge"},
                {"commands": []}, {"devices": []}, {"rules": "D1"}):
        done = _wait_task(mgr, mgr.start("ring_online", dict({"devices": [device]}, **bad)).id)
        assert done.state == "failed", bad
        assert done.error and "Traceback" not in done.error, bad
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [device], "interval_seconds": -1}).id)
    assert "interval_seconds" in done.error         # 错误指向具体字段
    done = _wait_task(mgr, mgr.start("ring_online", {"devices": []}).id)
    assert "设备" in done.error                     # 空设备列表 → 中文错误


def test_ring_online_interval_minutes_alias_and_rules_selection():
    """interval_minutes 别名生效（0 → 立即第二轮）；criteria 别名与
    未知判据 id：忽略 + 计入 warnings，全部无效 → failed。"""
    eng = FakeRingEngine(_PROBE_DATA_DIR)
    mgr = build_manager(eng)
    device = {"host": "192.0.2.1", "devtype": "huawei"}
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [device], "interval_minutes": 0}).id, timeout=30)
    assert done.state == "ok"
    assert done.result["configured_interval_seconds"] == 0
    # 未知 id 忽略并计入 warnings；已知 id（criteria 别名）正常生效
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [device], "interval_seconds": 0,
        "criteria": ["D1", "bogus_rule"]}).id, timeout=30)
    assert done.state == "ok"
    assert any("bogus_rule" in w for w in done.result["warnings"])
    assert done.result["summary"]["rules_enabled"] == ["D1"]
    # 全部无效 → failed + 中文（列出可用判据 id）
    done = _wait_task(mgr, mgr.start("ring_online", {
        "devices": [device], "interval_seconds": 0,
        "rules": ["bogus_rule"]}).id)
    assert done.state == "failed" and "rules" in done.error
    assert "D1" in done.error


def test_engine_ring_passthrough():
    """engine.py 懒加载透传：RING_COMMANDS（含 linux 空集）、
    available_rules/default_enabled（D8/D9 默认关）、parse_sample、analyze_samples。"""
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    huawei_cmds = eng.ring_commands("huawei")
    assert "display stp" in huawei_cmds and "display interface brief" in huawei_cmds
    assert eng.ring_commands("linux") == []          # linux 无命令集（runner 跳过）
    assert eng.ring_commands("nosuchvendor") == []
    meta = eng.ring_available_rules()
    assert isinstance(meta, dict) and meta
    assert "D1" in meta and "D7" in meta
    enabled = eng.ring_default_enabled()
    assert enabled and "D8" not in enabled and "D9" not in enabled
    sample = eng.ring_parse_sample({}, device="192.0.2.1", vendor="huawei",
                                   ts=0.0, device_class="core")
    assert sample["device"] == "192.0.2.1" and sample["interfaces"] == []
    res = eng.ring_analyze({"d": sample}, {"d": sample}, enabled=enabled,
                           device_class="core", interval_seconds=65.0)
    assert res["summary"]["two_round"] is True
    assert res["summary"]["interval_seconds"] == 65.0
    assert res["summary"]["interval_text"]           # 间隔文本按传入值生成，不写死


def test_cli_parser_ring():
    args = build_parser().parse_args(
        ["ring", "--ring-devfile", "devices.txt", "--interval-seconds", "60",
         "--rules", "D1,D5", "--device-class", "core"])
    assert args.cmd == "ring" and args.ring_devfile == "devices.txt"
    assert args.interval_seconds == 60 and args.rules == "D1,D5"
    assert args.device_class == "core"
    args = build_parser().parse_args(["ring", "--ring-devfile", "devices.txt"])
    assert args.interval_seconds == 1800.0 and args.device_class == "aggregation"
    assert args.rules == ""


# ── known_hosts 管理 + SSH 严格主机密钥（P1 第七项） ───────────────────────
# 说明：本组用例不用 tmp_path fixture（本派单沙箱无法枚举 pytest 临时目录，
# WinError 5；用 tempfile.mkdtemp 自建、尽力清理，普通终端/WSL 同样可跑）；
# paramiko 不可用时整体跳过。

@contextmanager
def _kh_env(path=None, strict=None):
    """临时设置 known_hosts 相关环境变量，退出时恢复原值。"""
    keys = ("NETINSPECT_KNOWN_HOSTS", "NETINSPECT_HOSTKEY_STRICT")
    saved = {k: os.environ.get(k) for k in keys}
    if path is not None:
        os.environ["NETINSPECT_KNOWN_HOSTS"] = str(path)
    if strict is not None:
        os.environ["NETINSPECT_HOSTKEY_STRICT"] = str(strict)
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _kh_mktmp() -> str:
    """临时目录（仓库工作区内）：本派单沙箱禁止向系统临时目录写文件、且
    mkdtemp 产物不可写，故用 os.makedirs 在工作区建唯一目录（写/删均可用），
    测试尽力清理；普通终端同样可跑。"""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    name = f".kh-test-{os.getpid()}-{time.time_ns()}"
    path = os.path.join(root, name)
    os.makedirs(path, exist_ok=True)
    return path


def _kh_clean(path: str) -> None:
    import shutil
    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


class _FakeHostKeyClient:
    """假 paramiko SSHClient：记录 load/save host keys 调用，connect 抛指定异常。"""

    def __init__(self, connect_exc=None):
        self.connect_exc = connect_exc
        self.loaded = None
        self.saved = None
        self.connect_calls = 0

    def load_host_keys(self, path):
        self.loaded = path

    def save_host_keys(self, path):
        self.saved = path

    def connect(self, **kwargs):
        self.connect_calls += 1
        if self.connect_exc is not None:
            raise self.connect_exc


def test_known_hosts_missing_file_returns_empty():
    """文件不存在 → known_hosts_list() == []；forget → existed=False、removed=0；
    环境变量 NETINSPECT_KNOWN_HOSTS 非空时优先生效。"""
    pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    tmp = _kh_mktmp()
    try:
        missing = os.path.join(tmp, "sub", "known_hosts")
        with _kh_env(path=missing):
            assert eng.known_hosts_path() == missing
            assert eng.known_hosts_list() == []
            info = eng.known_hosts_forget("192.0.2.1")
        assert info == {"path": missing, "removed": 0,
                        "ignored_hashed": 0, "existed": False}
    finally:
        _kh_clean(tmp)


def test_known_hosts_list_parses_entry():
    """合法记录可解析：host 原样 / keytype / bits（key.get_bits()）/
    fingerprint（MD5 冒号 hex）；整条记录 JSON 可化。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    key = paramiko.RSAKey.generate(1024)
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# 注释行\n")
            fh.write(f"192.0.2.1 ssh-rsa {key.get_base64()}\n")
        eng = HeadlessEngine()
        with _kh_env(path=path):
            rows = eng.known_hosts_list()
        assert len(rows) == 1
        row = rows[0]
        assert row["host"] == "192.0.2.1"
        assert row["keytype"] == "ssh-rsa"
        assert row["bits"] == 1024
        assert row["fingerprint"] == ":".join(f"{b:02x}" for b in key.get_fingerprint())
        json.dumps(rows)                                   # JSON 可化
    finally:
        _kh_clean(tmp)


def test_known_hosts_forget_removes_only_target():
    """forget 只删目标主机（忽略大小写）：注释/空行/其它主机行保留；
    removed 计数正确；文件不存在的主机 → removed=0。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    k1 = paramiko.RSAKey.generate(1024)
    k2 = paramiko.RSAKey.generate(1024)
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# 注释行\n")
            fh.write("\n")
            fh.write(f"192.0.2.1 ssh-rsa {k1.get_base64()}\n")
            fh.write(f"SW-Core ssh-rsa {k2.get_base64()}\n")
        eng = HeadlessEngine()
        with _kh_env(path=path):
            info = eng.known_hosts_forget("sw-CORE")      # 大小写不敏感
        assert info == {"path": path, "removed": 1,
                        "ignored_hashed": 0, "existed": True}
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        assert "SW-Core" not in text and k2.get_base64() not in text
        assert "192.0.2.1" in text and k1.get_base64() in text
        assert "# 注释行" in text
        with _kh_env(path=path):
            info = eng.known_hosts_forget("nosuch-host")
        assert info["removed"] == 0 and info["existed"] is True
    finally:
        _kh_clean(tmp)


def test_known_hosts_forget_hashed_kept_and_counted():
    """hashed 条目（首字段 |1| 开头）无法按主机名匹配 → 原样保留并计入
    ignored_hashed；同一文件里的明文主机行正常删除。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    key = paramiko.RSAKey.generate(1024)
    hashed_line = ("|1|FqM0J0eT7aBcDeFg|AAAAAAAAAAAAAAAAAAAAAAAAAAA= "
                   f"ssh-rsa {key.get_base64()}")
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(hashed_line + "\n")
            fh.write(f"192.0.2.1 ssh-rsa {key.get_base64()}\n")
        eng = HeadlessEngine()
        with _kh_env(path=path):
            info = eng.known_hosts_forget("192.0.2.1")
        assert info == {"path": path, "removed": 1,
                        "ignored_hashed": 1, "existed": True}
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        assert hashed_line in text                        # hashed 行原样保留
        assert "192.0.2.1" not in text
        # hashed 条目本身也不能被「按主机名匹配」删除
        with _kh_env(path=path):
            info = eng.known_hosts_forget("|1|FqM0J0eT7aBcDeFg|AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        assert info["removed"] == 0 and info["ignored_hashed"] == 1
    finally:
        _kh_clean(tmp)


def test_known_hosts_forget_invalid_host_raises():
    """host 为空/仅空白/含空白 → ValueError("主机名不能为空")（中文）。"""
    pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    eng = HeadlessEngine()
    for bad in ("", "   ", "a b", "\t"):
        with pytest.raises(ValueError) as ei:
            eng.known_hosts_forget(bad)
        assert "主机名不能为空" in str(ei.value)


def test_ssh_connect_strict_bad_hostkey_raises_valueerror():
    """严格模式：client.connect 抛 BadHostKeyException → ValueError 中文
    （含「主机密钥」「forget」与主机名）；连接前已 load_host_keys；
    失败不写回；文件不存在时自动创建（0600 空文件）。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    key = paramiko.RSAKey.generate(1024)
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")
        exc = paramiko.BadHostKeyException("192.0.2.1", key, key)
        client = _FakeHostKeyClient(connect_exc=exc)
        eng = HeadlessEngine()
        with _kh_env(path=path):
            with pytest.raises(ValueError) as ei:
                eng.ssh_connect(client, "192.0.2.1", 22, "admin", "pwd", timeout=1)
        msg = str(ei.value)
        assert "主机密钥" in msg and "forget" in msg and "192.0.2.1" in msg
        assert client.loaded == path                      # 连接前加载了 known_hosts
        assert client.saved is None                       # 连接失败 → 不写回
        assert os.path.isfile(path)                       # 文件不存在时自动创建
    finally:
        _kh_clean(tmp)


def test_ssh_connect_strict_hostkey_disabled_keeps_old_behavior():
    """NETINSPECT_HOSTKEY_STRICT=0 → 不 load/不创建 known_hosts，BadHostKeyException
    原样抛出（走旧逻辑，不转译）；显式 strict_hostkey=True 参数优先于环境变量。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    key = paramiko.RSAKey.generate(1024)
    exc = paramiko.BadHostKeyException("192.0.2.1", key, key)
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")
        eng = HeadlessEngine()
        client = _FakeHostKeyClient(connect_exc=exc)
        with _kh_env(path=path, strict="0"):
            with pytest.raises(paramiko.BadHostKeyException):
                eng.ssh_connect(client, "192.0.2.1", 22, "admin", "pwd", timeout=1)
            assert client.loaded is None                  # 未加载 known_hosts
            assert not os.path.exists(path)              # 未创建文件
            # 显式参数优先：strict_hostkey=True 仍走严格模式 → ValueError
            client2 = _FakeHostKeyClient(connect_exc=exc)
            with pytest.raises(ValueError):
                eng.ssh_connect(client2, "192.0.2.1", 22, "admin", "pwd",
                                timeout=1, strict_hostkey=True)
            assert client2.loaded is not None
    finally:
        _kh_clean(tmp)


def test_ssh_connect_strict_hostkey_saves_learned_keys_to_disk():
    """严格模式成功路径：连接成功后 save_host_keys(path) 被调用且**真实落盘**
    ——用 paramiko HostKeys.save 模拟 AutoAddPolicy 学到的新 key，再用
    known_hosts_list 读回验证（HostKeys 手动验证落盘逻辑）。"""
    paramiko = pytest.importorskip("paramiko")
    from netinspect_service.engine import HeadlessEngine
    tmp = _kh_mktmp()
    try:
        path = os.path.join(tmp, "known_hosts")

        class _OkClient(_FakeHostKeyClient):
            def connect(self, **kwargs):
                self.connect_calls += 1
                self._hk = paramiko.HostKeys()           # 模拟学到陌生主机的新 key
                self._hk.add("192.0.2.9", "ssh-rsa", paramiko.RSAKey.generate(1024))

            def save_host_keys(self, path):
                self.saved = path
                self._hk.save(path)                      # paramiko 真实落盘 API

        eng = HeadlessEngine()
        client = _OkClient()
        with _kh_env(path=path):
            eng.ssh_connect(client, "192.0.2.9", 22, "admin", "pwd", timeout=1)
            assert client.saved == path
            assert os.path.isfile(path)
            rows = eng.known_hosts_list()                # 落盘后可读回
        assert len(rows) == 1 and rows[0]["host"] == "192.0.2.9"
        assert rows[0]["keytype"] == "ssh-rsa" and rows[0]["bits"] == 1024
    finally:
        _kh_clean(tmp)


def test_cli_parser_known_hosts():
    args = build_parser().parse_args(["known-hosts"])
    assert args.cmd == "known-hosts" and args.forget == "" and args.path == ""
    args = build_parser().parse_args(
        ["known-hosts", "--forget", "192.0.2.1", "--path", "kh.txt"])
    assert args.forget == "192.0.2.1" and args.path == "kh.txt"
