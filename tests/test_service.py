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
