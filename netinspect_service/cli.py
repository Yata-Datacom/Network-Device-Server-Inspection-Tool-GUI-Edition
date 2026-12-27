"""netinspect_service.cli —— 命令行客户端（netinspect-cli）。

两种模式：
- **默认**：连 netinspectd 守护进程（``--url``，默认 ``http://127.0.0.1:8377``
  或环境变量 ``NETINSPECTD_URL``）；
- **``--local``**：进程内直接执行（无需守护进程，适合 cron / 首次上手）。

安全红线（契约 §8）：口令只认 ``--password-env``（环境变量名），**不接受命令行
明文口令**——明文参数会进 shell history 和 ps 输出。HTTP 模式下口令只走
POST body；两种模式的对外视图都自动脱敏。访问 netinspectd 需要 token：
``--token`` 或环境变量 ``NETINSPECT_TOKEN``（优先级：环境变量 > --token；
token 只放进 Authorization 请求头，不进 URL/日志/错误输出）。

用法示例::

    netinspect-cli status
    netinspect-cli gateways
    netinspect-cli templates --vendor huawei
    netinspect-cli profiles list
    netinspect-cli profiles save --json '{"name":"核心A","host":"192.0.2.1","user":"admin","password":"…","devtype":"huawei"}'
    netinspect-cli run connectivity --devices devices.txt --follow
    netinspect-cli run batch --devices devices.txt --concurrency 5 --follow
    netinspect-cli run single --host 192.0.2.1 --devtype huawei --user admin \\
        --password-env DEV_PASS --commands "display version,display cpu-usage"
    netinspect-cli run backup --devices devices.txt
    netinspect-cli run baseline --devices devices.txt --save
    netinspect-cli tasks / task t0001-ab12cd / cancel t0001-ab12cd
    netinspect-cli reports
    netinspect-cli traffic-send --protocol tcp --target 192.0.2.1 --port 80,443 --duration 10
    netinspect-cli traffic-recv --port 8080 --duration 30
    netinspect-cli probe icmp --target 192.0.2.1                 # 主动探测（kind=probe）
    netinspect-cli probe dns --dns-server 192.0.2.53 --domain www.baidu.com
    netinspect-cli probe dhcp / probe arp --ip 192.0.2.1 / probe vlan --target 192.0.2.2
    netinspect-cli security --devices devices.txt              # 安全核查（只读）
    netinspect-cli security --host 192.0.2.1 --user admin --password-env DEV_PASS
    netinspect-cli known-hosts                                 # known_hosts 列表（本地，不连 daemon）
    netinspect-cli known-hosts --forget 192.0.2.1              # 删除指定主机记录
    netinspect-cli reports
    netinspect-cli export --task t0001-ab12cd --format html --out report.html
    netinspect-cli --local run connectivity --devices devices.txt
    NETINSPECT_TOKEN='<token>' netinspect-cli status
    netinspect-cli --token '<token>' status
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote

DEFAULT_URL = os.environ.get("NETINSPECTD_URL", "http://127.0.0.1:8377")


# ── HTTP 小客户端（仅标准库） ─────────────────────────────────────────────

def _http(method: str, url: str, body=None, timeout: float = 20.0,
          token: str = ""):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")
        except Exception:
            return e.code, {"error": str(e)}
    except OSError as e:
        return 0, {"error": f"无法连接 {url}：{e}"}


def _http_bytes(url: str, token: str = "", timeout: float = 60.0):
    """GET 二进制响应（报告下载）；返回 (status, bytes, error_text)。"""
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), ""
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8") or "{}")
        except Exception:
            body = {"error": str(e)}
        return e.code, b"", str(body.get("detail") or body.get("error") or e)
    except OSError as e:
        return 0, b"", f"无法连接 {url}：{e}"


def _sse_follow(url: str, as_json: bool, token: str = "") -> None:
    """订阅 SSE 进度流并打印事件（服务端在任务结束后关闭流）。"""
    headers = {"Accept": "text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=None) as r:
        for raw in r:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line.startswith("data: "):
                continue
            ev = json.loads(line[6:])
            if as_json:
                print(json.dumps(ev, ensure_ascii=False))
            else:
                ts = time.strftime("%H:%M:%S", time.localtime(ev.get("ts", 0)))
                dev = f" {ev['device']}" if ev.get("device") else ""
                print(f"[{ts}] {ev['kind']}{dev} {ev.get('state', '')} {ev.get('detail', '')}")


# ── 参数辅助 ──────────────────────────────────────────────────────────────

def _devices_param(value: str):
    """--devices 既接文件路径，也接 JSON DeviceEntry 列表字符串。"""
    if os.path.exists(value):
        return {"path": value}
    try:
        parsed = json.loads(value)
        if isinstance(parsed, list):
            return parsed
    except json.JSONDecodeError:
        pass
    raise SystemExit(f"--devices 需为存在的文件路径或 JSON 设备列表：{value}")


def _password_from_env(args, what: str = "run single") -> str:
    if not getattr(args, "password_env", None):
        raise SystemExit(f"{what} 需要 --password-env <环境变量名>（不接受命令行明文口令）")
    value = os.environ.get(args.password_env)
    if value is None:
        raise SystemExit(f"环境变量 {args.password_env} 未设置")
    return value


_KIND_BY_CMD = {"connectivity": "connectivity", "batch": "inspect_batch",
                "single": "inspect_single", "backup": "backup", "baseline": "baseline"}


def _run_params(args) -> dict:
    kind = _KIND_BY_CMD[args.run_cmd]
    if kind == "inspect_single":
        device = {"host": args.host, "devtype": args.devtype, "user": args.user,
                  "password": _password_from_env(args)}
        params: dict = {"devices": [device]}
        if args.commands:
            params["commands"] = [c.strip() for c in args.commands.split(",") if c.strip()]
        return params
    params = {"devices": _devices_param(args.devices)}
    if kind == "connectivity":
        params["smoke"] = not args.no_smoke
    elif kind == "inspect_batch":
        params["concurrency"] = args.concurrency
    elif kind == "baseline":
        params["save"] = bool(args.save)
    return params


# ── 子命令实现 ────────────────────────────────────────────────────────────

def _cmd_status(args, url: str) -> int:
    code, body = _http("GET", f"{url}/api/health", token=args.token)
    if args.json:
        print(json.dumps(body, ensure_ascii=False))
    elif code == 200:
        print(f"netinspectd v{body.get('version')} · 在线 {body.get('uptime')}s · "
              f"任务 {body.get('task_count')} 个 · 能力: {', '.join(body.get('task_kinds', []))}")
    else:
        print(f"服务不可用（HTTP {code}）：{body.get('error') or body.get('detail', '')}", file=sys.stderr)
    return 0 if code == 200 else 1


def _cmd_simple(args, url: str, path: str) -> int:
    code, body = _http("GET", f"{url}{path}", token=args.token)
    if args.json:
        print(json.dumps(body, ensure_ascii=False))
    elif code == 200:
        key = next(iter(body), None)
        items = body.get(key, []) if isinstance(body, dict) else body
        if not items:
            print("（空）")
        elif isinstance(items, list) and items and isinstance(items[0], dict):
            for item in items:
                print(json.dumps(item, ensure_ascii=False))
        else:
            print(items)
    else:
        print(f"HTTP {code}: {body.get('detail') or body.get('error', '')}", file=sys.stderr)
        return 1
    return 0


def _cmd_post_json(args, url: str, path: str, body_obj) -> int:
    code, body = _http("POST", f"{url}{path}", body=body_obj, token=args.token)
    print(json.dumps(body, ensure_ascii=False) if args.json
          else f"HTTP {code} {json.dumps(body, ensure_ascii=False)}")
    return 0 if code == 200 else 1


def _cmd_delete(args, url: str, path: str) -> int:
    code, body = _http("DELETE", f"{url}{path}", token=args.token)
    print(json.dumps(body, ensure_ascii=False) if args.json
          else f"HTTP {code} {json.dumps(body, ensure_ascii=False)}")
    return 0 if code == 200 else 1


def _cmd_run(args, url: str, local) -> int:
    params = _run_params(args)
    kind = _KIND_BY_CMD[args.run_cmd]
    if local:
        from .tasks import build_manager
        mgr = build_manager()
        task = mgr.start(kind, params)
        if not args.follow:
            print(f"任务 {task.id} 已启动（本地模式，--follow 可等待完成）")
            return 0
        last = 0
        while task.ended_at is None:
            events = list(task.events)
            for ev in events[last:]:
                if args.json:
                    print(json.dumps(ev.to_dict(), ensure_ascii=False))
                else:
                    ts = time.strftime("%H:%M:%S", time.localtime(ev.ts))
                    dev = f" {ev.device}" if ev.device else ""
                    print(f"[{ts}] {ev.kind}{dev} {ev.state} {ev.detail}")
            last = len(events)
            time.sleep(0.3)
        if args.json:
            print(json.dumps(task.public(recent=0), ensure_ascii=False))
        else:
            print(f"任务结束：{task.state}" + (f" · {task.error}" if task.error else ""))
            _print_result_summary(task.result, args.json)
        return 0 if task.state == "ok" else 1

    code, body = _http("POST", f"{url}/api/tasks", body={"kind": kind, "params": params},
                       token=args.token)
    if code != 200:
        print(f"启动失败 HTTP {code}: {body.get('detail') or body.get('error', '')}", file=sys.stderr)
        return 1
    task_id = body["task_id"]
    print(f"任务 {task_id} 已启动")
    if not args.follow:
        return 0
    try:
        _sse_follow(f"{url}/api/tasks/{task_id}/events", args.json,
                    token=args.token)
    except (OSError, urllib.error.URLError) as exc:
        print(f"进度流中断：{exc}", file=sys.stderr)
    code, st = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
    if code == 200:
        if args.json:
            print(json.dumps(st, ensure_ascii=False))
        else:
            print(f"任务结束：{st.get('state')}" + (f" · {st.get('error')}" if st.get("error") else ""))
            _print_result_summary(st.get("result"), args.json)
        return 0 if st.get("state") == "ok" else 1
    return 1


def _traffic_params(args) -> dict:
    """traffic-send / traffic-recv 子命令 → 任务 params（服务端再校验）。"""
    if args.cmd == "traffic-send":
        params = {"protocol": args.protocol, "target": args.target,
                  "rate": args.rate, "duration": args.duration,
                  "concurrency": args.concurrency, "packet_size": args.packet_size}
        if args.port.strip():
            params["port"] = args.port.strip()
        return params
    return {"port": args.port, "duration": args.duration}


def _security_params(args) -> dict:
    """security 子命令 → security_check 任务 params（服务端再校验）。
    设备来源二选一：--devices（清单文件/JSON 列表）或 --host 单机
    （口令只认 --password-env，红线 §8：不接受命令行明文口令）。"""
    if args.devices:
        devices = _devices_param(args.devices)
    elif args.host:
        devices = [{"host": args.host, "devtype": args.devtype, "user": args.user,
                    "password": _password_from_env(args, "security 单机")}]
    else:
        raise SystemExit("security 需要 --devices <清单文件/JSON 列表> 或 --host <IP>")
    params: dict = {"devices": devices, "port": args.port}
    if args.items.strip():
        params["items"] = [s.strip() for s in args.items.split(",") if s.strip()]
    return params


def _ring_params(args) -> dict:
    """ring 子命令 → ring_online 任务 params（服务端再校验）。
    环路采样 SSH 固定 22 端口（保持简单，不提供 --port）。"""
    params = {"devices": _devices_param(args.ring_devfile),
              "interval_seconds": args.interval_seconds,
              "device_class": args.device_class}
    if args.rules.strip():
        params["rules"] = [s.strip() for s in args.rules.split(",") if s.strip()]
    return params


def _cmd_traffic(args, url: str, local) -> int:
    """提交 traffic_send / traffic_recv 任务，轮询到结束并打印结果。"""
    kind = "traffic_send" if args.cmd == "traffic-send" else "traffic_recv"
    params = _traffic_params(args)
    if local:
        from .tasks import build_manager
        mgr = build_manager()
        task = mgr.start(kind, params)
        print(f"任务 {task.id} 已启动（本地模式）")
        while task.ended_at is None:
            time.sleep(0.3)
        if args.json:
            print(json.dumps(task.public(recent=0), ensure_ascii=False))
        else:
            print(f"任务结束：{task.state}" + (f" · {task.error}" if task.error else ""))
            _print_traffic_summary(task.result)
        return 0 if task.state == "ok" else 1

    code, body = _http("POST", f"{url}/api/tasks",
                       body={"kind": kind, "params": params}, token=args.token)
    if code != 200:
        print(f"启动失败 HTTP {code}: {body.get('detail') or body.get('error', '')}",
              file=sys.stderr)
        return 1
    task_id = body["task_id"]
    print(f"任务 {task_id} 已启动")
    while True:
        code, st = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
        if code != 200:
            print(f"查询任务失败 HTTP {code}: {st.get('detail') or st.get('error', '')}",
                  file=sys.stderr)
            return 1
        if st.get("ended_at") is not None:
            break
        time.sleep(0.5)
    if args.json:
        print(json.dumps(st, ensure_ascii=False))
    else:
        print(f"任务结束：{st.get('state')}" + (f" · {st.get('error')}" if st.get("error") else ""))
        _print_traffic_summary(st.get("result"))
    return 0 if st.get("state") == "ok" else 1


def _cmd_security(args, url: str, local) -> int:
    """提交 security_check 任务，轮询到结束并打印每台每项 ✅/⚠️/❌/➖ 与建议。"""
    params = _security_params(args)
    if local:
        from .tasks import build_manager
        mgr = build_manager()
        task = mgr.start("security_check", params)
        print(f"任务 {task.id} 已启动（本地模式）")
        while task.ended_at is None:
            time.sleep(0.3)
        if args.json:
            print(json.dumps(task.public(recent=0), ensure_ascii=False))
        else:
            print(f"任务结束：{task.state}" + (f" · {task.error}" if task.error else ""))
            _print_security_summary(task.result)
        return 0 if task.state == "ok" else 1

    code, body = _http("POST", f"{url}/api/tasks",
                       body={"kind": "security_check", "params": params}, token=args.token)
    if code != 200:
        print(f"启动失败 HTTP {code}: {body.get('detail') or body.get('error', '')}",
              file=sys.stderr)
        return 1
    task_id = body["task_id"]
    print(f"任务 {task_id} 已启动")
    while True:
        code, st = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
        if code != 200:
            print(f"查询任务失败 HTTP {code}: {st.get('detail') or st.get('error', '')}",
                  file=sys.stderr)
            return 1
        if st.get("ended_at") is not None:
            break
        time.sleep(0.5)
    if args.json:
        print(json.dumps(st, ensure_ascii=False))
    else:
        print(f"任务结束：{st.get('state')}" + (f" · {st.get('error')}" if st.get("error") else ""))
        _print_security_summary(st.get("result"))
    return 0 if st.get("state") == "ok" else 1


_SECURITY_MARK = {"ok": "✅", "warn": "⚠️", "fail": "❌", "na": "➖"}


def _print_security_summary(result) -> None:
    """安全核查结果：每台每项标记（✅/⚠️/❌/➖）+ 证据摘要 + 修复建议。"""
    if not isinstance(result, dict) or not isinstance(result.get("rows"), list):
        return
    rows = result["rows"]
    if not rows:
        print("\n（无设备结果）")
        return
    for r in rows:
        print(f"\n== {r.get('host')} ({r.get('devtype')}) · {r.get('status', '')} ==")
        if r.get("error"):
            print(f"  ❌ {r['error']}")
        for it in r.get("items", []):
            mark = _SECURITY_MARK.get(it.get("status"), "❓")
            print(f"  {mark} {it.get('label')} → {str(it.get('status', '')).upper()}")
            for ln in (it.get("detail") or [])[:3]:
                print(f"      {ln}")
            advice = it.get("advice") or ""
            if advice:
                print("      建议: " + advice.replace("\n", "\n      "))
    s = result.get("summary") or {}
    print(f"\n全局汇总：通过 {s.get('ok', 0)} · 警告 {s.get('warn', 0)} · "
          f"异常 {s.get('fail', 0)} · 无法判断 {s.get('na', 0)}")


def _print_traffic_summary(result) -> None:
    """流量测试结果表（--json 之外的默认展示）。"""
    if not isinstance(result, dict) or "stats" not in result:
        return
    stats = result.get("stats") or {}
    if "protocol" in result:                       # traffic_send
        port = result.get("port")
        port_txt = "（icmp 无端口）" if port is None else str(port)
        print(f"\n协议 {result.get('protocol')} → {result.get('target')}:{port_txt}"
              f" · 时长 {result.get('duration')}s · 并发 {result.get('concurrency')}"
              f" · 包长 {result.get('packet_size')}B"
              + (" · ⚠ 不限速（rate=0）" if result.get("unlimited_rate") else ""))
        print(f"发包 {stats.get('sent_packets')} 包 / {stats.get('sent_bytes')} 字节"
              f" · 平均 {stats.get('avg_pps')} pps / {stats.get('avg_bps')} bps")
        print(f"说明：{result.get('note', '')}")
    else:                                          # traffic_recv
        print(f"\n监听 0.0.0.0:{result.get('port')} · 时长 {result.get('duration')}s"
              f" · 连接数 {result.get('connections', 0)}")
        print(f"收包 {stats.get('recv_packets')} 包 / {stats.get('recv_bytes')} 字节"
              f" · 平均 {stats.get('avg_pps')} pps / {stats.get('avg_bps')} bps")
        print(f"说明：{result.get('note', '')}")


def _probe_params(args) -> dict:
    """probe 子命令 → probe 任务 params（服务端再校验，越界/缺失 → failed）。"""
    params = {"type": args.probe_type}
    if args.probe_type in ("icmp", "vlan"):
        if not args.target:
            raise SystemExit(f"probe {args.probe_type} 需要 --target <IP 或域名>")
        params["target"] = args.target
        params["count"] = args.count
        params["timeout"] = args.timeout
    elif args.probe_type == "arp":
        if not args.ip:
            raise SystemExit("probe arp 需要 --ip <目标 IP>")
        params["ip"] = args.ip
        params["repeat"] = args.repeat
        params["timeout"] = args.timeout
    elif args.probe_type == "dns":
        if not args.dns_server:
            raise SystemExit("probe dns 需要 --dns-server <DNS 服务器 IPv4>")
        params["dns_server"] = args.dns_server
        params["domain"] = args.domain
        if args.expected_ip:
            params["expected_ip"] = args.expected_ip
        params["timeout"] = args.timeout
    else:  # dhcp
        params["timeout"] = args.timeout
    return params


def _cmd_probe(args, url: str, local) -> int:
    """提交 probe 任务，轮询到结束并打印结论 + 结构化数据 + evidence。"""
    params = _probe_params(args)
    if local:
        from .tasks import build_manager
        mgr = build_manager()
        task = mgr.start("probe", params)
        print(f"任务 {task.id} 已启动（本地模式）")
        while task.ended_at is None:
            time.sleep(0.3)
        if args.json:
            print(json.dumps(task.public(recent=0), ensure_ascii=False))
        else:
            print(f"任务结束：{task.state}" + (f" · {task.error}" if task.error else ""))
            _print_probe_summary(task.result)
        return 0 if task.state == "ok" else 1

    code, body = _http("POST", f"{url}/api/tasks",
                       body={"kind": "probe", "params": params}, token=args.token)
    if code != 200:
        print(f"启动失败 HTTP {code}: {body.get('detail') or body.get('error', '')}",
              file=sys.stderr)
        return 1
    task_id = body["task_id"]
    print(f"任务 {task_id} 已启动")
    while True:
        code, st = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
        if code != 200:
            print(f"查询任务失败 HTTP {code}: {st.get('detail') or st.get('error', '')}",
                  file=sys.stderr)
            return 1
        if st.get("ended_at") is not None:
            break
        time.sleep(0.5)
    if args.json:
        print(json.dumps(st, ensure_ascii=False))
    else:
        print(f"任务结束：{st.get('state')}" + (f" · {st.get('error')}" if st.get("error") else ""))
        _print_probe_summary(st.get("result"))
    return 0 if st.get("state") == "ok" else 1


_PROBE_MARK = {"ok": "✅", "warn": "⚠️", "fail": "❌", "na": "➖"}


def _print_probe_summary(result) -> None:
    """主动探测结果：状态标记 + 结论 + 按类型结构化字段 + evidence 文本行。"""
    if not isinstance(result, dict) or "type" not in result:
        return
    mark = _PROBE_MARK.get(result.get("status"), "❓")
    print(f"\n{mark} 探测 {result.get('type')} · 状态 {result.get('status')} · "
          f"耗时 {result.get('duration_ms')} ms")
    print(f"结论：{result.get('summary', '')}")
    data = result.get("data") or {}
    ptype = result.get("type")
    if ptype in ("icmp", "vlan"):
        rtts = data.get("rtts_ms") or []
        rtts_txt = " / ".join(f"{r}ms" for r in rtts) if rtts else "（无时延样本）"
        avg = data.get("avg_rtt_ms")
        print(f"目标 {data.get('target', '')} · 发包 {data.get('count')} · "
              f"时延: {rtts_txt}" + (f" · 平均 {avg} ms" if avg is not None else ""))
    elif ptype == "dns":
        answers = data.get("answers") or []
        print(f"DNS {data.get('dns_server', '')} 查询 {data.get('domain', '')}"
              + (f"（预期 {data['expected_ip']}）" if data.get("expected_ip") else "")
              + f" · A 记录: {', '.join(answers) if answers else '（无）'}"
              + (f" · rtt {data.get('rtt_ms')} ms" if data.get("rtt_ms") is not None else ""))
    elif ptype == "dhcp":
        servers = data.get("servers") or []
        if servers:
            for s in servers:
                extra = " ".join(f"{k}={s[k]}" for k in ("router", "dns", "subnet")
                                 if s.get(k))
                print(f"DHCP 服务器 {s.get('ip', '?')} → 分配 {s.get('yiaddr', '?')}"
                      f"（{s.get('rtt', '?')} ms）" + (f" · {extra}" if extra else ""))
        else:
            print("DHCP：无服务器应答")
    elif ptype == "arp":
        macs = data.get("macs") or []
        print(f"目标 {data.get('ip', '')} · 采样 MAC: "
              f"{', '.join(macs) if macs else '（无）'}")
    if data.get("err"):
        print(f"错误：{data['err']}")
    for ev in result.get("evidence") or []:
        print(f"  · {ev}")


def _cmd_ring(args, url: str, local) -> int:
    """提交 ring_online 任务，轮询到结束并打印实际间隔/告警/故障/逐台采样状态。"""
    params = _ring_params(args)
    if local:
        from .tasks import build_manager
        mgr = build_manager()
        task = mgr.start("ring_online", params)
        print(f"任务 {task.id} 已启动（本地模式）")
        while task.ended_at is None:
            time.sleep(0.3)
        if args.json:
            print(json.dumps(task.public(recent=0), ensure_ascii=False))
        else:
            print(f"任务结束：{task.state}" + (f" · {task.error}" if task.error else ""))
            _print_ring_summary(task.result)
        return 0 if task.state == "ok" else 1

    code, body = _http("POST", f"{url}/api/tasks",
                       body={"kind": "ring_online", "params": params}, token=args.token)
    if code != 200:
        print(f"启动失败 HTTP {code}: {body.get('detail') or body.get('error', '')}",
              file=sys.stderr)
        return 1
    task_id = body["task_id"]
    print(f"任务 {task_id} 已启动")
    while True:
        code, st = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
        if code != 200:
            print(f"查询任务失败 HTTP {code}: {st.get('detail') or st.get('error', '')}",
                  file=sys.stderr)
            return 1
        if st.get("ended_at") is not None:
            break
        time.sleep(0.5)
    if args.json:
        print(json.dumps(st, ensure_ascii=False))
    else:
        print(f"任务结束：{st.get('state')}" + (f" · {st.get('error')}" if st.get("error") else ""))
        _print_ring_summary(st.get("result"))
    return 0 if st.get("state") == "ok" else 1


def _cmd_known_hosts(args) -> int:
    """known-hosts：本地 known_hosts 管理（不连 daemon、不需要 token）。

    默认列出现有记录（主机/类型/位数/指纹，指纹为 MD5 格式）；--forget <host>
    删除指定主机记录（精确匹配、忽略大小写；hashed |1|... 条目无法按主机名
    匹配，原样保留并提示）；--path 覆盖文件路径（等价于设置环境变量
    NETINSPECT_KNOWN_HOSTS）。出错中文 + 退出码 1。
    """
    if args.path:
        os.environ["NETINSPECT_KNOWN_HOSTS"] = args.path
    from .engine import HeadlessEngine
    eng = HeadlessEngine()
    try:
        if args.forget:
            info = eng.known_hosts_forget(args.forget)
            if args.json:
                print(json.dumps(info, ensure_ascii=False))
            elif not info["existed"]:
                print(f"known_hosts 文件不存在：{info['path']}（无记录可删）")
            elif info["removed"] == 0:
                print(f"未找到主机 {args.forget} 的记录：{info['path']}")
            else:
                print(f"已删除主机 {args.forget} 的 {info['removed']} 条记录：{info['path']}")
            if info["ignored_hashed"] > 0:
                print(f"提示：文件中有 {info['ignored_hashed']} 条 hashed（|1|...）"
                      f"条目无法按主机名匹配，已原样保留")
            return 0
        rows = eng.known_hosts_list()
        path = eng.known_hosts_path()
        if args.json:
            print(json.dumps({"path": path, "entries": rows}, ensure_ascii=False))
        elif not rows:
            print(f"known_hosts 为空：{path}")
        else:
            print(f"known_hosts：{path}（{len(rows)} 条）")
            print(f"{'主机':<36}{'类型':<10}{'位数':<6}指纹（MD5）")
            for r in rows:
                print(f"{str(r.get('host', '')):<36}{str(r.get('keytype', '')):<10}"
                      f"{str(r.get('bits', '')):<6}{r.get('fingerprint', '')}")
        return 0
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"known-hosts 操作失败：{exc}", file=sys.stderr)
        return 1


def _print_ring_summary(result) -> None:
    """环路两轮采样结果：实际间隔 + 告警/故障统计 + 逐台两轮状态 + warnings。"""
    if not isinstance(result, dict) or result.get("kind") != "ring_online":
        return
    if result.get("cancelled"):
        print("\n（两轮采样已取消）")
        for w in result.get("warnings") or []:
            print(f"  ⚠ {w}")
        return
    print(f"\n两轮采样实际间隔 {result.get('interval_text')}"
          f"（配置 {result.get('configured_interval_seconds'):g} 秒）")
    s = result.get("summary") or {}
    print(f"设备 {s.get('devices')} · 告警 {s.get('total', 0)} 条"
          f"（高危 {s.get('high', 0)} / 一般 {s.get('medium', 0)} / 提示 {s.get('low', 0)}）"
          f" · 故障 {s.get('faults_total', len(result.get('faults') or []))} 个")
    for f_ in (result.get("faults") or [])[:5]:
        print(f"  · [{f_.get('severity', '')}] {f_.get('title', '')}"
              f" — {f_.get('summary', '')}")
    for a in (result.get("alerts") or [])[:10]:
        print(f"  [{a.get('severity', '')}] {a.get('rule_id', '')} "
              f"{a.get('device', '')} {str(a.get('evidence', ''))[:80]}")
    if len(result.get("alerts") or []) > 10:
        print(f"  … 还有 {len(result['alerts']) - 10} 条告警")
    for d in result.get("devices") or []:
        ok1, ok2 = d.get("round1_ok"), d.get("round2_ok")
        mark = "✅" if (ok1 and ok2) else "❌"
        line = (f"  {mark} {d.get('host')} ({d.get('devtype')}) "
                f"第1轮={'ok' if ok1 else '失败'} 第2轮={'ok' if ok2 else '失败'}")
        if d.get("error"):
            line += f" · {d['error']}"
        print(line)
    for w in result.get("warnings") or []:
        print(f"  ⚠ {w}")


def _print_result_summary(result, as_json: bool) -> None:
    if not isinstance(result, dict) or as_json:
        return
    rows = result.get("rows")
    if isinstance(rows, list) and rows:
        print(f"\n{'IP/主机':<18}{'类型':<8}{'Ping':<8}{'TCP22':<7}{'SSH':<6}{'结果':<8}证据/错误")
        for r in rows:
            print(f"{r.get('host', ''):<18}{r.get('type', ''):<8}{r.get('ping', ''):<8}"
                  f"{r.get('tcp', ''):<7}{r.get('ssh', ''):<6}{r.get('result', ''):<8}{r.get('detail', '')[:60]}")
    elif isinstance(result.get("results"), list):
        oks = sum(1 for r in result["results"] if r.get("status") == "OK")
        warns = sum(1 for r in result["results"] if r.get("status") == "WARNING")
        bads = len(result["results"]) - oks - warns
        print(f"\n巡检汇总：OK {oks} · WARNING {warns} · 失败/不可达 {bads}")
        for r in result["results"]:
            if r.get("status") != "OK":
                print(f"  - {r.get('host')} [{r.get('status')}] {r.get('error', '')[:80]}")
    elif "saved" in result:
        print(f"\n备份汇总：成功 {result['saved']} · 跳过 {result['skipped']} · 目录 {result.get('dir', '')}")


def _cmd_tasks(args, url: str) -> int:
    code, body = _http("GET", f"{url}/api/tasks", token=args.token)
    if args.json:
        print(json.dumps(body, ensure_ascii=False))
    elif code == 200:
        for t in body.get("tasks", []):
            print(f"{t['id']}  {t['kind']:<16} {t['state']:<10} "
                  f"进度 {t['progress']['done']}/{t['progress']['total']} {t['progress'].get('current', '')}")
    else:
        print(f"HTTP {code}", file=sys.stderr)
        return 1
    return 0


def _cmd_task_detail(args, url: str, task_id: str) -> int:
    code, body = _http("GET", f"{url}/api/tasks/{task_id}", token=args.token)
    print(json.dumps(body, ensure_ascii=False, indent=2 if args.json else None))
    return 0 if code == 200 else 1


def _cmd_cancel(args, url: str, task_id: str) -> int:
    code, body = _http("POST", f"{url}/api/tasks/{task_id}/cancel", token=args.token)
    print(json.dumps(body, ensure_ascii=False) if args.json else f"已请求取消：{task_id}")
    return 0 if code == 200 else 1


def _cmd_export(args, url: str) -> int:
    code, body = _http("POST", f"{url}/api/reports/export",
                       body={"task_id": args.task, "format": args.fmt},
                       token=args.token)
    if code != 200:
        if args.json:
            print(json.dumps(body, ensure_ascii=False))
        else:
            print(f"导出失败 HTTP {code}: {body.get('detail') or body.get('error', '')}",
                  file=sys.stderr)
        return 1
    saved = ""
    if args.out:
        name = str(body.get("name", ""))
        dest = args.out
        if os.path.isdir(dest):
            dest = os.path.join(dest, name)
        else:
            dest = os.path.abspath(dest)
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        dcode, data, err = _http_bytes(
            f"{url}/api/reports/{quote(name)}", token=args.token)
        if dcode != 200:
            if args.json:
                print(json.dumps(body, ensure_ascii=False))
            print(f"下载失败 HTTP {dcode}: {err}", file=sys.stderr)
            return 1
        with open(dest, "wb") as fh:
            fh.write(data)
        saved = dest
    if args.json:
        out = dict(body)
        if saved:
            out["saved"] = saved
        print(json.dumps(out, ensure_ascii=False))
    else:
        line = (f"已导出 {body.get('name')} · {body.get('format')} · "
                f"{body.get('size')} 字节")
        if saved:
            line += f" · 已下载到 {saved}"
        print(line)
    return 0


# ── 解析器 ────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netinspect-cli",
                                description="Network Inspection Studio 命令行客户端",
                                epilog="示例：netinspect-cli export --task t0001-ab12cd "
                                       "--format html --out report.html")
    p.add_argument("--url", default=DEFAULT_URL, help=f"守护进程地址（默认 {DEFAULT_URL}）")
    p.add_argument("--token", default=None,
                   help="访问令牌（优先级：环境变量 NETINSPECT_TOKEN > --token）")
    p.add_argument("--local", action="store_true", help="进程内直接执行（不连守护进程）")
    p.add_argument("--json", action="store_true", help="输出原始 JSON（脚本集成用）")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="服务健康/版本/能力")
    sub.add_parser("gateways", help="本机默认网关")
    tp = sub.add_parser("templates", help="内置巡检方案库")
    tp.add_argument("--vendor", default="", help="按厂商过滤（huawei/h3c/cisco/ruijie/linux）")
    sub.add_parser("reports", help="最近报告列表")
    sub.add_parser("tasks", help="任务列表")
    ex = sub.add_parser("export", help="从已完成任务导出报告（html/csv/xlsx），"
                                       "可选下载到本地")
    ex.add_argument("--task", required=True, help="任务 ID（须已成功完成）")
    ex.add_argument("--format", dest="fmt", required=True,
                    choices=["html", "csv", "xlsx"],
                    help="导出格式：inspect 支持 html/csv/xlsx；connectivity 仅 csv")
    ex.add_argument("--out", default="",
                    help="可选：同时下载保存到本地文件路径或已存在目录")

    pr = sub.add_parser("profiles", help="连接档案")
    pr.add_argument("action", choices=["list", "save", "delete"])
    pr.add_argument("name", nargs="?", default="", help="delete 时的档案名")
    pr.add_argument("--json-data", dest="json_data", default="", help="save 的档案 JSON")

    ps = sub.add_parser("presets", help="命令预设")
    ps.add_argument("action", choices=["list", "save", "delete"])
    ps.add_argument("name", nargs="?", default="", help="delete 时的预设名")
    ps.add_argument("--json-data", dest="json_data", default="", help="save 的预设 JSON")

    tn = sub.add_parser("task", help="任务详情")
    tn.add_argument("task_id")
    cn = sub.add_parser("cancel", help="取消任务")
    cn.add_argument("task_id")

    ts = sub.add_parser("traffic-send", help="流量压测·发送（kind=traffic_send）")
    ts.add_argument("--protocol", default="udp",
                    help="udp / icmp / tcp / tcp-syn（大小写不敏感，也接受 tcp_syn / 'TCP SYN'）")
    ts.add_argument("--target", required=True, help="目标 IP 或主机名")
    ts.add_argument("--port", default="",
                    help="目标端口（udp/tcp/tcp-syn 必填；支持 '80,443' / '100-200' 等写法）")
    ts.add_argument("--rate", type=int, default=100,
                    help="每线程每秒发包数（默认 100；0=不限速，慎用）")
    ts.add_argument("--duration", type=int, required=True, help="时长秒（1~60）")
    ts.add_argument("--concurrency", type=int, default=1, help="并发线程（1~16，默认 1）")
    ts.add_argument("--packet-size", dest="packet_size", type=int, default=64,
                    help="每包负载字节数（1~65507，默认 64）")

    tr = sub.add_parser("traffic-recv", help="流量接收监听（kind=traffic_recv）")
    tr.add_argument("--port", type=int, required=True, help="监听端口（1~65535）")
    tr.add_argument("--duration", type=int, required=True, help="监听时长秒（1~60）")

    pb = sub.add_parser("probe", help="主动探测（kind=probe；icmp/dns/dhcp/arp/vlan）")
    pb.add_argument("probe_type", choices=["icmp", "dns", "dhcp", "arp", "vlan"],
                    help="探测类型（大小写不敏感由服务端归一）")
    pb.add_argument("--target", default="", help="icmp/vlan：目标 IP 或域名")
    pb.add_argument("--ip", default="", help="arp：目标 IP")
    pb.add_argument("--count", type=int, default=4,
                    help="icmp/vlan：发包个数（1~20，默认 4）")
    pb.add_argument("--timeout", type=float, default=None,
                    help="超时秒（icmp/vlan/arp 默认 2.0、dns 默认 5.0、"
                         "dhcp 默认 6.0；缺省用服务端默认值）")
    pb.add_argument("--repeat", type=int, default=3,
                    help="arp：采样轮数（1~10，默认 3）")
    pb.add_argument("--dns-server", dest="dns_server", default="",
                    help="dns：DNS 服务器 IPv4（必填）")
    pb.add_argument("--domain", default="www.baidu.com", help="dns：查询域名（默认 www.baidu.com）")
    pb.add_argument("--expected-ip", dest="expected_ip", default="",
                    help="dns：预期解析 IP（可选，用于发现重定向/劫持）")

    sec = sub.add_parser("security", help="安全核查（kind=security_check；只读不推配置）")
    sec.add_argument("--devices", default="",
                     help="设备清单文件路径或 JSON 设备列表（与 --host 二选一）")
    sec.add_argument("--host", default="", help="单机核查：目标 IP（与 --devices 二选一）")
    sec.add_argument("--devtype", default="huawei", help="单机核查：设备类型")
    sec.add_argument("--user", default="", help="单机核查：用户名")
    sec.add_argument("--password-env", default="",
                     help="单机核查：口令所在环境变量名（禁止明文参数）")
    sec.add_argument("--items", default="",
                     help="核查项子集，逗号分隔（dhcp_snooping,dai,dns,vlan_isolate,"
                          "port_security；缺省全部 5 项）")
    sec.add_argument("--port", type=int, default=22, help="SSH 端口（默认 22）")

    rg = sub.add_parser("ring", help="环路告警·在线两轮采样（kind=ring_online）")
    rg.add_argument("--ring-devfile", dest="ring_devfile", required=True,
                    help="设备清单文件路径或 JSON 设备列表（必需；SSH 固定 22 端口）")
    rg.add_argument("--interval-seconds", dest="interval_seconds", type=float, default=1800.0,
                    help="两轮间隔秒（0..86400，默认 1800；0 = 立即第二轮，测试用）")
    rg.add_argument("--rules", default="",
                    help="勾选判据 id，逗号分隔（如 D1,D5；缺省用服务端默认判据）")
    rg.add_argument("--device-class", dest="device_class", default="aggregation",
                    choices=["core", "aggregation", "access"],
                    help="设备角色档（默认 aggregation）")

    kh = sub.add_parser("known-hosts",
                        help="known_hosts 管理（本地操作，不连 daemon、不需要 token）")
    kh.add_argument("--forget", default="", metavar="HOST",
                    help="删除指定主机的记录（首字段精确匹配、忽略大小写；"
                         "hashed |1|... 条目无法按主机名匹配，原样保留）")
    kh.add_argument("--path", default="",
                    help="known_hosts 文件路径（缺省用环境变量 NETINSPECT_KNOWN_HOSTS，"
                         "未设置则 ~/.ssh/known_hosts）")

    run = sub.add_parser("run", help="启动任务")
    run.add_argument("run_cmd", choices=sorted(_KIND_BY_CMD))
    run.add_argument("--devices", default="", help="清单文件路径或 JSON 设备列表（single 除外）")
    run.add_argument("--concurrency", type=int, default=3, help="批量并发（1~10，默认 3）")
    run.add_argument("--no-smoke", action="store_true", help="连通性测试不跑冒烟命令")
    run.add_argument("--save", action="store_true", help="基线检查后保存为新基线")
    run.add_argument("--follow", action="store_true", help="等待并实时打印进度")
    run.add_argument("--host", default="", help="single：目标 IP")
    run.add_argument("--devtype", default="huawei", help="single：设备类型")
    run.add_argument("--user", default="", help="single：用户名")
    run.add_argument("--password-env", default="", help="single：口令所在环境变量名（禁止明文参数）")
    run.add_argument("--commands", default="", help="single：逗号分隔命令集（覆盖默认）")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    # 与守护进程一致的优先级：环境变量 NETINSPECT_TOKEN > --token
    args.token = (os.environ.get("NETINSPECT_TOKEN") or args.token or "").strip()
    url = args.url.rstrip("/")

    if args.cmd == "status":
        return _cmd_status(args, url)
    if args.cmd == "known-hosts":
        return _cmd_known_hosts(args)
    if args.cmd == "gateways":
        return _cmd_simple(args, url, "/api/system/gateways")
    if args.cmd == "templates":
        path = "/api/templates" + (f"?vendor={args.vendor}" if args.vendor else "")
        return _cmd_simple(args, url, path)
    if args.cmd == "reports":
        return _cmd_simple(args, url, "/api/reports")
    if args.cmd == "export":
        return _cmd_export(args, url)
    if args.cmd == "tasks":
        return _cmd_tasks(args, url)
    if args.cmd == "task":
        return _cmd_task_detail(args, url, args.task_id)
    if args.cmd == "cancel":
        return _cmd_cancel(args, url, args.task_id)
    if args.cmd == "profiles":
        if args.action == "list":
            return _cmd_simple(args, url, "/api/profiles")
        if args.action == "save":
            try:
                obj = json.loads(args.json_data)
            except json.JSONDecodeError as exc:
                print(f"--json-data 不是合法 JSON：{exc}", file=sys.stderr)
                return 2
            return _cmd_post_json(args, url, "/api/profiles", obj)
        if not args.name:
            print("delete 需要档案名：netinspect-cli profiles delete <名字>", file=sys.stderr)
            return 2
        return _cmd_delete(args, url, f"/api/profiles/{quote(args.name)}")
    if args.cmd == "presets":
        if args.action == "list":
            return _cmd_simple(args, url, "/api/presets")
        if args.action == "save":
            try:
                obj = json.loads(args.json_data)
            except json.JSONDecodeError as exc:
                print(f"--json-data 不是合法 JSON：{exc}", file=sys.stderr)
                return 2
            return _cmd_post_json(args, url, "/api/presets", obj)
        if not args.name:
            print("delete 需要预设名：netinspect-cli presets delete <名字>", file=sys.stderr)
            return 2
        return _cmd_delete(args, url, f"/api/presets/{quote(args.name)}")
    if args.cmd == "run":
        return _cmd_run(args, url, args.local)
    if args.cmd in ("traffic-send", "traffic-recv"):
        return _cmd_traffic(args, url, args.local)
    if args.cmd == "probe":
        return _cmd_probe(args, url, args.local)
    if args.cmd == "security":
        return _cmd_security(args, url, args.local)
    if args.cmd == "ring":
        return _cmd_ring(args, url, args.local)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
