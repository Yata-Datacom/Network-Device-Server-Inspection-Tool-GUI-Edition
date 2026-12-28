"""netinspect_service.api —— HTTP API + 占位 Web 控制台（netinspectd 守护进程）。

端点面 = docs/INTERFACE_CONTRACT.md §4 能力清单的 P0 子集落地：

| 方法/路径 | 能力 |
|---|---|
| GET  /api/health              | 健康检查（版本/已注册能力/任务数；需 token） |
| GET  /api/system/gateways     | 网关探测（契约 §3.12） |
| GET  /api/templates?vendor=   | 内置方案库（§3.4） |
| GET/POST /api/profiles        | 连接档案：密码**只写**，读一律 ******（§3.2，红线 §8.2） |
| DELETE /api/profiles/{name}   | 删除档案 |
| GET/POST /api/presets         | 命令预设（§3.3） |
| DELETE /api/presets/{name}    | 删除预设 |
| GET  /api/reports             | 最近报告（§6） |
| POST /api/reports/export      | 从已完成任务导出报告（§3 #14/#15、§6）→ {name,format,size} |
| GET  /api/reports/{name}      | 下载 reports/ 下的报告文件（附件响应，§6） |
| POST /api/tasks               | 启动任务 {kind, params} → {task_id, state}（§5） |
| GET  /api/tasks               | 任务列表 |
| GET  /api/tasks/{id}          | 任务详情（含最近事件，params 脱敏） |
| GET  /api/tasks/{id}/events   | SSE 进度流（从头回放 + 实时追加，§5.2 词表） |
| POST /api/tasks/{id}/cancel   | 取消任务 |
| POST /auth/session            | 浏览器用 token 换 HttpOnly 会话 cookie（JSON body） |
| POST /auth/logout             | 清除会话 cookie |
| GET  /                        | Web 控制台外壳（/?token=... 可换 cookie 并 303 清理 URL） |
| GET  /static/*                | 控制台静态资源（CSS / JS / 图片），不放行鉴权 |

安全（契约 §8）：
- **全部 /api/* 强制 token 鉴权**（含 SSE，默认 /api/health 也不例外）：
  token 来源优先级为 环境变量 NETINSPECT_TOKEN > --token > 自动生成；
  比较用 hmac.compare_digest 常量时间；未带/错误 token 一律 401 JSON；
- 默认只绑 127.0.0.1；监听非回环地址（如 0.0.0.0）时若未提供 token 则拒绝启动；
- 浏览器控制台可用 `/?token=...` 换取 HttpOnly 会话 cookie（或 POST /auth/session），
  token 不进日志/访问日志/错误信息/任务事件（访问日志过滤器脱敏 token= 查询串）；
- 口令只经 POST body 传入，落盘即 vault token；GET 永不回明文；
- 任务 params/事件经 tasks._redact 脱敏后才对外。

运行：``netinspectd --port 8377``（或 ``python -m netinspect_service.api``）。
"""
# 注意：本模块**禁用** `from __future__ import annotations`——FastAPI 在路由注册时
# 需要对参数注解求值以识别 Pydantic 请求体模型；若注解被延迟成字符串，函数内定义的
# 请求模型无法在模块命名空间解析，FastAPI 会把请求体误当成 query 参数（全部 422）。

import argparse
import copy
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import time
from typing import Optional

from . import __version__
from .engine import HeadlessEngine
from .tasks import (TaskManager, build_manager, op_gateways, op_templates,
                    op_profiles_list, op_profile_save, op_profile_delete,
                    op_presets_list, op_preset_save, op_preset_delete,
                    op_reports, op_export_report, op_report_file,
                    ReportExportError)

_STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_TOKEN_IN_URL_RE = re.compile(r"(?i)([?&](?:token|access_token)=)[^&\s\"']+")
_REPORT_MEDIA_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}


def _is_loopback(host: str) -> bool:
    return host in _LOOPBACK_HOSTS


def resolve_token(host: str, cli_token: Optional[str] = None,
                  env_token: Optional[str] = None):
    """解析守护进程访问 token，返回 (token, 是否自动生成)。

    优先级：环境变量 NETINSPECT_TOKEN > --token > 自动生成随机 token。
    自动生成仅允许绑定回环地址；监听非回环地址且未提供 token 时抛 ValueError
    （错误信息不含任何 token 值）。
    """
    token = (env_token or "").strip() or (cli_token or "").strip()
    if token:
        return token, False
    if not _is_loopback(host):
        raise ValueError(
            f"拒绝在非回环地址 {host} 上启动：未提供访问令牌。"
            "请通过环境变量 NETINSPECT_TOKEN 或 --token 提供（推荐环境变量）。")
    return secrets.token_urlsafe(32), True


def _write_token_file(path: str, token: str) -> None:
    """把 token 写入文件，权限严格 0600（文件内容不含任何提示文字）。"""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


class _TokenRedactingFilter(logging.Filter):
    """把访问日志/应用日志 URL 查询串里的 token=... 脱敏为 token=***。"""

    def _redact(self, value):
        if isinstance(value, str):
            return _TOKEN_IN_URL_RE.sub(r"\1***", value)
        return value

    def filter(self, record):
        if isinstance(record.args, tuple):
            record.args = tuple(self._redact(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._redact(v) for k, v in record.args.items()}
        if isinstance(record.msg, str):
            record.msg = self._redact(record.msg)
        return True


def _uvicorn_log_config() -> dict:
    """在 uvicorn 访问日志/应用日志里挂上 token 查询串脱敏过滤器。"""
    import uvicorn.config
    cfg = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    filters = cfg.setdefault("filters", {})
    filters["token_redact"] = {"()": "netinspect_service.api._TokenRedactingFilter"}
    for handler in cfg.get("handlers", {}).values():
        names = handler.setdefault("filters", [])
        if "token_redact" not in names:
            names.append("token_redact")
    return cfg


def create_app(manager: Optional[TaskManager] = None,
               engine: Optional[HeadlessEngine] = None,
               token: Optional[str] = None):
    """构建 FastAPI 应用（测试用 TestClient 也走这里；engine 可注入替身）。

    token 为守护进程访问令牌；不传时自动生成随机 token（鉴权始终启用，
    没有「关闭鉴权」开关）。应用对象上通过 ``app.state.token`` 暴露给测试/启动器。
    """
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import (FileResponse, JSONResponse, RedirectResponse,
                                   Response, StreamingResponse)
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel

    engine = engine or HeadlessEngine()
    manager = manager or build_manager(engine)
    token = token or secrets.token_urlsafe(32)
    cookie_name = "netinspect_token"
    # cookie 不直接存放主 token，而是存放由 token 派生的会话标识
    session_id = hmac.new(token.encode("utf-8"), b"netinspectd-session-v1",
                          hashlib.sha256).hexdigest()
    started_at = time.time()

    app = FastAPI(title="netinspectd", version=__version__,
                  description="Network Inspection Studio —— Linux 服务化 API")
    app.state.token = token

    # ── 静态资源（Web 控制台）──────────────────────────────────────────
    # 契约 §4：控制台产物就是 static/ 下的静态文件，daemon 不引入任何额外运行时
    # 依赖；中间件只守 /api/*，静态资源与页面外壳放行（拿不到 token 也看不到数据）。
    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    def _token_matches(candidate: str) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"),
                                   token.encode("utf-8"))

    def _session_matches(candidate: str) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"),
                                   session_id.encode("utf-8"))

    def _set_session_cookie(response):
        response.set_cookie(cookie_name, session_id, httponly=True,
                            samesite="strict", path="/")
        return response

    # ── 鉴权中间件：全部 /api/* 强制 token（含 SSE 与 /api/health） ──────
    @app.middleware("http")
    async def require_token(request: Request, call_next):
        path = request.url.path
        if path == "/api" or path.startswith("/api/"):
            authed = False
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                authed = _token_matches(auth[7:].strip())
            if not authed:
                authed = _token_matches(
                    request.headers.get("x-api-token", "").strip())
            if not authed:
                authed = _session_matches(request.cookies.get(cookie_name, ""))
            if not authed:
                return JSONResponse(
                    status_code=401,
                    content={"error": "unauthorized",
                             "detail": "缺少或无效的访问令牌"},
                    headers={"WWW-Authenticate": "Bearer"})
        return await call_next(request)

    # ── 请求模型 ────────────────────────────────────────────────────────
    class TaskRequest(BaseModel):
        kind: str
        params: dict = {}

    class ProfileRequest(BaseModel):
        name: str
        host: str = ""
        port: int = 22
        user: str = ""
        password: str = ""
        devtype: str = ""

    class PresetRequest(BaseModel):
        name: str
        devtype: str = ""
        cmds: dict = {}

    class AuthRequest(BaseModel):
        token: str

    class ExportRequest(BaseModel):
        task_id: str
        format: str = ""

    def _report_error(exc: ReportExportError):
        return JSONResponse(status_code=exc.status_code,
                            content={"error": exc.error, "detail": exc.detail})

    # ── 浏览器会话换取（HttpOnly cookie；token 不进 URL/日志） ───────────
    @app.post("/auth/session")
    def auth_session(req: AuthRequest):
        if not _token_matches(req.token):
            return JSONResponse(status_code=401,
                                content={"error": "unauthorized",
                                         "detail": "访问令牌无效"})
        return _set_session_cookie(JSONResponse({"ok": True}))

    @app.post("/auth/logout")
    def auth_logout():
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(cookie_name, path="/")
        return resp

    # ── 系统/本地操作 ───────────────────────────────────────────────────
    @app.get("/api/health")
    def health():
        return {"ok": True, "version": __version__, "uptime": round(time.time() - started_at, 1),
                "task_kinds": manager.kinds(), "task_count": len(manager.list())}

    @app.get("/api/system/gateways")
    def gateways():
        try:
            return {"gateways": op_gateways(engine)}
        except Exception as exc:
            raise HTTPException(500, str(exc)) from exc

    @app.get("/api/templates")
    def templates(vendor: str = ""):
        return {"templates": op_templates(engine, vendor)}

    @app.get("/api/profiles")
    def profiles_list():
        return {"profiles": op_profiles_list(engine)}

    @app.post("/api/profiles")
    def profiles_save(p: ProfileRequest):
        try:
            return op_profile_save(engine, p.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/profiles/{name}")
    def profiles_delete(name: str):
        return op_profile_delete(engine, name)

    @app.get("/api/presets")
    def presets_list():
        return {"presets": op_presets_list(engine)}

    @app.post("/api/presets")
    def presets_save(p: PresetRequest):
        try:
            return op_preset_save(engine, p.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/presets/{name}")
    def presets_delete(name: str):
        return op_preset_delete(engine, name)

    @app.get("/api/reports")
    def reports():
        return {"reports": op_reports(engine)}

    @app.post("/api/reports/export")
    def reports_export(req: ExportRequest):
        try:
            task = manager.get(req.task_id)
        except KeyError:
            return JSONResponse(status_code=404,
                                content={"error": "task_not_found",
                                         "detail": f"任务不存在: {req.task_id}"})
        try:
            return op_export_report(engine, task, req.format)
        except ReportExportError as exc:
            return _report_error(exc)

    @app.get("/api/reports/{name:path}")
    def reports_download(name: str):
        try:
            path = op_report_file(engine, name)
        except ReportExportError as exc:
            return _report_error(exc)
        media_type = _REPORT_MEDIA_TYPES.get(
            os.path.splitext(name)[1].lower(), "application/octet-stream")
        return FileResponse(
            path, media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ── 任务 ────────────────────────────────────────────────────────────
    @app.post("/api/tasks")
    def tasks_start(req: TaskRequest):
        try:
            task = manager.start(req.kind, req.params)
        except KeyError as exc:
            raise HTTPException(400, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"task_id": task.id, "state": task.state}

    @app.get("/api/tasks")
    def tasks_list():
        return {"tasks": manager.list()}

    @app.get("/api/tasks/{task_id}")
    def task_detail(task_id: str):
        try:
            return manager.get(task_id).public()
        except KeyError:
            raise HTTPException(404, f"任务不存在: {task_id}") from None

    @app.get("/api/tasks/{task_id}/events")
    def task_events(task_id: str):
        try:
            task = manager.get(task_id)
        except KeyError:
            raise HTTPException(404, f"任务不存在: {task_id}") from None

        def stream():
            idx = 0
            while True:
                events = list(task.events)
                while idx < len(events):
                    yield f"data: {json.dumps(events[idx].to_dict(), ensure_ascii=False)}\n\n"
                    idx += 1
                if task.ended_at is not None:
                    break
                time.sleep(0.3)

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.post("/api/tasks/{task_id}/cancel")
    def task_cancel(task_id: str):
        try:
            return manager.cancel(task_id)
        except KeyError:
            raise HTTPException(404, f"任务不存在: {task_id}") from None

    # ── 占位 Web 控制台 ─────────────────────────────────────────────────
    @app.get("/", include_in_schema=False)
    def index(request: Request):
        # 兼容 ?token=<令牌> 的浏览器用法：/?token=… → 校验后换 HttpOnly cookie 并 303 清理 URL
        provided = request.query_params.get("token")
        if provided is not None:
            if not _token_matches(provided):
                return JSONResponse(status_code=401,
                                    content={"error": "unauthorized",
                                             "detail": "访问令牌无效"})
            resp = RedirectResponse("/", status_code=303)
            return _set_session_cookie(resp)
        page = os.path.join(_STATIC_DIR, "index.html")
        if os.path.exists(page):
            return FileResponse(page, media_type="text/html")
        fallback = os.path.join(_STATIC_DIR, "placeholder.html")
        if os.path.exists(fallback):
            return FileResponse(fallback, media_type="text/html")
        return Response("控制台页面缺失", media_type="text/plain", status_code=500)

    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netinspectd",
        description="Network Inspection Studio 守护进程（Linux 服务化形态）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址（默认 127.0.0.1；非回环地址必须显式提供 token）")
    parser.add_argument("--port", type=int, default=8377, help="监听端口（默认 8377）")
    parser.add_argument("--reload", action="store_true", help="开发模式：代码变更自动重载")
    parser.add_argument("--token", default=None,
                        help="访问令牌（优先级：环境变量 NETINSPECT_TOKEN > --token；"
                             "回环地址未提供时自动生成）")
    parser.add_argument("--token-file", default=None,
                        help="把当前 token 写入指定文件（权限 0600）")
    args = parser.parse_args(argv)

    env_token = os.environ.get("NETINSPECT_TOKEN")
    try:
        token, generated = resolve_token(args.host, args.token, env_token)
    except ValueError as exc:
        print(f"netinspectd: {exc}", file=sys.stderr, flush=True)
        return 2

    if generated:
        # 自动生成的 token 只在 stdout 打印这一次（不写日志/错误信息）
        print(f"[netinspectd] 未提供访问令牌，已自动生成（仅显示一次）：{token}",
              flush=True)
    else:
        source = "环境变量 NETINSPECT_TOKEN" if (env_token or "").strip() else "--token"
        print(f"[netinspectd] 已启用 token 鉴权（来源：{source}）", flush=True)
    if args.token_file:
        try:
            _write_token_file(args.token_file, token)
        except OSError as exc:
            print(f"netinspectd: 写入 token 文件失败：{exc}", file=sys.stderr, flush=True)
            return 2
        print(f"[netinspectd] token 已写入文件 {args.token_file}（权限 0600）", flush=True)

    if not _is_loopback(args.host):
        print(f"[警告] 监听 {args.host}:{args.port}（已启用 token 鉴权）——"
              "请确保防火墙/网络策略受控！", flush=True)

    try:
        import uvicorn
    except ImportError:
        print("缺少依赖：pip install -e \".[service]\"（fastapi + uvicorn）", flush=True)
        return 2

    app = create_app(token=token)
    print(f"netinspectd {__version__} 启动：http://{args.host}:{args.port} "
          f"（Web 控制台 / · API 文档 /docs · /api/* 需 token 鉴权）", flush=True)
    uvicorn.run(app, host=args.host, port=args.port,
                log_level="info", reload=args.reload,
                log_config=_uvicorn_log_config())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
