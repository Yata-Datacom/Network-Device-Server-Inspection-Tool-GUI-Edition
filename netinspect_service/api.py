"""netinspect_service.api —— HTTP API + 占位 Web 控制台（netinspectd 守护进程）。

端点面 = docs/INTERFACE_CONTRACT.md §4 能力清单的 P0 子集落地：

| 方法/路径 | 能力 |
|---|---|
| GET  /api/health              | 健康检查（版本/已注册能力/任务数） |
| GET  /api/system/gateways     | 网关探测（契约 §3.12） |
| GET  /api/templates?vendor=   | 内置方案库（§3.4） |
| GET/POST /api/profiles        | 连接档案：密码**只写**，读一律 ******（§3.2，红线 §8.2） |
| DELETE /api/profiles/{name}   | 删除档案 |
| GET/POST /api/presets         | 命令预设（§3.3） |
| DELETE /api/presets/{name}    | 删除预设 |
| GET  /api/reports             | 最近报告（§6） |
| POST /api/tasks               | 启动任务 {kind, params} → {task_id, state}（§5） |
| GET  /api/tasks               | 任务列表 |
| GET  /api/tasks/{id}          | 任务详情（含最近事件，params 脱敏） |
| GET  /api/tasks/{id}/events   | SSE 进度流（从头回放 + 实时追加，§5.2 词表） |
| POST /api/tasks/{id}/cancel   | 取消任务 |
| GET  /                        | 占位 Web 控制台（正式界面由 MiniMax 设计） |

安全（契约 §8）：
- 默认只绑 127.0.0.1；--host 0.0.0.0 时启动打印显著警告（骨架阶段无鉴权，
  暴露到网络前必须先加 token/反代鉴权）；
- 口令只经 POST body 传入，落盘即 vault token；GET 永不回明文；
- 任务 params/事件经 tasks._redact 脱敏后才对外。

运行：``netinspectd --port 8377``（或 ``python -m netinspect_service.api``）。
"""
# 注意：本模块**禁用** `from __future__ import annotations`——FastAPI 在路由注册时
# 需要对参数注解求值以识别 Pydantic 请求体模型；若注解被延迟成字符串，函数内定义的
# 请求模型无法在模块命名空间解析，FastAPI 会把请求体误当成 query 参数（全部 422）。

import argparse
import json
import os
import time
import warnings
from typing import Optional

from . import __version__
from .engine import HeadlessEngine
from .tasks import (TaskManager, build_manager, op_gateways, op_templates,
                    op_profiles_list, op_profile_save, op_profile_delete,
                    op_presets_list, op_preset_save, op_preset_delete,
                    op_reports)

_STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def create_app(manager: Optional[TaskManager] = None,
               engine: Optional[HeadlessEngine] = None):
    """构建 FastAPI 应用（测试用 TestClient 也走这里；engine 可注入替身）。"""
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import FileResponse, StreamingResponse
    from pydantic import BaseModel

    engine = engine or HeadlessEngine()
    manager = manager or build_manager(engine)
    started_at = time.time()

    app = FastAPI(title="netinspectd", version=__version__,
                  description="Network Inspection Studio —— Linux 服务化 API")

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
            raise HTTPException(500, str(exc))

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
            raise HTTPException(400, str(exc))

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
            raise HTTPException(400, str(exc))

    @app.delete("/api/presets/{name}")
    def presets_delete(name: str):
        return op_preset_delete(engine, name)

    @app.get("/api/reports")
    def reports():
        return {"reports": op_reports(engine)}

    # ── 任务 ────────────────────────────────────────────────────────────
    @app.post("/api/tasks")
    def tasks_start(req: TaskRequest):
        try:
            task = manager.start(req.kind, req.params)
        except KeyError as exc:
            raise HTTPException(400, str(exc))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return {"task_id": task.id, "state": task.state}

    @app.get("/api/tasks")
    def tasks_list():
        return {"tasks": manager.list()}

    @app.get("/api/tasks/{task_id}")
    def task_detail(task_id: str):
        try:
            return manager.get(task_id).public()
        except KeyError:
            raise HTTPException(404, f"任务不存在: {task_id}")

    @app.get("/api/tasks/{task_id}/events")
    def task_events(task_id: str):
        try:
            task = manager.get(task_id)
        except KeyError:
            raise HTTPException(404, f"任务不存在: {task_id}")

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
            raise HTTPException(404, f"任务不存在: {task_id}")

    # ── 占位 Web 控制台 ─────────────────────────────────────────────────
    @app.get("/", include_in_schema=False)
    def index():
        page = os.path.join(_STATIC_DIR, "index.html")
        if os.path.exists(page):
            return FileResponse(page, media_type="text/html")
        return FileResponse(os.path.join(_STATIC_DIR, "placeholder.txt"),
                            media_type="text/plain")

    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netinspectd",
        description="Network Inspection Studio 守护进程（Linux 服务化形态）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址（默认 127.0.0.1，仅本机；暴露网络前必须加鉴权）")
    parser.add_argument("--port", type=int, default=8377, help="监听端口（默认 8377）")
    parser.add_argument("--reload", action="store_true", help="开发模式：代码变更自动重载")
    args = parser.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        warnings.warn(
            f"netinspectd 将监听 {args.host}——骨架阶段**没有鉴权**，"
            "任何能路由到本机的人都能触发巡检/读取档案列表。"
            "暴露到网络前请先加 token 认证或反向代理鉴权！",
            stacklevel=1)
        print(f"[警告] 监听 {args.host}:{args.port}（无鉴权）——仅限内网可信环境！", flush=True)

    try:
        import uvicorn
    except ImportError:
        print("缺少依赖：pip install -e \".[service]\"（fastapi + uvicorn）", flush=True)
        return 2

    app = create_app()
    print(f"netinspectd {__version__} 启动：http://{args.host}:{args.port} "
          f"（Web 控制台 / · API 文档 /docs）", flush=True)
    uvicorn.run(app, host=args.host, port=args.port,
                log_level="info", reload=args.reload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
