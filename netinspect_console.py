#!/usr/bin/env python3
"""netinspect_console.py —— Web 控制台桌面启动器（Windows 打包入口）。

双击 exe：在本机回环地址起 netinspectd（FastAPI + uvicorn），写好 token，
然后自动用默认浏览器打开 http://127.0.0.1:<port>/?token=... （换 HttpOnly cookie）。
工作目录＝exe 所在目录（reports/ backups/ baselines/ token.txt 都落在这里）。
已在运行时再次双击：检测到 /api/health 健康 + token.txt 可复用 → 直接开浏览器，不再起第二份。
"""
from __future__ import annotations  # noqa: D401  (本文件不注册 FastAPI 路由，可延迟注解)

import os
import secrets
import socket
import sys
import threading
import time
import urllib.request

DEFAULT_PORT = 8377
LOAD_WAIT_S = 25.0


def _base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _base_dir()
TOKEN_FILE = os.path.join(BASE_DIR, "token.txt")


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _health_ok(port: int, token: str) -> bool:
    if not token:
        return False
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/health",
        headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=2.0) as r:
            return r.status == 200
    except Exception:
        return False


def _read_saved_token() -> str:
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _open_browser(port: int, token: str) -> None:
    if os.environ.get("NETINSPECT_NO_BROWSER"):
        print(f"[console] NETINSPECT_NO_BROWSER 已设置，跳过打开浏览器：http://127.0.0.1:{port}/?token={token}", flush=True)
        return
    import webbrowser
    url = f"http://127.0.0.1:{port}/?token={token}"
    try:
        webbrowser.open(url, new=2)
    except Exception as exc:  # 打不开浏览器不影响服务本身
        print(f"[console] 打开浏览器失败（请手动访问）：{exc}", flush=True)


def _preload_v5() -> None:
    """静态引用 v5 引擎模块，保证 PyInstaller 打进来（运行时引擎仍按需懒加载）。"""
    import net_inspect_gui_v5  # noqa: F401


def _set_title(title: str) -> None:
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(title)
    except Exception:
        pass


def main() -> int:
    os.chdir(BASE_DIR)
    _set_title("Network Inspection Console 6.6")
    for d in ("reports", "backups", "baselines", "data"):
        os.makedirs(os.path.join(BASE_DIR, d), exist_ok=True)

    # ── 单实例：已在 8377 跑着同一个数据目录 → 直接开浏览器 ─────────────
    saved = _read_saved_token()
    if not _port_free(DEFAULT_PORT) and _health_ok(DEFAULT_PORT, saved):
        print(f"[console] 服务已在 {DEFAULT_PORT} 运行，直接打开浏览器。", flush=True)
        _open_browser(DEFAULT_PORT, saved)
        return 0

    port = DEFAULT_PORT
    while port < DEFAULT_PORT + 50 and not _port_free(port):
        port += 1
    if port >= DEFAULT_PORT + 50:
        print("[console] 8377..8426 全部被占用，请先关掉占端口的程序。", flush=True)
        input("按回车退出…")
        return 2

    token = (os.environ.get("NETINSPECT_TOKEN") or "").strip() \
        or secrets.token_urlsafe(24)
    os.environ["NETINSPECT_TOKEN"] = token          # 让 api.main 语义一致（若被调用）
    try:
        with open(TOKEN_FILE, "w", encoding="utf-8") as f:
            f.write(token)
    except OSError:
        pass

    from netinspect_service import api as svc_api
    try:
        from netinspect_service import __version__ as svc_version
    except Exception:
        svc_version = "?"

    app = svc_api.create_app(token=token)

    import uvicorn
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="info",
                            reload=False, access_log=False)
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, name="uvicorn", daemon=True)
    t.start()

    deadline = time.time() + LOAD_WAIT_S
    ready = False
    while time.time() < deadline:
        if server.started:
            ready = True
            break
        time.sleep(0.2)

    print("=" * 68, flush=True)
    print(f"  Network Inspection Console {svc_version} — Web 控制台", flush=True)
    print(f"  控制台地址 : http://127.0.0.1:{port}/", flush=True)
    print(f"  访问令牌   : {token}   （也已写入 {TOKEN_FILE}）", flush=True)
    print(f"  工作目录   : {BASE_DIR}", flush=True)
    print("  关闭本窗口即停止服务。", flush=True)
    print("=" * 68, flush=True)

    if ready:
        _open_browser(port, token)
    else:
        print("[console] 服务启动超时，请查看上面的日志。", flush=True)

    try:
        while t.is_alive():
            t.join(0.5)
    except KeyboardInterrupt:
        server.should_exit = True
        t.join(5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
