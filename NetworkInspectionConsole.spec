# -*- mode: python ; coding: utf-8 -*-
"""Network Inspection Console — Web 控制台桌面版（onedir）。

入口 netinspect_console.py：起 127.0.0.1:8377 的 netinspectd（FastAPI+uvicorn），
自动开浏览器到 http://127.0.0.1:8377/?token=... 显示正式 Web 控制台（netinspect_service/static）。
必须把 static 一起打进包，否则页面回落到 placeholder.html。
onefile 形态在本机 bootloader 建 _MEIxxxx 失败（见 NetworkInspectionV6-onedir.spec 头注），故用 onedir。
"""
from PyInstaller.utils.hooks import collect_submodules

datas = [
    ('rules.yaml', '.'),
    ('netinspect_service/static', 'netinspect_service/static'),
]

hiddenimports = [
    'net_inspect_gui_v5', 'netinspect_secrets', 'netinspect_tests',
    'ring_panel', 'ring_rules', 'ring_parsers', 'ring_analyze', 'ring_events',
    'netinspect_service', 'netinspect_service.api', 'netinspect_service.engine',
    'netinspect_service.tasks', 'netinspect_service.cli',
    # uvicorn 动态导入的循环/协议实现
    'uvicorn.logging', 'uvicorn.loops.auto', 'uvicorn.loops.asyncio',
    'uvicorn.protocols.http.auto', 'uvicorn.protocols.http.h11_impl',
    'uvicorn.protocols.websockets.auto', 'uvicorn.lifespan.on', 'uvicorn.lifespan.off',
    'anyio._backends._asyncio', 'h11',
    'paramiko', 'yaml', 'openpyxl',
]
try:
    hiddenimports += collect_submodules('uvicorn')
except Exception:
    pass

a = Analysis(
    ['netinspect_console.py'],
    pathex=[os.path.join(SPECPATH, 'v5'), SPECPATH],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['pytest', 'tkinter.test', 'matplotlib', 'numpy', 'pandas', 'IPython'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Network Inspection Console 6.6',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    icon='app_icon.ico',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Network Inspection Console 6.6',
)
