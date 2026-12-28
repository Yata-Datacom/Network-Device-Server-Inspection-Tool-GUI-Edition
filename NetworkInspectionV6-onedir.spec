# -*- mode: python ; coding: utf-8 -*-
# Network Inspection Studio 6.6 — onedir build (工作目录版)
# onefile 的 bootloader 在本机会在创建 %TEMP%\_MEIxxxx (套自定义 DACL) 时失败：
#   [PYI-xxxx:ERROR] Could not create temporary directory!
# onedir 不创建 _MEI 临时目录（依赖就在 exe 旁边 _internal\），绕开该路径，启动也更快。

a = Analysis(
    ['net_inspect_v6.py'],
    pathex=['v5'],
    binaries=[],
    datas=[('rules.yaml', '.')],
    hiddenimports=[
        'net_inspect_gui_v5', 'netinspect_secrets', 'netinspect_tests',
        'ring_panel', 'ring_rules', 'ring_parsers', 'ring_analyze', 'ring_events',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Network Inspection Studio 6.6',
    icon='app_icon.ico',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Network Inspection Studio 6.6',
)
