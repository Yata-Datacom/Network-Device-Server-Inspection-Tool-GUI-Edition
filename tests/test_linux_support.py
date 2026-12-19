"""Linux/信创适配的回归测试：跨平台打开文件、凭据解密失败提示。"""
from __future__ import annotations

import json
import sys
import tkinter as tk

import pytest

import net_inspect_v6 as v6


def test_open_path_uses_xdg_open_on_linux(monkeypatch):
    calls = []

    class FakePopen:
        def __init__(self, cmd, **kw):
            calls.append(cmd)

    monkeypatch.setattr(v6.subprocess, "Popen", FakePopen)
    if sys.platform == "win32":
        pytest.skip("Windows 走 os.startfile")
    # InspectionStudio._open_path 不依赖实例状态
    v6.InspectionStudio._open_path(None, "/tmp/some-dir")
    assert calls and calls[0][0] in ("xdg-open", "gio")


def test_decrypt_failure_warns_and_empties_password(tmp_path, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    try:
        app = v6.InspectionStudio(root)
        target = tmp_path / "profiles.json"
        monkeypatch.setattr(v6.base, "PROFILES_FILE", str(target))
        target.write_text(json.dumps({"profiles": [
            {"name": "ghost", "host": "192.0.2.10", "port": 22,
             "user": "demo", "password": "keyring:1:ghost", "devtype": "huawei"},
        ]}), encoding="utf-8")

        # 密钥环里没有 ghost → 解密失败
        class EmptyKeyring:
            @staticmethod
            def set_password(service, username, value):
                pass

            @staticmethod
            def get_password(service, username):
                return None

        monkeypatch.setitem(sys.modules, "keyring", EmptyKeyring)

        warned = []
        monkeypatch.setattr(
            v6.messagebox, "showwarning",
            lambda title, msg, **kw: warned.append((title, msg)))

        loaded = app._load_profiles()
        assert loaded[0]["password"] == ""
        assert warned and "ghost" in warned[0][1]
    finally:
        root.destroy()
